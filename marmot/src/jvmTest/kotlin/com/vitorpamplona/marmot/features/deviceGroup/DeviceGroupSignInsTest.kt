/*
 * Copyright (c) 2025 Vitor Pamplona
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
 * Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
 * AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package com.vitorpamplona.marmot.features.deviceGroup

import com.vitorpamplona.marmot.appComponents.DeviceEntryV1
import com.vitorpamplona.marmot.client.ACCEPTING_RELAY
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.features.devicePairing.ConfirmedLink
import com.vitorpamplona.marmot.features.devicePairing.ExistingDevicePairing
import com.vitorpamplona.marmot.features.devicePairing.NewDevicePairing
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageSlots
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip09Deletions.DeletionRequestEvent
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Sign-in monitoring and the compromise warning (`device-group.md` "New sign-ins", "A KeyPackage the
 * device did not make", "Rejections"), device settings edits, and the persisted sign-in book and
 * received inventory.
 */
@OptIn(ExperimentalEncodingApi::class)
class DeviceGroupSignInsTest {
    private val now = TimeUtils.now()
    private val relays = listOf("wss://relay.invalid")

    private inner class Device(
        val keys: KeyPair,
        val book: InMemoryDeviceGroupSignInStore = InMemoryDeviceGroupSignInStore(),
    ) {
        val signer = NostrSignerInternal(keys)
        val manager =
            MarmotManager(
                signer,
                SnapshotStateStore(),
                SnapshotMessageStore(),
                SnapshotBundleStore(),
                publisher = ACCEPTING_RELAY,
                deviceGroupConfig = MarmotDeviceGroupConfig(InMemoryDeviceGroupTrustStore(), InMemoryPrivateKeyPackageStore(), relays),
            )
        val groups get() = manager.deviceGroups!!
        val signIns = DeviceGroupSignIns(manager, book)

        suspend fun slot(): String = manager.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)

        suspend fun publish(): KeyPackageEvent = manager.generateKeyPackageEvent(relays = emptyList())
    }

    private suspend fun check(
        d: Device,
        events: List<Event>,
        complete: Boolean = true,
        at: Long = now,
    ) = d.signIns.check(DeviceGroupSignIns.Read(events, complete), at)

    /** [event] re-signed with another `d` or `created_at`. */
    private suspend fun resign(
        d: Device,
        event: KeyPackageEvent,
        slot: String = event.dTag(),
        createdAt: Long = event.createdAt,
    ): KeyPackageEvent {
        val tags = event.tags.map { if (it.size >= 2 && it[0] == "d") arrayOf("d", slot) else it }.toTypedArray()
        return d.signer.sign(createdAt, event.kind, tags, event.content)
    }

    @Test
    fun anotherDevicesFreshKeyPackageIsANewSignInOnlyAfterTheFirstCheck() =
        runBlocking {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            a.groups.start()
            val own = a.publish()
            // The first check returns only this device's slot: anything later is new.
            assertTrue(check(a, listOf(own)).signIns.isEmpty())
            val other = b.publish()
            val listed = check(a, listOf(own, other)).signIns.single()
            assertEquals(b.slot(), listed.slot)
            assertFalse(listed.beforeThisDevice)
            assertEquals(DeviceGroupSignIns.State.PROMPT, listed.state)
            assertEquals(MarmotDeviceGroupManager.SignInClass.NEW_SIGN_IN, listed.kind)
            assertTrue(listed.signedIn)
        }

    @Test
    fun aSlotTheFirstCheckReturnedWasSignedInBefore() =
        runBlocking {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            a.groups.start()
            val listed = check(a, listOf(a.publish(), b.publish())).signIns.single()
            assertTrue(listed.beforeThisDevice)
            assertEquals(MarmotDeviceGroupManager.SignInClass.ALREADY_SIGNED_IN, listed.kind)
        }

    @Test
    fun deletedStaleInvalidAndLegacyPublicationsRaiseNothing() =
        runBlocking {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            a.groups.start()
            check(a, listOf(a.publish()))
            val other = b.publish()
            // Deleted by id.
            val deletion = b.signer.sign(DeletionRequestEvent.buildForVersionOnly(listOf(other)))
            assertTrue(check(a, listOf(other, deletion)).signIns.isEmpty())
            // Stale: published more than 30 days before the check.
            val stale = resign(b, other, createdAt = now - KeyPackageUtils.FRESH_SECONDS - 10)
            assertTrue(check(a, listOf(stale)).signIns.isEmpty())
            // Invalid: content that is no KeyPackage.
            val tags = other.tags
            val broken: KeyPackageEvent = b.signer.sign(now, other.kind, tags, Base64.encode(ByteArray(40)))
            assertTrue(check(a, listOf(broken)).signIns.isEmpty())
        }

    @Test
    fun aCompleteReadThatFindsNothingSignsItOutAndTheListSurvivesARestart() =
        runBlocking {
            val keys = KeyPair()
            val store = InMemoryDeviceGroupSignInStore()
            val a = Device(keys, store)
            val b = Device(keys)
            a.groups.start()
            val own = a.publish()
            check(a, listOf(own))
            val other = b.publish()
            check(a, listOf(own, other))
            a.signIns.notNow(b.slot())
            // An incomplete read proves nothing missing.
            assertTrue(check(a, listOf(own), complete = false).signIns.single().signedIn)
            val gone = check(a, listOf(own)).signIns.single()
            assertFalse(gone.signedIn)
            assertEquals(DeviceGroupSignIns.State.NOT_NOW, gone.state)
            // A restart reads the same list, answer and mark included.
            val restarted = DeviceGroupSignIns(a.manager, store).signIns().single()
            assertEquals(b.slot(), restarted.slot)
            assertFalse(restarted.signedIn)
            assertEquals(DeviceGroupSignIns.State.NOT_NOW, restarted.state)
            // Back again: signed in, the answer stands.
            val back = check(a, listOf(own, other)).signIns.single()
            assertTrue(back.signedIn)
            assertEquals(DeviceGroupSignIns.State.NOT_NOW, back.state)
        }

    @Test
    fun aKeyPackageThisDeviceDidNotMakeInItsSlotIsReplacedAndWarns() =
        runBlocking {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            a.groups.start()
            val own = a.publish()
            val first = check(a, listOf(own))
            assertTrue(first.ownSlot.isEmpty)
            assertTrue(a.signIns.compromiseWarning(now).isEmpty())
            // Someone with the account key publishes another device's KeyPackage into this device's slot, later.
            val planted = resign(b, b.publish(), slot = a.slot(), createdAt = own.createdAt + 1)
            val result = check(a, listOf(own, planted))
            assertEquals(setOf(1), result.ownSlot.republish)
            assertTrue(result.ownSlot.deleteById.isEmpty())
            assertTrue(result.signIns.isEmpty())
            val warning = a.signIns.compromiseWarning(now).single()
            assertEquals(SignInBook.Reason.FOREIGN_KEY_PACKAGE, warning.reason)
            assertEquals(planted.keyPackageRef(), warning.keyPackageRef)
            // Dismissed: closed until something new; the same KeyPackage found again does not reopen it.
            a.signIns.dismissCompromiseWarning(now)
            assertTrue(a.signIns.compromiseWarning(now).isEmpty())
            check(a, listOf(own, planted))
            assertTrue(a.signIns.compromiseWarning(now).isEmpty())
            // A copy of this device's own KeyPackage, republished later, is replaced but never warns.
            val copy = resign(b, own, createdAt = own.createdAt + 5)
            val copied = check(a, listOf(copy))
            assertTrue(copied.ownSlot.isEmpty)
            // One dated past what this device would sign is deleted by id.
            val ahead = resign(b, b.publish(), slot = a.slot(), createdAt = now + 3600)
            val aheadResult = check(a, listOf(own, ahead)).ownSlot
            assertEquals(listOf(ahead.id), aheadResult.deleteById.map { it.id })
            // A newer KeyPackage of ours cannot outrank it, so it is replaced only once a relay took the deletion.
            assertTrue(aheadResult.republish.isEmpty(), "nothing is republished while the far-future one stands")
            assertEquals(setOf(1), aheadResult.republishAfterDeletion)
        }

    @Test
    fun thisDevicesOwnKeyPackageInAnotherSlotIsNoSignIn() =
        runBlocking {
            val a = Device(KeyPair())
            a.groups.start()
            val own = a.publish()
            check(a, listOf(own))
            // A KeyPackage this device minted, in a slot it no longer calls its own (a reset that kept its trust).
            val elsewhere = resign(a, own, slot = "ab".repeat(32), createdAt = own.createdAt + 1)
            val result = check(a, listOf(own, elsewhere))
            assertTrue(result.signIns.isEmpty(), "a KeyPackage carrying a key this device holds is this device's")
        }

    @Test
    fun aBookFirstReadOutsideACheckStillWaitsADayBeforeRefilling() =
        runBlocking {
            val a = Device(KeyPair())
            a.groups.start()
            a.publish()
            // The devices screen reads the list before the first check runs.
            assertTrue(a.signIns.signIns().isEmpty())
            assertTrue(a.signIns.compromiseWarning(now).isEmpty())
            assertFalse(check(a, emptyList()).ownSlot.refill, "a new book waits a day")
        }

    @Test
    fun anEmptiedSlotIsRefilledAtMostOnceADay() =
        runBlocking {
            val a = Device(KeyPair())
            a.groups.start()
            a.publish()
            // A new book waits a day.
            assertFalse(check(a, emptyList()).ownSlot.refill)
            val later = now + DeviceGroupSignIns.SLOT_REFILL_MIN_AGE_SECS
            assertTrue(check(a, emptyList(), at = later).ownSlot.refill)
            a.signIns.ownSlotRefilled(later)
            assertFalse(check(a, emptyList(), at = later + 60).ownSlot.refill)
            // An incomplete read never shows the slot empty.
            assertFalse(check(a, emptyList(), complete = false, at = later + 2 * DeviceGroupSignIns.SLOT_REFILL_MIN_AGE_SECS).ownSlot.refill)
        }

    @Test
    fun rejectingASignInWarnsOnceAndTheFirstTrustedRosterCountsAsSeen() =
        runBlocking {
            val (a, b, _) = linkedPair()
            val stranger = "99".repeat(32)
            val reject = assertNotNull(a.signIns.reject(stranger, now + 5))
            b.manager.ingest(assertNotNull(a.groups.applyStaged(reject).event).signedEvent)
            val warning = a.signIns.compromiseWarning(now).single()
            assertEquals(SignInBook.Reason.REJECTED_SIGN_IN, warning.reason)
            assertEquals(stranger, warning.slot)
            // B's warning shows it too: a not_me rejection its roster gained after it trusted the group.
            assertEquals(
                stranger,
                b.signIns
                    .compromiseWarning(now)
                    .single()
                    .slot,
            )
            a.signIns.dismissCompromiseWarning(now)
            assertTrue(a.signIns.compromiseWarning(now).isEmpty())
            // B's is its own.
            assertEquals(1, b.signIns.compromiseWarning(now).size)

            // A device whose first roster already holds the rejection counts it as seen.
            val c = Device(a.keys)
            c.groups.start()
            val linked = pair(a, c)
            val add = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), c.slot(), "C", now + 10)
            val applied = a.groups.applyStaged(add)
            b.manager.ingest(assertNotNull(applied.event).signedEvent)
            assertIs<MarmotIngestResult.JoinedGroup>(c.manager.ingest(assertNotNull(applied.welcome).giftWrapEvent))
            assertTrue(c.signIns.compromiseWarning(now).isEmpty())
        }

    @Test
    fun aSiblingLinkedElsewhereShowsSoUntilDismissed() =
        runBlocking {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val c = Device(keys)
            a.groups.start()
            b.groups.start()
            c.groups.start()
            // B lists C as a new sign-in; then A links C; B, linked with A, sees it linked elsewhere.
            val linkedB = pair(a, b)
            val founding = a.groups.approve(linkedB.link, Base64.decode(linkedB.keyPackage.content), b.slot(), "B", now)
            val welcome = assertNotNull(a.groups.applyStaged(founding).welcome)
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
            a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
            val bOwn = b.publish()
            check(b, listOf(bOwn))
            val cKp = c.publish()
            assertEquals(DeviceGroupSignIns.State.PROMPT, check(b, listOf(bOwn, cKp)).signIns.single().state)
            val linkedC = pair(a, c)
            val add = a.groups.approve(linkedC.link, Base64.decode(linkedC.keyPackage.content), c.slot(), "C", now)
            b.manager.ingest(assertNotNull(a.groups.applyStaged(add).event).signedEvent)
            val elsewhere = b.signIns.signIns().single()
            assertEquals(DeviceGroupSignIns.State.LINKED_ELSEWHERE, elsewhere.state)
            b.signIns.dismiss(c.slot())
            assertTrue(b.signIns.signIns().isEmpty())
            // A, which linked it, never lists it.
            assertTrue(a.signIns.signIns().isEmpty())
        }

    /**
     * A sign-in that publishes `0x0001` and `0x0020` is one device, listed by its primary slot; one
     * whose read shows only its `0x0020` KeyPackage is still a sign-in, listed by that slot (MDK
     * `sign_ins.rs`: an unpaired fresh secondary is `Unrecognized`, never dropped as a secondary).
     */
    @Test
    fun aSignInWithASecondarySuiteIsListedOnceAndAnUnpairedSecondaryStillCounts() =
        runBlocking {
            val keys = KeyPair()
            val a = Device(keys)
            a.groups.start()
            val own = a.publish()
            assertTrue(check(a, listOf(own)).signIns.isEmpty())

            val e = Device(keys)
            e.manager.supportedCiphersuites = listOf(MlsCiphersuite.DEFAULT.id, MlsCiphersuite.PQ.id)
            val primary = e.publish()
            val secondary = e.manager.generateKeyPackageEvent(emptyList(), MlsCiphersuite.PQ)
            assertEquals(KeyPackageSlots.deriveSuiteSlotHex(e.slot(), MlsCiphersuite.PQ.id), secondary.dTag())
            assertEquals(listOf(e.slot()), check(a, listOf(own, primary, secondary)).signIns.map { it.slot })

            val f = Device(keys)
            f.manager.supportedCiphersuites = listOf(MlsCiphersuite.DEFAULT.id, MlsCiphersuite.PQ.id)
            f.publish()
            val onlySecondary = f.manager.generateKeyPackageEvent(emptyList(), MlsCiphersuite.PQ)
            val listed = check(a, listOf(own, primary, secondary, onlySecondary)).signIns
            assertEquals(setOf(e.slot(), onlySecondary.dTag()), listed.map { it.slot }.toSet())
            assertTrue(listed.all { it.kind == MarmotDeviceGroupManager.SignInClass.NEW_SIGN_IN })
        }

    @Test
    fun aSecondarySlotOfARosterDeviceCountsAsItOnlyWhenItsLeafListsTheSuite() =
        runBlocking {
            val (a, b, _) = linkedPair()
            val own = a.publish()
            check(a, listOf(own))
            // B's leaf lists only 0x0001, so a 0x0020 KeyPackage in the slot derived from B's is not B's.
            val x = Device(a.keys)
            x.manager.supportedCiphersuites = listOf(MlsCiphersuite.DEFAULT.id, MlsCiphersuite.PQ.id)
            x.publish()
            val pq = x.manager.generateKeyPackageEvent(emptyList(), MlsCiphersuite.PQ)
            val planted = resign(x, pq, slot = KeyPackageSlots.deriveSuiteSlotHex(b.slot(), MlsCiphersuite.PQ.id))
            assertEquals(listOf(planted.dTag()), check(a, listOf(own, planted)).signIns.map { it.slot })
        }

    @Test
    fun deviceSettingsChangeOneBitAndKeepTheRest() =
        runBlocking {
            val (a, b, _) = linkedPair()
            val before = assertNotNull(a.groups.roster()!!.device(b.slot()))
            assertTrue(before.addToAllChats && before.bringHistory && !before.keepWhileInactive)
            val staged = assertNotNull(a.groups.stageDeviceSettings(b.slot(), keepWhileInactive = true))
            b.manager.ingest(assertNotNull(a.groups.applyStaged(staged).event).signedEvent)
            for (d in listOf(a, b)) {
                val entry = assertNotNull(d.groups.roster()!!.device(b.slot()))
                assertTrue(entry.keepWhileInactive)
                assertTrue(entry.addToAllChats && entry.bringHistory)
                assertEquals(before.label, entry.label)
            }
            assertEquals(null, a.groups.stageDeviceSettings(b.slot(), keepWhileInactive = true))
            val off = assertNotNull(b.groups.stageDeviceSettings(b.slot(), addToAllChats = false, bringHistory = false))
            a.manager.ingest(assertNotNull(b.groups.applyStaged(off).event).signedEvent)
            assertEquals(
                DeviceEntryV1.KEEP_WHILE_INACTIVE,
                a.groups
                    .roster()!!
                    .device(b.slot())!!
                    .settings,
            )
            // Kept for recovery like a rename.
            assertTrue(b.groups.keptEdits().any { it.first == b.slot() })
        }

    @Test
    fun theScheduleWaitsFiveToFortyFiveSecondsThenSixHours() {
        repeat(50) { seed ->
            val s = SignInCheckSchedule(Random(seed))
            assertFalse(s.nudge(0))
            s.started(1000)
            val first = assertNotNull(s.dueAt)
            assertTrue(first in 1005..1045, "first at $first")
            s.ran(first, reached = true)
            val next = assertNotNull(s.dueAt) - first
            assertTrue(next in SignInCheckSchedule.INTERVAL_SECS..SignInCheckSchedule.INTERVAL_SECS + SignInCheckSchedule.INTERVAL_JITTER_SECS)
            // A nudge right after a check waits a minute; later, it is due at once.
            assertTrue(s.nudge(first + 1))
            assertEquals(first + 60, s.dueAt)
            s.ran(first + 60, reached = false)
            assertTrue(assertNotNull(s.dueAt) - (first + 60) in 600L..720L)
            s.ran(first + 1000, reached = true, complete = false)
            assertTrue(assertNotNull(s.dueAt) - (first + 1000) in 3600L..4200L)
        }
    }

    @Test
    fun theSignInBookKeepsItsLayout() {
        val book =
            SignInBook(
                entries = listOf(SignInBook.Entry("01".repeat(32), "wn", 5, 6, beforeThisDevice = true, signedIn = false, notNow = true, dismissed = false)),
                warning =
                    listOf(
                        SignInBook.WarningItem(SignInBook.Reason.REJECTED_SIGN_IN, "02".repeat(32), null, 7, 0),
                        SignInBook.WarningItem(SignInBook.Reason.FOREIGN_KEY_PACKAGE, "03".repeat(32), "04".repeat(32), 8, 9),
                    ),
                baselineGroup = "05".repeat(32),
                heldKeys = listOf(SignInBook.HeldKey("06".repeat(32), 10)),
                lastRefill = 11,
            )
        val bytes = book.encode()
        assertEquals(book, SignInBook.decode(bytes))
        // Version 1, frozen: a change here breaks every device that saved one.
        assertEquals(
            "0134010101010101010101010101010101010101010101010101010101010101010102776e00000000000000050000000000000006054085" +
                "0102020202020202020202020202020202020202020202020202020202020202020000000000000000070000000000000000020303030303" +
                "0303030303030303030303030303030303030303030303030303030120040404040404040404040404040404040404040404040404040404" +
                "0404040404000000000000000800000000000000090120050505050505050505050505050505050505050505050505050505050505050528" +
                "0606060606060606060606060606060606060606060606060606060606060606000000000000000a000000000000000b",
            bytes.toHexKey(),
        )
        assertEquals(SignInBook(), SignInBook.decode(SignInBook().encode()))
    }

    @Test
    fun theReceivedInventoryKeepsItsLayout() {
        val inventory = ReceivedInventory(2, 3, 1, 99, setOf("aa".repeat(32), "bb".repeat(32)))
        val bytes = inventory.encode()
        assertEquals(inventory, ReceivedInventory.decode(bytes))
        assertEquals(1, TlsReader(bytes).readUint8())
        assertEquals(
            "0100000000000000020000000000000003000000000000000100000000000000634042" +
                "20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa20bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            bytes.toHexKey(),
        )
    }

    // ---- linking harness, as DeviceGroupChatsTest's ----

    private class Linked(
        val link: ConfirmedLink,
        val keyPackage: KeyPackageEvent,
    )

    private suspend fun pair(
        a: Device,
        b: Device,
    ): Linked {
        val kp = b.publish()
        val kpRef = KeyPackageUtils.decodeKeyPackage(Base64.decode(kp.content)).reference().toHexKey()
        val account = b.signer.pubKey
        val newDevice = NewDevicePairing.start(account, kp.id, kpRef, now)
        val existing = ExistingDevicePairing(account, a.slot())
        existing.receive(newDevice.requestMessage, now, now)
        val answer = existing.answer(newDevice.sessionId, ExistingDevicePairing.PublishedKeyPackage(kp.id, kpRef), now)
        val reveal = assertIs<NewDevicePairing.Event.Reveal>(newDevice.receive(answer, now)).reveal
        existing.receive(reveal, now, now)
        val (groupId, key) = a.groups.confirmTarget()
        newDevice.receive(existing.confirmLink(newDevice.sessionId, groupId, key, now), now)
        val linked = assertIs<NewDevicePairing.Confirmation.Linked>(newDevice.confirmMatch(now))
        b.groups.recordLink(linked.link, now)
        assertIs<ExistingDevicePairing.Event.Linked>(existing.receive(linked.confirm, now, now))
        return Linked(linked.link, kp)
    }

    private suspend fun linkedPair(): Triple<Device, Device, String> {
        val keys = KeyPair()
        val a = Device(keys)
        val b = Device(keys)
        a.groups.start()
        b.groups.start()
        val linked = pair(a, b)
        val founding = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), b.slot(), "B", now)
        val welcome = assertNotNull(a.groups.applyStaged(founding).welcome)
        assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
        a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
        return Triple(a, b, founding.nostrGroupId)
    }
}
