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

import com.vitorpamplona.marmot.OutboundGroupEvent
import com.vitorpamplona.marmot.appComponents.DeviceStatusV1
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
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The device group's clocks as `device-group.md` and MDK 0.24.0 keep them: the "caught up" inactivity
 * clocks (paused while behind, restarted after a 24 h gap), per-epoch sender claims that survive a
 * restart, sibling Welcome repair timed from when a relay accepted the carrier, and the jitter of
 * heartbeats and linked-device chat Adds (MDK #4459).
 */
@OptIn(ExperimentalEncodingApi::class)
class DeviceGroupTimingTest {
    private val now = 1_800_000_000L
    private val relays = listOf("wss://relay.invalid")
    private val day = 24 * 3600L

    private class Stores(
        val keys: KeyPair,
    ) {
        val mls = SnapshotStateStore()
        val messages = SnapshotMessageStore()
        val bundles = SnapshotBundleStore()
        val trust = InMemoryDeviceGroupTrustStore()
        val privateKeyPackages = InMemoryPrivateKeyPackageStore()
        val epochClaims = InMemoryDeviceGroupEpochClaimsStore()
    }

    private inner class Device(
        val stores: Stores,
        deviceGroups: Boolean = true,
    ) {
        constructor(keys: KeyPair, deviceGroups: Boolean = true) : this(Stores(keys), deviceGroups)

        val signer = NostrSignerInternal(stores.keys)
        val manager =
            MarmotManager(
                signer,
                stores.mls,
                stores.messages,
                stores.bundles,
                publisher = ACCEPTING_RELAY,
                deviceGroupConfig =
                    if (deviceGroups) {
                        MarmotDeviceGroupConfig(stores.trust, stores.privateKeyPackages, relays, epochClaimsStore = stores.epochClaims)
                    } else {
                        null
                    },
            )
        val groups get() = manager.deviceGroups!!

        suspend fun slot(): String = manager.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)

        suspend fun ingest(events: List<OutboundGroupEvent>) = events.map { manager.ingest(it.signedEvent) }

        suspend fun restarted(): Device =
            Device(stores).also {
                it.manager.restoreAll()
                it.groups.start()
            }
    }

    private class Linked(
        val link: ConfirmedLink,
        val keyPackage: KeyPackageEvent,
    )

    private suspend fun pair(
        a: Device,
        b: Device,
    ): Linked {
        val kp = b.manager.generateKeyPackageEvent(relays = emptyList())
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

    private suspend fun linkedPair(): Pair<Device, Device> {
        val keys = KeyPair()
        val a = Device(keys)
        val b = Device(Stores(keys))
        a.groups.start()
        b.groups.start()
        val linked = pair(a, b)
        val add = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), b.slot(), "B", now)
        val welcome = assertNotNull(a.groups.applyStaged(add).welcome)
        assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
        a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
        return a to b
    }

    private suspend fun invite(of: Device): MarmotManager.MemberInvite {
        val kp = of.manager.generateKeyPackageEvent(relays = emptyList())
        return MarmotManager.MemberInvite(of.signer.pubKey, Base64.decode(kp.content), kp.id)
    }

    /** Daily caught-up passes of [device] from [from] to [to], applying the first Commit one stages. */
    private suspend fun passesUntilStaged(
        device: Device,
        from: Long,
        to: Long,
    ): Pair<Long, MarmotDeviceGroupManager.Staged>? {
        var t = from
        while (t <= to) {
            device.groups.stageInactivity(t, fetched = true)?.let { return t to it }
            t += day
        }
        return null
    }

    // ---- 1. the "caught up" inactivity clocks ------------------------------------------------------

    @Test
    fun aQuietSiblingIsMarkedAfterThirtyCaughtUpDaysAndRemovedAfterNinety() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val (markedAt, mark) = assertNotNull(passesUntilStaged(a, now, now + 40 * day))
            assertEquals(now + 30 * day, markedAt, "30 days of caught-up passes from the first one")
            b.manager.ingest(assertNotNull(a.groups.applyStaged(mark).event).signedEvent)
            assertEquals(
                DeviceStatusV1.INACTIVE,
                a.groups
                    .roster()!!
                    .device(b.slot())!!
                    .status,
            )
            val (removedAt, remove) = assertNotNull(passesUntilStaged(a, markedAt + day, now + 100 * day))
            assertEquals(now + 90 * day, removedAt)
            b.manager.ingest(assertNotNull(a.groups.applyStaged(remove).event).signedEvent)
            assertNull(a.groups.roster()!!.device(b.slot()))
            assertTrue(b.groups.trust().unlinked)
        }

    @Test
    fun aGapOfMoreThanADayBetweenCaughtUpPassesRestartsEveryClock() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            assertNull(passesUntilStaged(a, now, now + 20 * day))
            // Closed for 25 hours: the clocks restart at the next caught-up pass.
            val back = now + 20 * day + 25 * 3600
            val (markedAt, _) = assertNotNull(passesUntilStaged(a, back, back + 40 * day))
            assertEquals(back + 30 * day, markedAt)
            assertEquals(
                b.slot(),
                a.groups
                    .roster()!!
                    .devices
                    .first { it.slot != a.slot() }
                    .slot,
            )
        }

    @Test
    fun passesThatAreNotCaughtUpCountNothingAndAClockThatWentBackRestarts() =
        runBlocking<Unit> {
            val (a, _) = linkedPair()
            assertNull(a.groups.stageInactivity(now, fetched = true))
            // Behind for 40 days (still fetching, never caught up): no clock runs.
            var t = now + day
            while (t < now + 40 * day) {
                assertNull(a.groups.stageInactivity(t, fetched = false))
                t += day
            }
            // The first caught-up pass after that gap restarts the clocks.
            assertNull(passesUntilStaged(a, now + 40 * day, now + 69 * day))
            assertNotNull(a.groups.stageInactivity(now + 70 * day, fetched = true))
            // A clock that went back restarts them too.
            val (c, _) = linkedPair()
            assertNull(passesUntilStaged(c, now, now + 29 * day))
            assertNull(c.groups.stageInactivity(now + 29 * day - 3600, fetched = true))
            assertNull(c.groups.stageInactivity(now + 29 * day + 3600, fetched = true))
            assertEquals(
                now + 29 * day - 3600,
                c.groups
                    .trust()
                    .inactivityClock!!
                    .restartedAt,
            )
        }

    @Test
    fun aHeartbeatRestartsItsSendersClockWhenItIsRead() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            assertNull(passesUntilStaged(a, now, now + 10 * day))
            b.groups.heartbeatSent(0)
            // Sent long ago, read on day 10: last activity is its created_at, the clock runs from the read.
            a.ingest(listOf(assertNotNull(b.groups.heartbeatDue(now))))
            val read = TimeUtils.now()
            val clock =
                a.groups
                    .trust()
                    .siblingClocks
                    .single { it.slot == b.slot() }
            assertTrue(clock.clockFrom in (read - 5)..read)
            assertEquals(now, clock.firstSeenAt)
        }

    @Test
    fun aDeviceClearsItsOwnMarkOnceItHasSentAHeartbeatSinceItsClocksRestarted() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val (_, mark) = assertNotNull(passesUntilStaged(a, now, now + 31 * day))
            b.manager.ingest(assertNotNull(a.groups.applyStaged(mark).event).signedEvent)
            // B comes back after 31 days: its first caught-up pass restarts its clocks; its old heartbeat does not count.
            val back = now + 31 * day
            b.groups.heartbeatSent(now)
            assertNull(b.groups.stageInactivity(back, fetched = true))
            b.groups.heartbeatSent(back)
            val clear = assertNotNull(b.groups.stageInactivity(back + 60, fetched = true))
            a.manager.ingest(assertNotNull(b.groups.applyStaged(clear).event).signedEvent)
            assertEquals(
                DeviceStatusV1.ACTIVE,
                a.groups
                    .roster()!!
                    .device(b.slot())!!
                    .status,
            )
            // A sees the clear: B's clock restarts, so A does not mark it again at once.
            assertNull(a.groups.stageInactivity(back + 120, fetched = true))
            assertEquals(
                back + 120,
                a.groups
                    .trust()
                    .siblingClocks
                    .single { it.slot == b.slot() }
                    .clockFrom,
            )
        }

    @Test
    fun theTrustRecordsClocksKeepTheirLayout() {
        val slot = "01".repeat(32)
        val trust =
            DeviceGroupTrust(
                ownSlot = slot,
                siblingClocks = listOf(DeviceGroupTrust.SiblingClock("02".repeat(32), 3, 4, 5, true)),
                inactivityClock = DeviceGroupTrust.InactivityClock(6, 7),
            )
        val bytes = trust.encode()
        assertEquals(trust, DeviceGroupTrust.decode(bytes))
        // Version 3, frozen: version 1's empty fields, version 2's empty move fields, then the clocks.
        assertEquals(
            "03" + slot + "000000" + "00" + "00" + "00" + "00" + "00" + "0000000000000000" + "00" + "00" + "00" + "00" +
                "00" + "00" + "00" +
                "39" + "02".repeat(32) + "0000000000000003" + "0000000000000004" + "0000000000000005" + "01" +
                "01" + "0000000000000006" + "0000000000000007" + "00",
            bytes.toHexKey(),
        )
        // With no clocks the record keeps its older version.
        assertEquals(1, DeviceGroupTrust(slot).encode()[0].toInt())
        assertFails { DeviceGroupTrust.decode(bytes + byteArrayOf(0)) }
    }

    // ---- 2. per-epoch sender claims across a restart -----------------------------------------------

    @Test
    fun anOlderEpochsMessageStillReadsItsSenderAfterARestart() =
        runBlocking<Unit> {
            val (a0, b) = linkedPair()
            val handOffs = b.groups.topUpSiblings(now)
            assertNotNull(a0.groups.applyStaged(a0.groups.stageAnnouncement("a2".repeat(32))).event)
            assertNotNull(a0.groups.applyStaged(a0.groups.stageAnnouncement("a3".repeat(32))).event)
            // A restarts before it reads B's hand-offs, sent two epochs back.
            val a = a0.restarted()
            a.ingest(handOffs)
            assertEquals(MarmotDeviceGroupManager.STOCK_TARGET, a.groups.heldFrom(b.slot(), now))
        }

    @Test
    fun theEpochClaimsRecordKeepsItsLayout() {
        val claims =
            DeviceGroupEpochClaims(
                nostrGroupId = "0a".repeat(32),
                epochs = listOf(DeviceGroupEpochClaims.Epoch(5, mapOf(0 to "0b".repeat(32), 2 to "0c".repeat(32)))),
            )
        val bytes = claims.encode()
        assertEquals(claims, DeviceGroupEpochClaims.decode(bytes))
        assertEquals(
            "01" + "20" + "0a".repeat(32) + "4052" + "0000000000000005" + "4048" +
                "00000000" + "0b".repeat(32) + "00000002" + "0c".repeat(32),
            bytes.toHexKey(),
        )
        assertFails { DeviceGroupEpochClaims.decode(bytes + byteArrayOf(0)) }
    }

    // ---- 3. sibling Welcome repair timed from acceptance -------------------------------------------

    @Test
    fun aRepairIsTimedFromWhenARelayAcceptedTheCarrier() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = Device(KeyPair(), deviceGroups = false)
            val built = TimeUtils.now() - 3000
            a.ingest(b.groups.topUpSiblings(built))
            val chat = "a9".repeat(32)
            val created = a.groups.createChat(chat, relays, null, listOf(invite(c)), built)
            // The founder's implicit accept goes out ahead of the Welcomes: the carrier is last.
            val carrier = created.deviceGroupEvents.last()
            // No relay has answered yet: the carrier's outcome is unresolved, so no other goes out.
            b.groups.heartbeatSent(0)
            a.ingest(listOf(assertNotNull(b.groups.heartbeatDue(built + 700))))
            assertTrue(a.groups.siblingWelcomeRepairs(built + 800).isEmpty(), "unresolved")
            // A relay took it 500 s after it was built: the target must run 600 s after that.
            a.groups.onDeviceGroupEventPublished(carrier.signedEvent.id, accepted = true, at = built + 500)
            assertTrue(a.groups.siblingWelcomeRepairs(built + 1000).isEmpty(), "B ran 200 s after acceptance only")
            b.groups.heartbeatSent(0)
            a.ingest(listOf(assertNotNull(b.groups.heartbeatDue(built + 1100))))
            val again = a.groups.siblingWelcomeRepairs(built + 1200).single()
            // The fresh carrier counts from its own acceptance; until then nothing else goes out.
            assertTrue(a.groups.siblingWelcomeRepairs(built + 1300).isEmpty())
            a.groups.onDeviceGroupEventPublished(again.signedEvent.id, accepted = true, at = built + 1250)
            assertTrue(a.groups.siblingWelcomeRepairs(built + 1400).isEmpty())
            b.ingest(listOf(again))
            assertTrue(b.manager.groupManager.isMember(chat))
        }

    @Test
    fun aCarrierNoRelayAcceptedLeavesTheInitialDeliveryOwed() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = Device(KeyPair(), deviceGroups = false)
            val built = TimeUtils.now() - 100
            a.ingest(b.groups.topUpSiblings(built))
            val chat = "b9".repeat(32)
            val carrier =
                a.groups
                    .createChat(chat, relays, null, listOf(invite(c)), built)
                    .deviceGroupEvents
                    .last() // after the founder's implicit accept
            a.groups.onDeviceGroupEventPublished(carrier.signedEvent.id, accepted = false, at = built + 1)
            // The carrier stays owed in the outbox, which sends it again: no second carrier meanwhile.
            assertTrue(a.groups.siblingWelcomeRepairs(built + 2).isEmpty())
            assertTrue(a.groups.peekOutbox().any { it.signedEvent.id == carrier.signedEvent.id })
            // Once it left the outbox unaccepted, no time is recorded: the Welcome goes again without waiting for B.
            a.groups.ackOutbox(listOf(carrier.signedEvent.id))
            val again = a.groups.siblingWelcomeRepairs(built + 2).single()
            assertEquals(
                0L,
                a.stores.privateKeyPackages
                    .load()!!
                    .repairs
                    .single()
                    .publishedAt,
            )
            b.ingest(listOf(again))
            assertTrue(b.manager.groupManager.isMember(chat))
        }

    // ---- 4. jitter (MDK #4459) ---------------------------------------------------------------------

    @Test
    fun heartbeatsGoOutSixtyOneToSeventyFiveMinutesApart() =
        runBlocking<Unit> {
            val (a, _) = linkedPair()
            a.groups.heartbeatSent(now)
            assertNull(a.groups.heartbeatDue(now + DeviceHeartbeat.INTERVAL_SECS + MarmotDeviceGroupManager.HEARTBEAT_JITTER_MIN_SECS - 1))
            assertNotNull(a.groups.heartbeatDue(now + DeviceHeartbeat.INTERVAL_SECS + MarmotDeviceGroupManager.HEARTBEAT_JITTER_MAX_SECS))
            // The jitter sampled for one heartbeat holds until the next is sent.
            val due = (0L..900L).map { a.groups.heartbeatDue(now + 3600 + it) != null }
            assertEquals(due.sorted(), due, "due from one point on, never flapping")
            // A clock that went back sends at once.
            assertNotNull(a.groups.heartbeatDue(now - 1))
        }

    @Test
    fun aHeartbeatSentInAnotherDeviceGroupIsNoneSentHere() =
        runBlocking<Unit> {
            val (a0, _) = linkedPair()
            val beat = assertNotNull(a0.groups.heartbeatDue(now))
            a0.groups.heartbeatSent(beat, now)
            assertEquals(beat.nostrGroupId, a0.groups.trust().lastHeartbeatGroup)
            assertNull(a0.groups.heartbeatDue(now + 60))
            // Its last heartbeat went to a group it has since moved out of: it has sent none here.
            a0.stores.trust.save(a0.groups.trust().copy(lastHeartbeatGroup = "ee".repeat(32)))
            val a = a0.restarted()
            assertNotNull(a.groups.heartbeatDue(now + 60))
            // A heartbeat of another group does not count as sent here.
            a.groups.heartbeatSent(beat.copy(nostrGroupId = "ee".repeat(32)), now + 60)
            assertNotNull(a.groups.heartbeatDue(now + 120))
        }

    @Test
    fun aNewDeviceIsAddedToOneChatPerPassWithACooldown() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(Stores(keys))
            a.groups.start()
            b.groups.start()
            val c = Device(KeyPair(), deviceGroups = false)
            val chats = listOf("f1".repeat(32), "f2".repeat(32), "f3".repeat(32))
            chats.forEach { chat ->
                a.manager.createCurrentProfileGroup(chat, relays, null)
                c.manager.ingest(
                    a.manager
                        .addMemberInvites(chat, listOf(invite(c)), emptyList())
                        .second
                        .single()
                        .giftWrapEvent,
                )
            }
            val linked = pair(a, b)
            val founding = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), b.slot(), "B", now)
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(assertNotNull(a.groups.applyStaged(founding).welcome).giftWrapEvent))
            a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
            a.ingest(b.groups.topUpSiblings(now))
            // A's invitation decisions reach B before the Adds (mdk#3556).
            a.groups.ackOutbox(a.groups.broadcastDue(now, start = true).map { it.signedEvent.id })

            val first = a.groups.pacedAddNewDeviceToChats(b.slot(), now)
            assertEquals(1, first.size)
            val next = assertNotNull(a.groups.nextLinkedChatAddAt())
            assertTrue(next in (now + MarmotDeviceGroupManager.LINKED_ADD_COOLDOWN_MIN_SECS)..(now + MarmotDeviceGroupManager.LINKED_ADD_COOLDOWN_MAX_SECS))
            assertTrue(a.groups.pacedAddNewDeviceToChats(b.slot(), next - 1).isEmpty(), "cooling down")
            assertEquals(1, a.groups.pacedAddNewDeviceToChats(b.slot(), next).size)
            assertEquals(1, a.groups.pacedAddNewDeviceToChats(b.slot(), now + 100).size)
            assertTrue(a.groups.pacedAddNewDeviceToChats(b.slot(), now + 200).isEmpty(), "every chat holds B")
            assertNull(a.groups.nextLinkedChatAddAt())
        }
}
