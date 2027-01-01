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
import com.vitorpamplona.marmot.appComponents.DeviceTagV1
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.appComponents.RejectionReasonV1
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.MarmotPublisher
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
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.NormalizedRelayUrl
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The device lifecycle against MDK 0.24 (`device-group.md` "Removing a device", "Signing out",
 * "Answers", "Joining"): an unlinked device acts for the account no more; a removal decision is kept
 * and made again; every sibling removes a gone device from its chats, by the keys it kept after the
 * `removed` record went; the decider deletes the removed device's slots; sign-out needs another active
 * device and tells which chats its siblings take it out of; a rejection is committed again; a link
 * KeyPackage carries no tag; a rename waits while the device group is busy.
 */
@OptIn(ExperimentalEncodingApi::class)
class DeviceGroupLifecycleTest {
    private val now = 1_800_000_000L
    private val relays = listOf("wss://relay.invalid")

    private class Relay : MarmotPublisher {
        var accept = true

        override suspend fun publish(
            event: Event,
            relays: Set<NormalizedRelayUrl>,
        ): Boolean = accept
    }

    private inner class Device(
        keys: KeyPair,
        deviceGroups: Boolean = true,
    ) {
        val signer = NostrSignerInternal(keys)
        val relay = Relay()
        val epochClaims = InMemoryDeviceGroupEpochClaimsStore()
        val manager =
            MarmotManager(
                signer,
                SnapshotStateStore(),
                SnapshotMessageStore(),
                SnapshotBundleStore(),
                publisher = relay,
                deviceGroupConfig = if (deviceGroups) MarmotDeviceGroupConfig(InMemoryDeviceGroupTrustStore(), InMemoryPrivateKeyPackageStore(), relays, epochClaimsStore = epochClaims) else null,
            )
        val groups get() = manager.deviceGroups!!

        suspend fun slot(): String = manager.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)

        suspend fun ingest(events: List<OutboundGroupEvent>) = events.map { manager.ingest(it.signedEvent) }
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

    /** Links [b] through [a], every device in [others] applying each Commit. */
    private suspend fun link(
        a: Device,
        b: Device,
        label: String,
        others: List<Device> = emptyList(),
    ): String {
        b.groups.start()
        val linked = pair(a, b)
        val add = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), b.slot(), label, now)
        val applied = a.groups.applyStaged(add)
        applied.event?.let { e -> others.forEach { it.manager.ingest(e.signedEvent) } }
        assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(assertNotNull(applied.welcome).giftWrapEvent))
        val first = assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent
        (others + a).forEach { it.manager.ingest(first) }
        return add.nostrGroupId
    }

    private suspend fun linkedPair(): Triple<Device, Device, String> {
        val keys = KeyPair()
        val a = Device(keys)
        val b = Device(keys)
        a.groups.start()
        return Triple(a, b, link(a, b, "B"))
    }

    private suspend fun invite(of: Device): MarmotManager.MemberInvite {
        val kp = of.manager.generateKeyPackageEvent(relays = emptyList())
        return MarmotManager.MemberInvite(of.signer.pubKey, Base64.decode(kp.content), kp.id)
    }

    /** [a] creates a chat with [c], every sibling in [siblings] joining through its sibling Welcome. */
    private suspend fun chatWith(
        a: Device,
        c: Device,
        siblings: List<Device>,
        id: String,
    ): String {
        siblings.forEach { a.ingest(it.groups.topUpSiblings(now)) }
        val created = a.groups.createChat(id, relays, GroupProfileV1("chat", ""), listOf(invite(c)), now)
        assertTrue(created.missing.isEmpty())
        assertIs<MarmotIngestResult.JoinedGroup>(
            c.manager.ingest(
                created.result.welcomes
                    .single()
                    .giftWrapEvent,
            ),
        )
        siblings.forEach {
            it.ingest(created.deviceGroupEvents)
            assertTrue(it.manager.groupManager.isMember(id))
        }
        return id
    }

    @Test
    fun anUnlinkedDeviceSendsNothingPublishesNothingAndJoinsNoWelcome() =
        runBlocking<Unit> {
            val (a, b, deviceGroup) = linkedPair()
            val c = Device(KeyPair(), deviceGroups = false)
            val chat = chatWith(a, c, listOf(b), "d1".repeat(32))
            val spare = b.manager.generateKeyPackageEvent(relays = emptyList())

            val remove = a.groups.stageRemoveDevice(b.slot(), now)
            a.groups.applyStaged(remove)
            b.groups.processCommit(deviceGroup, remove.framedCommitBytes)
            assertTrue(b.manager.isUnlinkedDevice())

            // No message and no Commit in any group, no KeyPackage, its slot included.
            assertFailsWith<MarmotDeviceUnlinkedException> { b.manager.buildTextMessage(chat, "still here") }
            assertFailsWith<MarmotDeviceUnlinkedException> { b.manager.generateKeyPackageEvent(relays = emptyList()) }
            assertTrue(b.manager.rotateConsumedKeyPackages(relays = emptyList()).isEmpty())
            assertTrue(b.manager.replaceStaleKeyPackages(relays = emptyList()).isEmpty())
            // Its periodic refresh is off too, and never falls due, so a refresh timer sleeps.
            assertTrue(b.manager.refreshAgedKeyPackages(relays = emptyList(), now = now + 30 * 24 * 3600L).isEmpty())
            assertNull(b.manager.nextKeyPackageRefreshAt())
            assertTrue(b.groups.peekOutbox().isEmpty())
            // Nor does it upgrade a chat by ReInit or ask for offers.
            assertTrue(
                b.manager.reInit
                    .advance(now)
                    .isEmpty(),
            )
            assertFailsWith<MarmotDeviceUnlinkedException> { b.manager.reInit.requestUpgrade(chat, now = now) }

            // No Welcome, even one built from a KeyPackage it published before.
            val chat2 = "d2".repeat(32)
            c.manager.createCurrentProfileGroup(chat2, relays, GroupProfileV1("c's", ""))
            val (_, welcomes) = c.manager.addMemberInvites(chat2, listOf(MarmotManager.MemberInvite(b.signer.pubKey, Base64.decode(spare.content), spare.id)), emptyList())
            assertFalse(b.manager.ingest(welcomes.single().giftWrapEvent) is MarmotIngestResult.JoinedGroup)
            assertFalse(b.manager.groupManager.isMember(chat2))

            // It links again only as a new sign-in, after deleting its local state.
            val link = ConfirmedLink("01".repeat(32), "02".repeat(32), "03".repeat(32), "04".repeat(16), "05".repeat(32), a.slot())
            assertFailsWith<IllegalStateException> { b.groups.recordLink(link, now) }
        }

    @Test
    fun anUnlinkedDeviceForgetsTheDeviceGroupsEpochClaims() =
        runBlocking<Unit> {
            val (a, b, deviceGroup) = linkedPair()
            assertNotNull(b.epochClaims.load())

            val remove = a.groups.stageRemoveDevice(b.slot(), now)
            a.groups.applyStaged(remove)
            b.groups.processCommit(deviceGroup, remove.framedCommitBytes)
            assertTrue(b.manager.isUnlinkedDevice())
            // The sender claims named the account's devices in a group this device is out of.
            assertNull(b.epochClaims.load())
        }

    @Test
    fun aRemovalDecisionIsKeptKeepsTheDeviceOutOfAddsAndIsMadeAgain() =
        runBlocking<Unit> {
            val (a, b, _) = linkedPair()
            val c = Device(KeyPair(), deviceGroups = false)
            a.ingest(b.groups.topUpSiblings(now))

            // The removal is decided, its Commit never lands (a fork dropped it): B stays listed.
            a.groups.stageRemoveDevice(b.slot(), now)
            assertTrue(a.groups.roster()!!.device(b.slot()) != null)

            // While the removal is pending, a new chat does not take B in.
            val created = a.groups.createChat("d3".repeat(32), relays, null, listOf(invite(c)), now)
            assertTrue(created.deviceGroupEvents.isEmpty(), "no sibling Welcome for a device being removed")
            assertFalse(b.slot() in created.missing)

            // The next pass makes the removal again, with the decision's time.
            val again = assertNotNull(a.groups.stageRemovalRedrive(now + 60))
            a.groups.applyStaged(again)
            val roster = a.groups.roster()!!
            assertNull(roster.device(b.slot()))
            assertEquals(now, roster.rejectedSlot(b.slot())!!.rejectedAt)
            // The decision stays once the roster no longer lists the slot; nothing more is due.
            assertTrue(
                a.groups
                    .trust()
                    .removalDecisions
                    .any { it.slot == b.slot() },
            )
            assertNull(a.groups.stageRemovalRedrive(now + 120))
        }

    @Test
    fun theDeciderDeletesTheRemovedDevicesSlotsUntilARelayTakesTheDeletion() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val d = Device(keys)
            a.groups.start()
            val deviceGroup = link(a, b, "B")
            link(a, d, "D", others = listOf(b))

            val remove = a.groups.stageRemoveDevice(b.slot(), now)
            val event = assertNotNull(a.groups.applyStaged(remove).event)
            d.manager.ingest(event.signedEvent)
            b.groups.processCommit(deviceGroup, remove.framedCommitBytes)

            val due = a.groups.removedSlotDeletionsDue(now).single()
            assertEquals(b.slot(), due.slot)
            // Stamped ahead, as the removed device's clock may run ahead.
            assertEquals(now + KeyPackageUtils.MAX_FUTURE_SKEW_SECONDS, due.event.createdAt)
            val addresses =
                due.event.tags
                    .filter { it[0] == "a" }
                    .map { it[1] }
            assertTrue("${KeyPackageEvent.KIND}:${a.signer.pubKey}:${b.slot()}" in addresses)
            assertTrue("${KeyPackageEvent.KIND}:${a.signer.pubKey}:${KeyPackageSlots.deriveSuiteSlotHex(b.slot(), MlsCiphersuite.entries.first { it.id != MlsCiphersuite.DEFAULT.id }.id)}" in addresses)
            // Only the device that decided deletes; due again until a relay took it.
            assertTrue(d.groups.removedSlotDeletionsDue(now).isEmpty())
            assertEquals(1, a.groups.removedSlotDeletionsDue(now + 60).size)
            a.groups.removedSlotDeleted(b.slot(), now)
            assertTrue(a.groups.removedSlotDeletionsDue(now + 120).isEmpty())

            // A sibling that signs out gets its slots deleted by the sibling that removes it.
            val leaving = assertNotNull(d.groups.applyStaged(d.groups.stageSignOut()).event)
            a.manager.ingest(leaving.signedEvent)
            assertEquals(listOf(d.slot()), a.groups.pendingDepartures())
            a.groups.applyStaged(a.groups.stageRemoveDevice(d.slot(), now + 200))
            assertEquals(listOf(d.slot()), a.groups.removedSlotDeletionsDue(now + 200).map { it.slot })
        }

    @Test
    fun everySiblingRemovesAGoneDeviceFromItsChatsEvenAfterItsRecordWent() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val d = Device(keys)
            val c = Device(KeyPair(), deviceGroups = false)
            a.groups.start()
            val deviceGroup = link(a, b, "B")
            link(a, d, "D", others = listOf(b))
            val chat = chatWith(a, c, listOf(b, d), "d4".repeat(32))
            assertEquals(3, c.manager.leafIndicesOf(chat, a.signer.pubKey).size)

            // A removes B from the device group only; D applies it, then the expiry of its record.
            val remove = a.groups.stageRemoveDevice(b.slot(), now)
            d.manager.ingest(assertNotNull(a.groups.applyStaged(remove).event).signedEvent)
            val expire = assertNotNull(a.groups.expireRemovedRecords(now + MarmotDeviceGroupManager.REMOVED_RECORD_SECS))
            d.manager.ingest(assertNotNull(a.groups.applyStaged(expire).event).signedEvent)
            assertNull(d.groups.roster()!!.rejectedSlot(b.slot()))
            // B's leaf no longer reads as anything by the roster alone...
            assertFalse(d.groups.claims(chat).any { it == DeviceTagV1.Claim.RemovedSlot(b.slot()) })
            // ...but D kept B's key, so D, which did not decide the removal, takes B out of the chat.
            assertTrue(
                d.groups
                    .lifecycleRecord()
                    .keptKeys
                    .any { it.slot == b.slot() },
            )
            val cleanup = d.groups.removeGoneDevicesFromChats()
            assertEquals(1, cleanup.size)
            c.manager.ingest(cleanup.single().signedEvent)
            assertEquals(2, c.manager.leafIndicesOf(chat, a.signer.pubKey).size)
        }

    @Test
    fun aRejectionIsKeptPastFoundingAndCommittedAgainWhenTheRosterLacksIt() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            a.groups.start()
            val stranger = "99".repeat(32)
            // No device group yet: the rejection is kept, and the founding roster carries it.
            assertNull(a.groups.rejectSignIn(stranger, now))
            link(a, b, "B")
            assertEquals(
                RejectionReasonV1.NOT_ME,
                a.groups
                    .roster()!!
                    .rejectedSlot(stranger)!!
                    .reason,
            )
            assertTrue(
                a.groups
                    .trust()
                    .ownRejections
                    .any { it.slot == stranger },
                "founding keeps the device's own rejections",
            )

            // A second rejection whose Commit goes nowhere is committed again by the next pass.
            val other = "98".repeat(32)
            assertNotNull(a.groups.rejectSignIn(other, now))
            assertNull(a.groups.roster()!!.rejectedSlot(other))
            val again = assertNotNull(a.groups.stageRejectionRedrive())
            a.groups.applyStaged(again)
            assertEquals(
                RejectionReasonV1.NOT_ME,
                a.groups
                    .roster()!!
                    .rejectedSlot(other)!!
                    .reason,
            )
            assertNull(a.groups.stageRejectionRedrive())
        }

    @Test
    fun signingOutNeedsAnotherActiveDeviceAndARemovalWhileSigningOutDoesNotUnlink() =
        runBlocking<Unit> {
            val (a, b, deviceGroup) = linkedPair()
            val c = Device(KeyPair(), deviceGroups = false)
            val chat = chatWith(a, c, listOf(b), "d5".repeat(32))
            assertEquals(MarmotDeviceGroupManager.SignOutRoute.THROUGH_SIBLINGS, b.groups.signOutRoute())
            // A takes B out of this chat, which requires 0x800d and holds A's tagged leaf.
            assertEquals(setOf(chat), b.groups.chatsLeftToSiblings())

            val leaving = assertNotNull(b.groups.applyStaged(b.groups.stageSignOut()).event)
            a.manager.ingest(leaving.signedEvent)
            assertEquals(
                DeviceStatusV1.LEAVING,
                a.groups
                    .roster()!!
                    .device(b.slot())!!
                    .status,
            )
            // A has no other active device left: it signs out on its own.
            assertEquals(MarmotDeviceGroupManager.SignOutRoute.ON_ITS_OWN, a.groups.signOutRoute())
            assertFailsWith<IllegalStateException> { a.groups.stageSignOut() }

            // B started signing out, so the removal that reaches it does not unlink it.
            val remove = a.groups.stageRemoveDevice(b.slot(), now)
            a.groups.applyStaged(remove)
            b.groups.processCommit(deviceGroup, remove.framedCommitBytes)
            assertFalse(b.groups.trust().unlinked)
            assertFalse(b.manager.isUnlinkedDevice())
            assertNull(b.groups.trust().trustedNostrGroupId)
        }

    @Test
    fun aLinkKeyPackageCarriesNoDeviceTag() =
        runBlocking<Unit> {
            val (a, _, _) = linkedPair()
            val tagged = KeyPackageUtils.decodeKeyPackage(Base64.decode(a.manager.generateKeyPackageEvent(relays = emptyList()).content))
            assertNotNull(DeviceTagV1.entryOf(tagged.leafNode), "a linked device's KeyPackages carry its tag")
            val link = KeyPackageUtils.decodeKeyPackage(Base64.decode(a.manager.generateLinkKeyPackageEvent(relays = emptyList()).content))
            assertNull(DeviceTagV1.entryOf(link.leafNode), "a link KeyPackage carries none, even during a move")
        }

    @Test
    fun aRenameWaitsWhileTheDeviceGroupCannotTakeACommit() =
        runBlocking<Unit> {
            val (a, b, _) = linkedPair()
            a.relay.accept = false
            // A Commit no relay confirmed leaves the device group waiting on it.
            assertNull(a.groups.applyStaged(a.groups.stageAnnouncement("ab".repeat(32))).event)
            assertFailsWith<MarmotDeviceGroupManager.DeviceGroupBusyException> { a.groups.stageRename(b.slot(), "Tablet") }
            a.relay.accept = true
            a.manager.retryPendingPublishObligations()
            assertNotNull(a.groups.stageRename(b.slot(), "Tablet"))
        }

    @Test
    fun theLifecycleRecordRoundTripsAndKeepsItsLayout() {
        val record =
            DeviceGroupLifecycle(
                keptKeys = listOf(DeviceGroupLifecycle.KeptKey("01".repeat(32), "02".repeat(32), 7, true)),
                withdrawnSlots = listOf(DeviceGroupTrust.SlotTime("03".repeat(32), 9)),
            )
        val bytes = record.encode()
        assertEquals(record, DeviceGroupLifecycle.decode(bytes))
        // Version 1, frozen: a change here breaks every device that saved one.
        assertEquals(
            "01404a01010101010101010101010101010101010101010101010101010101010101012002020202020202020202020202020202020202" +
                "02020202020202020202020202000000000000000701280303030303030303030303030303030303030303030303030303030303030303" +
                "0000000000000009",
            bytes.toHexKey(),
        )
        assertEquals(DeviceGroupLifecycle(), DeviceGroupLifecycle.decode(DeviceGroupLifecycle().encode()))
    }
}
