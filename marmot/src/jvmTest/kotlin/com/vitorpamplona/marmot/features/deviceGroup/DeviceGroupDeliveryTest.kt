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
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.MarmotPublisher
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.features.accountSync.HistoryBundles
import com.vitorpamplona.marmot.features.accountSync.HistoryEvent
import com.vitorpamplona.marmot.features.accountSync.InMemoryAccountSyncStore
import com.vitorpamplona.marmot.features.devicePairing.ConfirmedLink
import com.vitorpamplona.marmot.features.devicePairing.ExistingDevicePairing
import com.vitorpamplona.marmot.features.devicePairing.NewDevicePairing
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageRotationManager
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageSlots
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.NormalizedRelayUrl
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip01Core.signers.eventTemplate
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Durable delivery and KeyPackage publishing in device groups, against MDK 0.24.0: work stays owed
 * until a relay took it, a link is followed until the new device decides it, small state goes out
 * only from a tagged leaf and on every trigger MDK has, history switches to Blossom for an event too
 * large to go inline, and KeyPackages reach a slot only once announced.
 */
@OptIn(ExperimentalEncodingApi::class)
class DeviceGroupDeliveryTest {
    private val now = TimeUtils.now()
    private val relays = listOf("wss://relay.invalid")

    /** A relay the test can switch off: while [up] is false it confirms nothing. */
    private class SwitchableRelay : MarmotPublisher {
        var up = true
        val published = ArrayList<Int>()

        override suspend fun publish(
            event: Event,
            relays: Set<NormalizedRelayUrl>,
        ): Boolean {
            published.add(event.kind)
            return up
        }
    }

    private inner class Device(
        keys: KeyPair,
        val relay: SwitchableRelay = SwitchableRelay(),
        val outboxStore: InMemoryDeviceGroupOutboxStore = InMemoryDeviceGroupOutboxStore(),
        val workStore: DeviceGroupWorkStore = InMemoryDeviceGroupWorkStore(),
        val syncStore: InMemoryAccountSyncStore = InMemoryAccountSyncStore(),
        private val deviceGroups: Boolean = true,
    ) {
        val signer = NostrSignerInternal(keys)
        private val stateStore = SnapshotStateStore()
        private val messageStore = SnapshotMessageStore()
        private val bundleStore = SnapshotBundleStore()
        private val trustStore = InMemoryDeviceGroupTrustStore()
        private val kpStore = InMemoryPrivateKeyPackageStore()
        var manager = buildManager()
        val groups get() = manager.deviceGroups!!

        private fun buildManager() =
            MarmotManager(
                signer,
                stateStore,
                messageStore,
                bundleStore,
                publisher = relay,
                deviceGroupConfig =
                    if (!deviceGroups) {
                        null
                    } else {
                        MarmotDeviceGroupConfig(
                            trustStore,
                            kpStore,
                            relays,
                            accountSyncStore = syncStore,
                            workStore = workStore,
                            outboxStore = outboxStore,
                        )
                    },
            )

        /** A cold start over the same stores: what was only in memory is gone. */
        suspend fun restart() {
            manager = buildManager()
            manager.restoreAll()
            manager.deviceGroups!!.start()
        }

        suspend fun slot(): String = manager.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)

        suspend fun ingest(events: List<OutboundGroupEvent>) = events.map { manager.ingest(it.signedEvent) }

        /** Publishes the outbox the way a front end does and acknowledges every event. */
        suspend fun flushOutbox(to: Device? = null): List<OutboundGroupEvent> {
            val pending = groups.peekOutbox()
            to?.ingest(pending)
            groups.ackOutbox(pending.map { it.signedEvent.id })
            return pending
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

    /** A founds [chat] with a friend from another account, so the chat requires account devices. */
    private suspend fun foundChat(
        a: Device,
        chat: String,
    ) {
        a.manager.createCurrentProfileGroup(chat, relays, null)
        val friend = Device(KeyPair(), deviceGroups = false)
        val kp = friend.manager.generateKeyPackageEvent(relays = emptyList())
        a.manager.addMemberInvites(chat, listOf(MarmotManager.MemberInvite(friend.signer.pubKey, Base64.decode(kp.content), kp.id)), emptyList())
    }

    /** A founds the device group and links B; B joins. With [firstCommit], B's first Commit lands on both. */
    private suspend fun link(
        a: Device,
        b: Device,
        firstCommit: Boolean = true,
    ): String {
        a.groups.start()
        b.groups.start()
        val linked = pair(a, b)
        val founding = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), b.slot(), "B", now)
        val welcome = assertNotNull(a.groups.applyStaged(founding).welcome)
        assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
        if (firstCommit) a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
        return founding.nostrGroupId
    }

    // ---- finding 9: owed until a relay took it ------------------------------------------------------

    @Test
    fun aReadPositionStaysOwedInTheOutboxUntilAcknowledgedRestartsIncluded() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            link(a, b)
            a.flushOutbox(b)
            val chat = "c1".repeat(32)
            a.manager.createCurrentProfileGroup(chat, relays, null)
            val sent = a.groups.markRead(chat, 0, now, "ab".repeat(32), now)
            assertEquals(1, sent.size)
            assertEquals(listOf(sent.single().signedEvent.id), a.groups.peekOutbox().map { it.signedEvent.id }, "the update is owed in the outbox, not handed off fire-and-forget")
            assertEquals(
                1,
                a.outboxStore
                    .load()
                    ?.events
                    ?.size,
                "and persisted, so a restart still owes it",
            )
            a.groups.ackOutbox(sent.map { it.signedEvent.id })
            assertTrue(a.groups.peekOutbox().isEmpty())
        }

    @Test
    fun aLeaveDeclineAndASettingChangeAreOwedToo() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            link(a, b)
            a.flushOutbox(b)
            val chat = "c2".repeat(32)
            a.manager.createCurrentProfileGroup(chat, relays, null)
            val setting = a.groups.changeSetting(chat, "pin", "true", now)
            val leave = a.groups.recordLeave(chat, now)
            val owed =
                a.groups
                    .peekOutbox()
                    .map { it.signedEvent.id }
                    .toSet()
            assertTrue((setting + leave).isNotEmpty())
            assertTrue((setting + leave).all { it.signedEvent.id in owed })
        }

    @Test
    fun handOffsRequestsAndInventoryAreQueuedDurably() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            link(a, b)
            a.flushOutbox(b)
            b.flushOutbox(a)
            val handOffs = b.groups.topUpSiblings(now)
            assertTrue(handOffs.isNotEmpty())
            val request = a.groups.requestKeyPackages(b.slot(), 5, now)
            val inventory = a.groups.chatInventory(b.slot(), 1, now)
            assertTrue(inventory.isNotEmpty())
            val owedB =
                b.groups
                    .peekOutbox()
                    .map { it.signedEvent.id }
                    .toSet()
            val owedA =
                a.groups
                    .peekOutbox()
                    .map { it.signedEvent.id }
                    .toSet()
            assertTrue(handOffs.all { it.signedEvent.id in owedB }, "hand-offs")
            assertTrue(request.signedEvent.id in owedA, "the KeyPackage request")
            assertTrue(inventory.all { it.signedEvent.id in owedA }, "the post-link inventory")
        }

    @Test
    fun aHistoryTheOutboxHasNoRoomForStaysOwed() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val chat = "c3".repeat(32)
            a.groups.start()
            foundChat(a, chat)
            a.manager.buildTextMessage(chat, "a message B is owed")
            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            // The small-state broadcast that lets the Add go ahead (mdk#3556) reaches B.
            a.groups.broadcastDue(now, start = true)
            a.flushOutbox(b)
            b.flushOutbox(a)
            val add = a.groups.addNewDeviceToChats(b.slot(), now).single()
            assertNotNull(add.result.event)
            assertEquals(1, a.groups.owedHistoryCount())
            // Fill the outbox with setting changes that no relay took yet.
            a.flushOutbox()
            repeat(DeviceGroupOutbox.MAX_EVENTS) { a.groups.changeSetting(chat, "mute", "${it + 1}", now) }
            assertEquals(DeviceGroupOutbox.MAX_EVENTS, a.groups.peekOutbox().size)
            assertTrue(a.groups.historyDeliveries(now).isEmpty())
            assertEquals(1, a.groups.owedHistoryCount(), "the history is still owed, not forgotten")
            a.flushOutbox()
            val deliveries = a.groups.historyDeliveries(now)
            assertEquals(1, deliveries.size)
            assertEquals(0, a.groups.owedHistoryCount())
            assertEquals(deliveries.map { it.signedEvent.id }, a.groups.peekOutbox().map { it.signedEvent.id }, "the deliveries are owed in the outbox")
        }

    // ---- finding 18 / 17: small state from a tagged leaf, and every broadcast trigger ---------------

    @Test
    fun smallStateWaitsForTheTaggedLeafAndThenGoesOut() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val deviceGroup = link(a, b, firstCommit = false)
            val chat = "c4".repeat(32)
            b.manager.createCurrentProfileGroup(chat, relays, null)
            assertTrue(b.groups.changeSetting(chat, "pin", "true", now).isEmpty(), "nothing goes out from an untagged leaf")
            assertTrue(b.groups.broadcastDue(now, start = true).isEmpty())
            assertTrue(b.groups.peekOutbox().isEmpty())
            // The first Commit tags the leaf: the owed items and the start request go out.
            a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
            b.groups.refresh()
            val owed = b.groups.peekOutbox()
            assertTrue(owed.isNotEmpty(), "the owed small state goes out once the leaf is tagged")
            val broadcast = b.groups.broadcastDue(now)
            assertTrue(broadcast.any { it.signedEvent.kind == 445 }, "the start broadcast it owed")
            assertTrue(deviceGroup.isNotEmpty())
        }

    @Test
    fun aBroadcastRequestWithinTheHourIsAnsweredOnceItIsOver() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            link(a, b)
            val chat = "c5".repeat(32)
            a.manager.createCurrentProfileGroup(chat, relays, null)
            a.groups.changeSetting(chat, "pin", "true", now)
            assertTrue(a.groups.broadcastDue(now, start = true).isNotEmpty())
            a.flushOutbox(b)
            assertTrue(a.groups.broadcastDue(now + 10).isEmpty(), "nothing is due right after a broadcast")
            // B asks twice: the first is answered at once, the second within the hour is owed.
            b.groups.broadcastDue(now, start = true)
            b.flushOutbox(a)
            a.flushOutbox(b)
            b.groups.broadcastDue(now, start = true)
            b.flushOutbox(a)
            assertTrue(a.groups.peekOutbox().isEmpty(), "the second request is not answered within the hour")
            val later = TimeUtils.now() + MarmotDeviceGroupManager.REQUEST_ANSWER_INTERVAL_SECS + 1
            assertTrue(a.groups.broadcastDue(later).isNotEmpty(), "but once the hour is over")
        }

    @Test
    fun anOwedAnswerSurvivesARestart() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            link(a, b)
            val chat = "c8".repeat(32)
            a.manager.createCurrentProfileGroup(chat, relays, null)
            a.groups.changeSetting(chat, "pin", "true", now)
            assertTrue(a.groups.broadcastDue(now, start = true).isNotEmpty())
            a.flushOutbox(b)
            b.groups.broadcastDue(now, start = true)
            b.flushOutbox(a)
            a.flushOutbox(b)
            b.groups.broadcastDue(now, start = true)
            b.flushOutbox(a)
            assertTrue(a.groups.peekOutbox().isEmpty(), "the second request is owed, not answered")
            // MDK keeps `answer_owed` in `small_state_sync`: a restart does not drop it.
            a.restart()
            val later = TimeUtils.now() + MarmotDeviceGroupManager.REQUEST_ANSWER_INTERVAL_SECS + 1
            assertTrue(a.groups.broadcastDue(later).isNotEmpty(), "the owed answer goes out once the hour is over")
        }

    @Test
    fun theDevicesALastBroadcastReachedSurviveARestart() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val chat = "c9".repeat(32)
            a.groups.start()
            foundChat(a, chat)
            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            b.flushOutbox()
            a.flushOutbox()
            // The broadcast is queued, then the process dies before a relay took it.
            assertTrue(a.groups.broadcastDue(now).isNotEmpty())
            a.restart()
            assertTrue(a.groups.addNewDeviceToChats(b.slot(), now).isEmpty(), "after a restart, queued is still not enough")
            a.flushOutbox(b)
            assertEquals(1, a.groups.addNewDeviceToChats(b.slot(), now).size, "and a relay taking it after the restart counts")
        }

    @Test
    fun theTipMovingPastTheWindowOwesABroadcast() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            a.groups.start()
            // A chat, so A holds an item to broadcast.
            a.manager.createCurrentProfileGroup("c7".repeat(32), relays, null)
            link(a, b)
            assertTrue(a.groups.broadcastDue(now, start = true).isNotEmpty())
            a.flushOutbox()
            assertTrue(a.groups.broadcastDue(now + 1).isEmpty())
            repeat(MarmotDeviceGroupManager.BROADCAST_TIP_WINDOW.toInt() + 1) { i ->
                a.groups.applyStaged(assertNotNull(a.groups.stageRename(a.slot(), "A$i")))
            }
            assertTrue(a.groups.broadcastDue(now + 2).isNotEmpty(), "the tip moved past the app-message window")
        }

    @Test
    fun anAddOfTheNewDeviceWaitsForTheDecisionToReachIt() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val chat = "c6".repeat(32)
            a.groups.start()
            foundChat(a, chat)
            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            b.flushOutbox()
            a.flushOutbox()
            assertTrue(a.groups.addNewDeviceToChats(b.slot(), now).isEmpty(), "the chat holds an acceptance B has not heard of yet")
            a.groups.broadcastDue(now)
            assertTrue(a.groups.addNewDeviceToChats(b.slot(), now).isEmpty(), "queued is not enough: a relay must take it")
            a.flushOutbox(b)
            assertEquals(1, a.groups.addNewDeviceToChats(b.slot(), now).size)
        }

    // ---- finding 5: the link is followed until the new device decides it ----------------------------

    @Test
    fun anAddNoRelayConfirmedIsRetriedAndItsWelcomeRedelivered() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val c = Device(keys)
            link(a, b)
            c.groups.start()
            val linked = pair(a, c)
            a.relay.up = false
            val staged = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), c.slot(), "C", now)
            val applied = a.groups.applyStaged(staged)
            assertNull(applied.event, "no relay confirmed the Add")
            assertNull(applied.welcome, "so there is no Welcome yet")
            assertTrue(a.groups.linkPending(c.slot()))
            assertTrue(a.groups.linkWelcomesDue(now).isEmpty(), "still no relay")
            a.relay.up = true
            val due = a.groups.linkWelcomesDue(now + 1)
            val welcome = assertNotNull(due.singleOrNull(), "the Add landed on retry, and its Welcome is due").welcome
            assertNotNull(a.groups.roster()?.device(c.slot()))
            assertTrue(a.groups.linkWelcomesDue(now + 2).isEmpty(), "not again within ${MarmotDeviceGroupManager.WELCOME_REDELIVER_SECS} s")
            assertEquals(1, a.groups.linkWelcomesDue(now + 1 + MarmotDeviceGroupManager.WELCOME_REDELIVER_SECS).size, "published again while no relay took it")
            a.groups.linkWelcomeDelivered(c.slot())
            assertTrue(a.groups.linkWelcomesDue(now + 100).isEmpty())
            assertIs<MarmotIngestResult.JoinedGroup>(c.manager.ingest(welcome.giftWrapEvent))
            assertEquals(
                DeviceGroupTrust.Outcome.PENDING,
                a.groups
                    .trust()
                    .approvals
                    .single { it.slot == c.slot() }
                    .outcome,
                "only the new device's first Commit makes the link",
            )
        }

    @Test
    fun anAddThatNeverLandsFailsTheLink() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val c = Device(keys)
            link(a, b)
            c.groups.start()
            val linked = pair(a, c)
            a.relay.up = false
            a.groups.applyStaged(a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), c.slot(), "C", now))
            assertTrue(a.groups.linkWelcomesDue(now + MarmotDeviceGroupManager.LINK_RETRY_SECS).isEmpty())
            assertEquals(
                DeviceGroupTrust.Outcome.FAILED,
                a.groups
                    .trust()
                    .approvals
                    .single { it.slot == c.slot() }
                    .outcome,
            )
            assertFalse(a.groups.linkPending(c.slot()))
        }

    // ---- finding 27: the founding entry announces the creator's last primary ------------------------

    @Test
    fun theFoundingEntryAnnouncesTheCreatorsLastPrimaryKeyPackage() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            a.groups.start()
            val primary = a.manager.generateKeyPackageEvent(relays = emptyList())
            val ref = KeyPackageUtils.decodeKeyPackage(Base64.decode(primary.content)).reference().toHexKey()
            link(a, b)
            assertEquals(
                ref,
                a.groups
                    .roster()
                    ?.device(a.slot())
                    ?.announcedKeyPackage,
            )
            assertFalse(a.groups.announcementNeeded(ref), "publishing it again needs no announcement")
        }

    // ---- finding 10: the publication gate --------------------------------------------------------------

    @Test
    fun aKeyPackageReachesTheSlotOnlyOnceAnnouncedAndASecondaryNeverAnnounces() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            link(a, b)
            val slot = a.slot()
            val ref = "0e".repeat(32)
            assertEquals(MarmotDeviceGroupManager.KeyPackageGate.ANNOUNCE, a.groups.keyPackageGate(ref, slot, 1, now))
            a.relay.up = false
            assertNull(a.groups.applyStaged(a.groups.stageAnnouncement(ref)).event)
            assertEquals(MarmotDeviceGroupManager.KeyPackageGate.ANNOUNCE, a.groups.keyPackageGate(ref, slot, 1, now), "an announcement no relay took holds the publication")
            a.relay.up = true
            a.manager.retryPendingPublishObligations()
            a.groups.refresh()
            assertEquals(MarmotDeviceGroupManager.KeyPackageGate.PUBLISH, a.groups.keyPackageGate(ref, slot, 1, now))

            // A secondary slot: advertised first, then a 15-minute wait; announced_key_package stays.
            val suite = 0x0020
            val secondary = KeyPackageSlots.deriveSuiteSlotHex(slot, suite)
            assertEquals(MarmotDeviceGroupManager.KeyPackageGate.ADVERTISE, a.groups.keyPackageGate("0f".repeat(32), secondary, suite, now))
            a.groups.applyStaged(assertNotNull(a.groups.stageCiphersuiteAdvertisement(suite)))
            assertEquals(MarmotDeviceGroupManager.KeyPackageGate.WAIT, a.groups.keyPackageGate("0f".repeat(32), secondary, suite, now))
            assertEquals(MarmotDeviceGroupManager.KeyPackageGate.PUBLISH, a.groups.keyPackageGate("0f".repeat(32), secondary, suite, now + MarmotDeviceGroupManager.SECONDARY_ADVERTISEMENT_DWELL_SECS))
            assertEquals(
                ref,
                a.groups
                    .roster()
                    ?.device(slot)
                    ?.announcedKeyPackage,
                "a secondary never overwrites the announcement",
            )
            assertEquals(MarmotDeviceGroupManager.KeyPackageGate.HOLD, a.groups.keyPackageGate("0f".repeat(32), "11".repeat(32), suite, now), "a slot that is not this device's")
        }

    // ---- finding 18: history ------------------------------------------------------------------------------

    @Test
    fun anEventTooLargeForAnInlineBundleIsReportedSoTheHistoryGoesThroughBlossom() {
        val chat = "ab".repeat(16)
        val signer = NostrSignerInternal(KeyPair())
        val small = runBlocking { signer.sign<Event>(eventTemplate(kind = 9, description = "hi", createdAt = now) {}) }
        val large = runBlocking { signer.sign<Event>(eventTemplate(kind = 9, description = "x".repeat(HistoryBundles.INLINE_MAX_PLAINTEXT), createdAt = now + 1) {}) }
        val events = listOf(HistoryEvent(small, 1, null, null, emptyList()), HistoryEvent(large, 1, null, null, emptyList()))
        val inline = HistoryBundles.split(chat, events)
        assertEquals(1, inline.size)
        assertFalse(inline.single().contains(large.id), "the inline split leaves the large event out")
        assertTrue(HistoryBundles.leftOut(chat, events))
        assertFalse(HistoryBundles.leftOut(chat, events.take(1)))
        assertFalse(HistoryBundles.leftOut(chat, events, HistoryBundles.MAX_BYTES), "a Blossom bundle holds it")
        assertEquals(16, MarmotDeviceGroupManager.MAX_BLOSSOM_HISTORY_BUNDLES)
        assertEquals(8, MarmotDeviceGroupManager.MAX_HISTORY_BUNDLES)
    }

    @Test
    fun aFailedBlobFetchBacksOff() {
        assertEquals(60, MarmotDeviceGroupManager.blobRetryDelay(1))
        assertEquals(120, MarmotDeviceGroupManager.blobRetryDelay(2))
        assertEquals(3600, MarmotDeviceGroupManager.blobRetryDelay(20))
    }

    @Test
    fun aKeptBlossomDeliveryIsNotFetchedAgainUntilItsBackoffEnds() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            val chat = "c7".repeat(32)
            a.groups.start()
            foundChat(a, chat)
            a.manager.buildTextMessage(chat, "y".repeat(HistoryBundles.INLINE_MAX_PLAINTEXT))
            a.groups.historyBlobUploader = { listOf("http://127.0.0.1:1/") }
            link(a, b)
            a.ingest(b.groups.topUpSiblings(now))
            a.groups.broadcastDue(now, start = true)
            a.flushOutbox(b)
            b.flushOutbox(a)
            val add = a.groups.addNewDeviceToChats(b.slot(), now).single()
            val deliveries = a.groups.historyDeliveries(now)
            assertEquals(1, deliveries.size, "one Blossom bundle")
            b.ingest(add.deviceGroupEvents)
            b.ingest(deliveries)
            var fetches = 0
            b.groups.historyBlobFetcher = { _, _ ->
                fetches++
                null
            }
            b.groups.importKeptHistory(now)
            assertEquals(1, fetches)
            b.groups.importKeptHistory(now + 30)
            assertEquals(1, fetches, "no fetch again before the backoff ends")
            b.groups.importKeptHistory(now + 61)
            assertEquals(2, fetches)
        }

    // ---- finding 28: KeyPackage refresh ------------------------------------------------------------------

    @Test
    fun aKeyPackageIsRefreshedSixToSevenDaysAfterItWasMadeAtItsOwnPoint() =
        runBlocking<Unit> {
            val device = Device(KeyPair())
            device.manager.generateKeyPackageEvent(relays = emptyList())
            val due = assertNotNull(device.manager.nextKeyPackageRefreshAt())
            val made = TimeUtils.now()
            assertTrue(due - made in KeyPackageRotationManager.MIN_KEY_PACKAGE_REFRESH_SECONDS - 5..KeyPackageRotationManager.MAX_KEY_PACKAGE_AGE_SECONDS)
            assertTrue(device.manager.refreshAgedKeyPackages(emptyList(), due - 1).isEmpty())
            assertEquals(1, device.manager.refreshAgedKeyPackages(emptyList(), due).size)
            // Spread across KeyPackages, not one fixed offset.
            val offsets =
                (1..12).map {
                    val d = Device(KeyPair())
                    d.manager.generateKeyPackageEvent(relays = emptyList())
                    assertNotNull(d.manager.nextKeyPackageRefreshAt()) - TimeUtils.now()
                }
            assertTrue(offsets.toSet().size > 1)
        }
}
