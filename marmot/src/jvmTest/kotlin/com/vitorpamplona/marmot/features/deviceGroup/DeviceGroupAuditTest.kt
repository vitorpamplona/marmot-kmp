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
import com.vitorpamplona.marmot.appComponents.AccountDevicesV1
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.DeviceTagV1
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
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlob
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlobs
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeSendPolicy
import com.vitorpamplona.marmot.groups.MlsGroupStateStore
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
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
 * Regressions from the audit of the device-group engine: each test names the finding it pins.
 */
@OptIn(ExperimentalEncodingApi::class)
class DeviceGroupAuditTest {
    private val now = 1_800_000_000L
    private val relays = listOf("wss://relay.invalid")

    /** A state store whose saves can be made to throw [failSaves]. */
    private class FaultyStateStore(
        private val inner: SnapshotStateStore = SnapshotStateStore(),
    ) : MlsGroupStateStore by inner {
        var failSaves: (() -> Nothing)? = null

        override suspend fun save(
            nostrGroupId: String,
            state: ByteArray,
        ) {
            failSaves?.invoke()
            inner.save(nostrGroupId, state)
        }
    }

    /** Counts loads; the next save can be held at [holdNextSave] until it completes. */
    private class WatchedMembershipStore : DeviceGroupMembershipStore {
        private var membership: DeviceGroupMembership? = null
        var loads = 0
        var holdNextSave: CompletableDeferred<Unit>? = null
        val saveHeld = CompletableDeferred<Unit>()

        override suspend fun load(): DeviceGroupMembership? = membership.also { loads++ }

        override suspend fun save(membership: DeviceGroupMembership) {
            holdNextSave?.let {
                holdNextSave = null
                saveHeld.complete(Unit)
                it.await()
            }
            this.membership = membership
        }
    }

    /** A Blossom stand-in whose fetches can be held at [holdFetches]. */
    private class HeldBlobs : RatchetTreeBlobs {
        val stored = HashMap<String, ByteArray>()
        var holdFetches: CompletableDeferred<Unit>? = null
        val fetchEntered = CompletableDeferred<Unit>()

        override suspend fun upload(
            blob: ByteArray,
            preferredServers: List<String>,
        ): List<String> {
            stored["$ROOT/${RatchetTreeBlob.hashOf(blob)}"] = blob
            return listOf("$ROOT/")
        }

        override suspend fun fetch(
            url: String,
            maxBytes: Long,
        ): ByteArray? {
            fetchEntered.complete(Unit)
            holdFetches?.await()
            return stored[url]?.takeIf { it.size <= maxBytes }
        }

        companion object {
            const val ROOT = "https://blobs.invalid"
        }
    }

    /** Counts loads, each of which an app's store decrypts and decodes in full. */
    private class CountingKeyPackageStore : PrivateKeyPackageStore {
        private val inner = InMemoryPrivateKeyPackageStore()
        var loads = 0

        override suspend fun load(): PrivateKeyPackages? = inner.load().also { loads++ }

        override suspend fun save(keyPackages: PrivateKeyPackages) = inner.save(keyPackages)
    }

    /** A store that keeps each outbox entry as its own record, as an app's should: [save] rewrites them all. */
    private class SplitOutboxStore : DeviceGroupOutboxStore {
        private val entries = ArrayList<OutboundGroupEvent>()
        var saves = 0
        var entriesWritten = 0

        override suspend fun load(): DeviceGroupOutbox? = DeviceGroupOutbox(entries.toList())

        override suspend fun save(outbox: DeviceGroupOutbox) {
            saves++
            entriesWritten += outbox.events.size
            entries.clear()
            entries.addAll(outbox.events)
        }

        override suspend fun update(
            added: List<OutboundGroupEvent>,
            removed: Collection<String>,
        ): Boolean {
            entries.removeAll { it.signedEvent.id in removed }
            entries.addAll(added)
            entriesWritten += added.size
            return true
        }
    }

    private class Stores(
        val keys: KeyPair,
    ) {
        val mls = FaultyStateStore()
        val messages = SnapshotMessageStore()
        val bundles = SnapshotBundleStore()
        val trust = InMemoryDeviceGroupTrustStore()
        val privateKeyPackages = CountingKeyPackageStore()
        val membership = WatchedMembershipStore()
        val outbox = SplitOutboxStore()
    }

    private inner class Device(
        val stores: Stores,
        deviceGroups: Boolean = true,
    ) {
        constructor(keys: KeyPair, deviceGroups: Boolean = true) : this(Stores(keys), deviceGroups)

        val signer = NostrSignerInternal(stores.keys)

        /** What the relays answer a publish: true by default. */
        var relayAnswer: suspend () -> Boolean = { true }
        val manager =
            MarmotManager(
                signer,
                stores.mls,
                stores.messages,
                stores.bundles,
                publisher = { _, _ -> relayAnswer() },
                deviceGroupConfig =
                    if (deviceGroups) {
                        MarmotDeviceGroupConfig(stores.trust, stores.privateKeyPackages, relays, outboxStore = stores.outbox, membershipStore = stores.membership)
                    } else {
                        null
                    },
            )
        val groups get() = manager.deviceGroups!!

        /** Lets this device send and join ratchet trees by reference through [blobs]. */
        fun useBlobs(blobs: RatchetTreeBlobs) {
            manager.ratchetTreeBlobs = blobs
            manager.ratchetTreeSendPolicy = RatchetTreeSendPolicy.WHEN_SUPPORTED
        }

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

    /** A and B of one account, linked, with B's first Commit applied on both. */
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

    /** A and B linked, with [count] chats of A's and a third account's that B is not in yet, and B's KeyPackages at A. */
    private suspend fun chatsOfA(count: Int): Triple<Device, Device, List<String>> {
        val (a, b) = linkedPair()
        val chats =
            (0 until count).map { i ->
                val chat = "%02x".format(0x60 + i).repeat(32)
                a.manager.createCurrentProfileGroup(chat, relays, null)
                a.manager.addMemberInvites(chat, listOf(invite(Device(KeyPair(), deviceGroups = false))), emptyList())
                chat
            }
        a.ingest(b.groups.topUpSiblings(now))
        // A's invitation decisions reach B before the Adds (mdk#3556).
        a.groups.ackOutbox(a.groups.broadcastDue(now, start = true).map { it.signedEvent.id })
        return Triple(a, b, chats)
    }

    // ---- 1. a failed carrier stays owed in the outbox; repairs make no copy of it each pass --------

    @Test
    fun aCarrierNoRelayTookIsNotCopiedIntoTheOutboxEveryPass() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val c = Device(KeyPair(), deviceGroups = false)
            val built = TimeUtils.now() - 100
            a.ingest(b.groups.topUpSiblings(built))
            val carrier =
                a.groups
                    .createChat("c1".repeat(32), relays, null, listOf(invite(c)), built)
                    .deviceGroupEvents
                    .last()
            val before = a.groups.peekOutbox().size
            // The relays refuse it, pass after pass.
            for (pass in 1..5) {
                a.groups.onDeviceGroupEventPublished(carrier.signedEvent.id, accepted = false, at = built + pass)
                a.groups.siblingWelcomeRepairs(built + pass * 60L).forEach { a.groups.onDeviceGroupEventPublished(it.signedEvent.id, accepted = false, at = built + pass * 60L) }
            }
            assertEquals(before, a.groups.peekOutbox().size, "the owed carrier goes out from the outbox, no copy of it added")
        }

    // ---- 14. the paced linked-device Add's next time is never a stale past value --------------------

    @Test
    fun theLinkedAddTimeClearsOnceNoAddIsOwed() =
        runBlocking<Unit> {
            val (a, b, _) = chatsOfA(3)
            assertEquals(1, a.groups.pacedAddNewDeviceToChats(b.slot(), now).size)
            val next = assertNotNull(a.groups.nextLinkedChatAddAt())
            // The week of Adds ends before the next one: nothing is owed any more.
            val late = now + MarmotDeviceGroupManager.LINK_CHAT_ADD_SECS
            assertTrue(next < late)
            assertTrue(a.groups.pacedAddNewDeviceToChats(b.slot(), late).isEmpty())
            assertNull(a.groups.nextLinkedChatAddAt(), "a past time nothing acts on makes the front end tick every second")
        }

    @Test
    fun theLinkedAddTimeIsNoneOnceTheNewDeviceIsGone() =
        runBlocking<Unit> {
            val (a, b, _) = chatsOfA(3)
            assertEquals(1, a.groups.pacedAddNewDeviceToChats(b.slot(), now).size)
            assertNotNull(a.groups.nextLinkedChatAddAt())
            // B is removed: the front end stops calling for it, as its approval is no longer made.
            a.groups.applyStaged(a.groups.stageRemoveDevice(b.slot(), now + 1))
            assertNull(a.groups.nextLinkedChatAddAt())
        }

    // ---- 8. a roster that is missing for a moment keeps the held sibling Welcomes -----------------

    @Test
    fun aHeldSiblingWelcomeSurvivesARefreshWithoutARoster() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            a.ingest(b.groups.topUpSiblings(now))
            val issued =
                b.stores.privateKeyPackages
                    .load()!!
                    .issued
                    .first()
            val deviceGroup = assertNotNull(b.groups.deviceGroupNostrId())
            val stash = DeviceGroupMembership.Stashed(a.slot(), "d1".repeat(32), issued.ref, TimeUtils.now() + 3600, "{}")
            // B's copy of the device group is not loaded for now: no roster.
            b.manager.groupManager.removeGroupState(deviceGroup)
            b.stores.membership.save(DeviceGroupMembership(stashed = listOf(stash)))
            val b2 = b.restarted()
            assertNull(b2.groups.roster())
            b2.groups.refresh()
            assertEquals(listOf(stash), b2.groups.membership().stashed)
        }

    // ---- 10. a cancellation while turning account-devices on propagates ---------------------------

    @Test
    fun aCancellationWhileTurningAccountDevicesOnIsNotSwallowed() =
        runBlocking<Unit> {
            val (a, _) = linkedPair()
            val c = Device(KeyPair())
            c.groups.start()
            val old = MarmotManager(NostrSignerInternal(KeyPair()), SnapshotStateStore(), SnapshotMessageStore(), SnapshotBundleStore(), publisher = ACCEPTING_RELAY, supportedComponents = CurrentProfileGroupFactory.SUPPORTED_COMPONENTS - AccountDevicesV1.COMPONENT_ID)
            val oldKp = old.generateKeyPackageEvent(relays = emptyList())
            val chat = "c7".repeat(32)
            a.manager.createCurrentProfileGroup(chat, relays, null)
            val welcomes = a.manager.addMemberInvites(chat, listOf(invite(c), MarmotManager.MemberInvite(old.signer.pubKey, Base64.decode(oldKp.content), oldKp.id)), emptyList()).second
            c.manager.ingest(welcomes.first { it.recipientPubKey == c.signer.pubKey }.giftWrapEvent)
            c.manager.ingest(a.manager.removeAccount(chat, old.signer.pubKey).signedEvent)
            assertFalse(a.manager.requiresAccountDevices(chat))
            a.stores.mls.failSaves = { throw CancellationException("the tick was cancelled") }
            val start = now + 2 * MarmotDeviceGroupManager.MIGRATION_DELAY_MAX_SECS
            assertFailsWith<CancellationException> {
                a.groups.accountDevicesActivationsDue(start)
                a.groups.accountDevicesActivationsDue(start + MarmotDeviceGroupManager.MIGRATION_DELAY_MAX_SECS)
            }
        }

    // ---- 9. a sign-out that never went out does not keep a later removal from unlinking -----------

    @Test
    fun aLeavingCommitNoRelayTookDoesNotKeepARemovalFromUnlinking() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val deviceGroup = assertNotNull(b.groups.deviceGroupNostrId())
            b.relayAnswer = { false }
            assertNull(b.groups.applyStaged(b.groups.stageSignOut()).event)
            // The user gives up; later, lost, the device is removed from another one.
            val remove = a.groups.stageRemoveDevice(b.slot(), now)
            a.groups.applyStaged(remove)
            b.groups.processCommit(deviceGroup, remove.framedCommitBytes)
            assertTrue(b.manager.isUnlinkedDevice())
        }

    @Test
    fun aLeavingCommitOnlyStagedDoesNotKeepARemovalFromUnlinking() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val deviceGroup = assertNotNull(b.groups.deviceGroupNostrId())
            b.groups.stageSignOut()
            val remove = a.groups.stageRemoveDevice(b.slot(), now)
            a.groups.applyStaged(remove)
            b.groups.processCommit(deviceGroup, remove.framedCommitBytes)
            assertTrue(b.manager.isUnlinkedDevice())
        }

    // ---- 4. an ingested chat message reads no membership record -----------------------------------

    @Test
    fun chatTrafficDoesNotReadTheMembershipRecordEachEvent() =
        runBlocking<Unit> {
            val (a, _, chats) = chatsOfA(1)
            val c = Device(KeyPair(), deviceGroups = false)
            val chat = "c4".repeat(32)
            a.manager.createCurrentProfileGroup(chat, relays, null)
            c.manager.ingest(
                a.manager
                    .addMemberInvites(chat, listOf(invite(c)), emptyList())
                    .second
                    .single()
                    .giftWrapEvent,
            )
            assertTrue(chats.isNotEmpty())
            a.manager.ingest(
                c.manager
                    .buildTextMessage(chat, "warm up")
                    .outbound.signedEvent,
            )
            val before = a.stores.membership.loads
            repeat(5) {
                a.manager.ingest(
                    c.manager
                        .buildTextMessage(chat, "hi $it")
                        .outbound.signedEvent,
                )
            }
            assertEquals(before, a.stores.membership.loads, "each refresh decrypted the membership record again")
        }

    // ---- 7. membership writes from outside the lock no longer lose another's change ---------------

    @Test
    fun anApprovalAndADepartureWrittenTogetherBothStay() =
        runBlocking<Unit> {
            val (a, b, chats) = chatsOfA(1)
            val chat = chats.single()
            val leaf = KeyPackageUtils.decodeKeyPackage(Base64.decode(b.manager.generateKeyPackageEvent(relays = emptyList()).content)).leafNode
            assertEquals(DeviceTagV1.Claim.Device(b.slot()), DeviceTagV1.read(leaf, a.groups.roster()!!))
            val d = Device(a.stores.keys)
            d.groups.start()
            val linked = pair(a, d)
            val hold = CompletableDeferred<Unit>()
            a.stores.membership.holdNextSave = hold
            coroutineScope {
                // The departure's write is held in the store while the approval writes its link.
                val departure = launch { a.groups.onSelfRemoved(chat, listOf(leaf)) }
                a.stores.membership.saveHeld
                    .await()
                val approval = launch { a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), d.slot(), "D", now) }
                delay(200)
                hold.complete(Unit)
                departure.join()
                approval.join()
            }
            val record = a.stores.membership.load()!!
            assertEquals(listOf(b.slot()), record.selfRemoved.map { it.slot })
            assertTrue(record.links.any { it.slot == d.slot() }, "the approval's link was overwritten")
        }

    // ---- 6. a chat that no longer needs a sibling stops waiting for its stock ---------------------

    @Test
    fun aChatGoneOrFilledStopsWaitingForTheSiblingsStock() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val chats =
                listOf("e1", "e2").map { id ->
                    val chat = id.repeat(32)
                    a.manager.createCurrentProfileGroup(chat, relays, null)
                    a.manager.addMemberInvites(chat, listOf(invite(Device(KeyPair(), deviceGroups = false))), emptyList())
                    chat
                }
            // A holds none of B's KeyPackages: both chats wait for stock.
            a.groups.fillMissingChats(now)
            val suite = MlsCiphersuite.DEFAULT.id
            assertEquals(2, a.groups.stockWaitingChats(b.slot(), suite))
            // One chat goes; B gets into the other without this pass adding it.
            a.manager.groupManager.removeGroupState(chats[0])
            a.ingest(b.groups.topUpSiblings(now))
            a.ingest(a.groups.broadcastDue(now, start = true))
            val add = assertNotNull(a.groups.addSiblingToChat(chats[1], b.slot(), now))
            assertTrue(add.missing.isEmpty())
            a.groups.fillMissingChats(now + 1)
            assertEquals(0, a.groups.stockWaitingChats(b.slot(), suite), "hourly requests would go on for these")
        }

    // ---- 11. a slot deletion no relay takes backs off and is not signed again each pass -----------

    @Test
    fun aRefusedSlotDeletionBacksOffAndReusesItsSignature() =
        runBlocking<Unit> {
            val (a, b) = linkedPair()
            val deviceGroup = assertNotNull(a.groups.deviceGroupNostrId())
            val remove = a.groups.stageRemoveDevice(b.slot(), now)
            a.groups.applyStaged(remove)
            b.groups.processCommit(deviceGroup, remove.framedCommitBytes)
            val first = a.groups.removedSlotDeletionsDue(now).single()
            assertTrue(a.groups.removedSlotDeletionsDue(now + 30).isEmpty(), "backing off")
            assertEquals(
                first.event.id,
                a.groups
                    .removedSlotDeletionsDue(now + 60)
                    .single()
                    .event.id,
                "the same signature",
            )
            assertTrue(a.groups.removedSlotDeletionsDue(now + 100).isEmpty(), "the wait doubled")
            assertEquals(
                first.event.id,
                a.groups
                    .removedSlotDeletionsDue(now + 180)
                    .single()
                    .event.id,
            )
            // Past its created_at, a deletion is signed again, still ahead of the removed device's clock.
            val later = a.groups.removedSlotDeletionsDue(now + 420).single()
            assertTrue(later.event.id != first.event.id)
            assertEquals(now + 420 + KeyPackageUtils.MAX_FUTURE_SKEW_SECONDS, later.event.createdAt)
            a.groups.removedSlotDeleted(b.slot(), now + 421)
            assertTrue(a.groups.removedSlotDeletionsDue(now + 10_000).isEmpty())
        }

    // ---- 2. a version 4 sibling Welcome's tree is fetched without holding the manager's lock -------

    @Test
    fun aSlowTreeFetchDoesNotStallTheDeviceGroup() =
        runBlocking<Unit> {
            val blobs = HeldBlobs()
            val keys = KeyPair()
            val a = Device(keys).also { it.useBlobs(blobs) }
            val b = Device(Stores(keys)).also { it.useBlobs(blobs) }
            a.groups.start()
            b.groups.start()
            val linked = pair(a, b)
            val add = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), b.slot(), "B", now)
            assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(assertNotNull(a.groups.applyStaged(add).welcome).giftWrapEvent))
            a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
            val c = Device(KeyPair(), deviceGroups = false).also { it.useBlobs(blobs) }
            a.ingest(b.groups.topUpSiblings(now))
            val chat = "f2".repeat(32)
            val created = a.groups.createChat(chat, relays, null, listOf(invite(c)), now)
            val repair =
                a.stores.privateKeyPackages
                    .load()!!
                    .repairs
                    .single()
            assertEquals(4, SiblingWelcome.parse(repair.content)?.version, "the tree went by reference")
            val hold = CompletableDeferred<Unit>()
            blobs.holdFetches = hold
            coroutineScope {
                val joining = launch { b.ingest(created.deviceGroupEvents) }
                blobs.fetchEntered.await()
                // The Blossom server takes its time: the device group still answers meanwhile.
                withTimeout(10_000) { b.groups.peekOutbox() }
                hold.complete(Unit)
                joining.join()
            }
            assertTrue(b.manager.groupManager.isMember(chat))
        }

    // ---- 3. a pass reads the private KeyPackages once, not once per chat and sibling ---------------

    @Test
    fun aPassOverManyChatsDoesNotReadThePrivateKeyPackagesPerChat() =
        runBlocking<Unit> {
            val (a, b, _) = chatsOfA(4)
            a.groups.fillMissingChats(now)
            a.groups.pacedAddNewDeviceToChats(b.slot(), now)
            val before = a.stores.privateKeyPackages.loads
            a.groups.fillMissingChats(now + 1)
            a.groups.pacedAddNewDeviceToChats(b.slot(), now + MarmotDeviceGroupManager.LINKED_ADD_COOLDOWN_MAX_SECS)
            a.groups.topUpSiblings(now + 2)
            a.groups.keyPackageRequestsDue(now + 3)
            assertEquals(before, a.stores.privateKeyPackages.loads, "each chat and sibling decrypted the whole record again")
        }

    // ---- 12. the outbox is not rewritten whole for each entry queued or acknowledged ---------------

    @Test
    fun aStoreThatSplitsTheOutboxIsNotRewrittenForEachEntry() =
        runBlocking<Unit> {
            val (a, _) = linkedPair()
            val savesBefore = a.stores.outbox.saves
            val queued = a.groups.keyPackageRequestsDue(now)
            assertTrue(queued.isNotEmpty())
            assertEquals(
                queued.map { it.signedEvent.id },
                a.stores.outbox
                    .load()!!
                    .events
                    .map { it.signedEvent.id },
            )
            a.groups.ackOutbox(queued.map { it.signedEvent.id })
            assertTrue(
                a.stores.outbox
                    .load()!!
                    .events
                    .isEmpty(),
            )
            assertEquals(savesBefore, a.stores.outbox.saves, "each enqueue and acknowledgement rewrote every entry")
        }
}
