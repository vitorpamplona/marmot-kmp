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
package com.vitorpamplona.marmot.features.groupReInit

import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.appComponents.GroupReInitV1
import com.vitorpamplona.marmot.appComponents.NostrRoutingV1
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.MarmotPublisher
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.features.accountSync.HistoryBundles
import com.vitorpamplona.marmot.features.accountSync.HistoryEvent
import com.vitorpamplona.marmot.features.accountSync.ReInitLink
import com.vitorpamplona.marmot.features.deviceGroup.InMemoryDeviceGroupTrustStore
import com.vitorpamplona.marmot.features.deviceGroup.InMemoryPrivateKeyPackageStore
import com.vitorpamplona.marmot.features.deviceGroup.MarmotDeviceGroupConfig
import com.vitorpamplona.marmot.features.deviceGroup.MarmotDeviceGroupManager
import com.vitorpamplona.marmot.foundation.appEvents.MarmotAppEvent
import com.vitorpamplona.marmot.foundation.appEvents.MarmotSystemEvent
import com.vitorpamplona.marmot.foundation.appEvents.MarmotSystemType
import com.vitorpamplona.marmot.groups.MarmotGroupReInitializedException
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.group.MlsGroupState
import com.vitorpamplona.mls.tree.LeafNode
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Group reinitialization end to end through [MarmotManager] (`features/group-reinit.md`): an admin
 * asks for offers, every member answers, the admin commits the pathless ReInit, creates the
 * successor and seals the Welcomes, and every member follows into the same conversation on the
 * post-quantum suite.
 */
class GroupReInitFlowTest {
    private val g = "7".repeat(64)
    private val pq = MlsCiphersuite.PQ
    private val withReInit = CurrentProfileGroupFactory.SUPPORTED_COMPONENTS

    /** Every event any member published, for the others to ingest. */
    private val bus = mutableListOf<Event>()

    private inner class Member(
        suites: List<Int> = listOf(1, pq.id),
        components: List<Int> = withReInit,
        deviceGroups: Boolean = false,
    ) {
        val signer = NostrSignerInternal(KeyPair())
        val published = mutableListOf<Event>()
        val stateStore = SnapshotStateStore()
        val manager =
            MarmotManager(
                signer,
                stateStore,
                SnapshotMessageStore(),
                SnapshotBundleStore(),
                publisher =
                    MarmotPublisher { event, _ ->
                        published.add(event)
                        bus.add(event)
                        true
                    },
                supportedComponents = components,
                deviceGroupConfig = if (deviceGroups) MarmotDeviceGroupConfig(InMemoryDeviceGroupTrustStore(), InMemoryPrivateKeyPackageStore(), listOf("wss://relay.invalid")) else null,
            ).also {
                it.supportedCiphersuites = suites
                // MDK's `MaintenanceTiming::immediate()`: no random delays, answers at once.
                it.reInit.autoUpgradeDelayMaxSecs = 0
            }
        val pubKey get() = signer.pubKey

        /** Carries the convergence pass a ReInit commit opens to settlement (1 s of quiescence). */
        suspend fun settle() = manager.driveConvergenceToSettlement(pollMs = 5)

        /** Ingest everything on the bus this member did not publish, in order; returns the results. */
        suspend fun sync(from: Int = 0): List<MarmotIngestResult> = bus.drop(from).filter { it !in published }.map { manager.ingest(it) }
    }

    private suspend fun classicalGroup(vararg members: Member): Member {
        val alice = members.first()
        alice.manager.createCurrentProfileGroup(g, listOf("wss://relay.invalid"), GroupProfileV1("chat", ""))
        val joined = mutableListOf<Member>()
        for (m in members.drop(1)) {
            val kp = m.manager.generateKeyPackageEvent(relays = emptyList())
            val mark = bus.size
            val (_, welcome) = alice.manager.addMember(g, kp, emptyList())
            joined.forEach { it.sync(mark) }
            assertIs<MarmotIngestResult.JoinedGroup>(m.manager.ingest(welcome!!.giftWrapEvent))
            joined.add(m)
        }
        assertEquals(
            MlsCiphersuite.DEFAULT.id,
            alice.manager.groupManager
                .getGroup(g)!!
                .cipherSuite.id,
        )
        return alice
    }

    @Test
    fun anAdminUpgradesAClassicalGroupAndEveryMemberFollows() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            val carol = Member()
            classicalGroup(alice, bob, carol)
            assertNull(alice.manager.reInit.upgradeBlocker(g))
            // Bob leaves Alice's invitation pending; Carol accepts it.
            assertTrue(assertNotNull(bob.manager.invitation(g)).isPending)
            carol.manager.acceptInvitation(g)

            // Phase 0: the request, and an offer from every other leaf.
            var mark = bus.size
            alice.manager.reInit.requestUpgrade(g)
            bob.sync(mark)
            carol.sync(mark)
            mark = bus.size - 2
            alice.sync(mark)
            assertTrue(
                alice.manager.reInit
                    .missingOffers(g)
                    .isEmpty(),
            )
            // An offer is never a chat message.
            assertTrue(bob.manager.loadStoredMessages(g).none { it.contains("\"kind\":463") || it.contains("\"kind\":462") })

            // Phase 1: the pathless ReInit freezes the group everywhere.
            mark = bus.size
            assertTrue(alice.manager.reInit.commitUpgrade(g))
            assertTrue(alice.manager.isReInitialized(g))
            bob.sync(mark)
            carol.sync(mark)
            // The ReInit opened a convergence pass everywhere; it settles on quiescence.
            listOf(alice, bob, carol).forEach { it.settle() }
            assertTrue(bob.manager.isReInitialized(g))
            assertTrue(carol.manager.isReInitialized(g))
            assertFailsWith<MarmotGroupReInitializedException> { bob.manager.buildTextMessage(g, "still here?") }
            // Every member's predecessor gets MDK's group_reinitialized row, attributed to Alice.
            for (m in listOf(alice, bob, carol)) {
                val rows =
                    m.manager
                        .loadStoredMessages(g)
                        .mapNotNull { Event.fromJsonOrNull(it) }
                        .filter { it.kind == MarmotAppEvent.KIND_SYSTEM }
                        .mapNotNull { MarmotSystemEvent.fromAppEvent(MarmotAppEvent.fromEvent(it)) }
                        .filter { it.systemType == MarmotSystemType.GROUP_REINITIALIZED }
                val row = rows.single()
                assertEquals(alice.pubKey, row.actor)
                assertEquals(pq.id, row.newCiphersuite)
                assertEquals(
                    m.manager.groupManager
                        .getGroup(g)!!
                        .reInitPending!!
                        .groupId
                        .toHexKey(),
                    row.newGroupId,
                )
            }

            // Phase 2: the successor, and one Welcome per leaf.
            val successor = assertNotNull(alice.manager.reInit.completeUpgrade(g))
            assertNotEquals(g, successor)
            val welcomes = alice.manager.reInit.pendingWelcomes()
            assertEquals(setOf(bob.pubKey, carol.pubKey), welcomes.map { it.recipientPubKey }.toSet())
            for (w in welcomes) {
                val member = if (w.recipientPubKey == bob.pubKey) bob else carol
                val joined = assertIs<MarmotIngestResult.JoinedGroup>(member.manager.ingest(w.giftWrapEvent))
                assertEquals(successor, joined.nostrGroupId)
                alice.manager.reInit.welcomeDelivered(w.giftWrapEvent.id)
            }
            assertTrue(
                alice.manager.reInit
                    .pendingWelcomes()
                    .isEmpty(),
            )

            for (m in listOf(alice, bob, carol)) {
                val group = assertNotNull(m.manager.groupManager.getGroup(successor))
                assertEquals(pq.id, group.cipherSuite.id)
                assertEquals(1L, group.epoch)
                assertEquals(3, group.memberCount)
                assertEquals(successor, m.manager.reInit.successorOf(g))
                assertEquals(g, m.manager.reInit.predecessorOf(successor))
                assertEquals(mapOf(g to successor), m.manager.reInit.lineageState.value)
            }
            // The successor carries each copy's invitation state: still pending for Bob, accepted for
            // Carol, and none for Alice, who founded the chat.
            assertTrue(assertNotNull(bob.manager.invitation(successor)).isPending)
            assertFalse(assertNotNull(carol.manager.invitation(successor)).isPending)
            assertNull(alice.manager.invitation(successor))
            assertEquals(
                "chat",
                bob.manager
                    .groupState(successor)
                    ?.profile
                    ?.name,
            )

            // The same conversation carries on, on the new suite.
            val hello =
                alice.manager
                    .buildTextMessage(successor, "post-quantum now")
                    .outbound.signedEvent
            assertIs<MarmotIngestResult.Message>(bob.manager.ingest(hello))
            assertIs<MarmotIngestResult.Message>(carol.manager.ingest(hello))
            val reply =
                bob.manager
                    .buildTextMessage(successor, "and back")
                    .outbound.signedEvent
            assertIs<MarmotIngestResult.Message>(alice.manager.ingest(reply))
        }

    /**
     * Finding 6: an erased predecessor's resumption PSKs are gone from its MLS state in memory and
     * in the stored copy, its convergence window included, whichever way it was erased: the admin
     * finishing Phase 2, a member joining the successor, or a member dismissing the "successor not
     * received" notice.
     */
    @Test
    fun anErasedPredecessorKeepsNoResumptionPskInItsStoredState() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            val carol = Member()
            classicalGroup(alice, bob, carol)
            var mark = bus.size
            alice.manager.reInit.requestUpgrade(g)
            bob.sync(mark)
            carol.sync(mark)
            alice.sync(bus.size - 2)
            mark = bus.size
            assertTrue(alice.manager.reInit.commitUpgrade(g))
            bob.sync(mark)
            carol.sync(mark)
            listOf(alice, bob, carol).forEach { it.settle() }

            val members = listOf(alice, bob, carol)
            // The secrets each device holds of the frozen predecessor, before any erase.
            val secrets =
                members.associateWith { m ->
                    val state = MlsGroupState.decodeTls(assertNotNull(m.stateStore.load(g)))
                    assertTrue(state.epochSecrets.resumptionPsk.isNotEmpty())
                    assertTrue(state.resumptionPsks.isNotEmpty())
                    listOf(state.epochSecrets.resumptionPsk) + state.resumptionPsks.values + state.retainedEpochs.map { it.resumptionPsk }.filter { it.isNotEmpty() }
                }
            // Convergence's retained window holds snapshots of older epochs, PSKs and all.
            for (m in members) {
                val window = assertNotNull(m.stateStore.loadConvergenceWindow(g))
                assertTrue(secrets.getValue(m).any { window.containsRun(it) }, "the window should start out holding a resumption PSK")
            }

            // Alice erases on finishing Phase 2, Bob on joining, Carol on dismissing the notice.
            val successor = assertNotNull(alice.manager.reInit.completeUpgrade(g))
            val bobsWelcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single { it.recipientPubKey == bob.pubKey }
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(bobsWelcome.giftWrapEvent))
            carol.manager.reInit.dismissSuccessorNotice(g)
            assertEquals(ReInitSuccessorStatus.DISMISSED, carol.manager.reInit.successorStatus(g))

            for (m in members) {
                assertTrue(assertNotNull(m.manager.reInit.predecessorRecord(g)).erased)
                assertTrue(
                    m.manager.groupManager
                        .getGroup(g)!!
                        .resumptionPskWiped,
                )
                val stored = assertNotNull(m.stateStore.load(g))
                val state = MlsGroupState.decodeTls(stored)
                assertTrue(state.epochSecrets.resumptionPsk.isEmpty())
                assertTrue(state.resumptionPsks.isEmpty())
                assertTrue(state.retainedEpochs.all { it.resumptionPsk.isEmpty() })
                for (secret in secrets.getValue(m)) assertFalse(stored.containsRun(secret), "a resumption PSK is still stored")
                // Nor does its convergence window: a frozen predecessor selects no branch, so the
                // window is down to the wiped state.
                val window = assertNotNull(m.stateStore.loadConvergenceWindow(g))
                for (secret in secrets.getValue(m)) assertFalse(window.containsRun(secret), "a resumption PSK is still in the convergence window")
                // Still a loadable, frozen predecessor.
                val restored = MlsGroup.restore(state)
                assertTrue(restored.reInitPending != null)
                assertTrue(restored.resumptionPskWiped)
            }
            // The successor is untouched.
            assertEquals(
                1L,
                bob.manager.groupManager
                    .getGroup(successor)!!
                    .epoch,
            )
        }

    private fun ByteArray.containsRun(needle: ByteArray): Boolean = (0..size - needle.size).any { i -> needle.indices.all { this[i + it] == needle[it] } }

    /** A [MarmotReInitStore] that records every write, by key. */
    private class RecordingStore(
        legacy: ByteArray? = null,
    ) : MarmotReInitStore {
        val inner = InMemoryMarmotReInitStore(legacy)
        val writes = mutableListOf<String>()
        val deletes = mutableListOf<String>()

        override suspend fun load(key: String) = inner.load(key)

        override suspend fun save(
            key: String,
            bytes: ByteArray,
        ) {
            writes.add(key)
            inner.save(key, bytes)
        }

        override suspend fun delete(key: String) {
            deletes.add(key)
            inner.delete(key)
        }

        override suspend fun keys() = inner.keys()

        override suspend fun loadLegacy() = inner.loadLegacy()

        override suspend fun deleteLegacy() = inner.deleteLegacy()
    }

    private fun welcome(
        id: Int,
        group: String,
    ) = ReInitPendingWelcome(id.toString(16).padStart(64, '0'), "0c".repeat(32), "{\"kind\":1059,\"big\":\"${"x".repeat(4096)}\"}", 444, Long.MAX_VALUE, group)

    /**
     * Finding 9: the store keeps a record per upgrade, so a change to one upgrade's Welcomes writes
     * that upgrade's record and nothing else, however many other upgrades hold Welcomes.
     */
    @Test
    fun oneUpgradesChangeWritesOnlyItsOwnRecord() =
        runBlocking<Unit> {
            val a = "a1".repeat(32)
            val b = "b2".repeat(32)
            val c = "c3".repeat(32)
            val state =
                ReInitStoreState(
                    pendingWelcomes = listOf(welcome(1, a), welcome(2, a), welcome(3, b), welcome(4, b), welcome(5, c)),
                    lineage = mapOf(a to "d4".repeat(32), b to "e5".repeat(32), c to "f6".repeat(32)),
                    acceptedWelcomes = listOf("07".repeat(32)),
                )
            val store = RecordingStore()
            state.records().forEach { (key, record) -> store.inner.save(key, record.encode()) }
            assertEquals(setOf(a, b, c, ReInitStoreState.GLOBAL_KEY), store.keys())
            val bBefore = store.load(b)!!.copyOf()
            val cBefore = store.load(c)!!.copyOf()

            val alice = Member()
            alice.manager.reInit.store = store
            alice.manager.reInit.restore()
            assertEquals(mapOf(a to "d4".repeat(32), b to "e5".repeat(32), c to "f6".repeat(32)), alice.manager.reInit.lineage())
            assertTrue(store.writes.isEmpty(), "reading writes nothing")

            alice.manager.reInit.welcomeDelivered(welcome(1, a).id)
            assertEquals(listOf(a), store.writes, "only the upgrade whose Welcome went out is rewritten")
            assertTrue(store.deletes.isEmpty())
            assertContentEquals(bBefore, store.load(b))
            assertContentEquals(cBefore, store.load(c))

            // C's last Welcome delivered: its record keeps only its lineage, and nothing else is written.
            store.writes.clear()
            alice.manager.reInit.welcomeDelivered(welcome(5, c).id)
            assertEquals(listOf(c), store.writes)
            assertContentEquals(bBefore, store.load(b))

            // A restart reads the same state back, each Welcome still named after its upgrade.
            val again = Member()
            again.manager.reInit.store = store
            again.manager.reInit.restore()
            assertEquals(mapOf(a to "d4".repeat(32), b to "e5".repeat(32), c to "f6".repeat(32)), again.manager.reInit.lineage())
            val back = ReInitStoreState.merge(store.keys().associateWith { ReInitStoreState.decode(store.load(it)) })
            assertEquals(listOf(welcome(2, a).id to a, welcome(3, b).id to b, welcome(4, b).id to b), back.pendingWelcomes.map { it.id to it.oldNostrGroupId }.sortedBy { it.first })
            assertEquals(listOf("07".repeat(32)), back.acceptedWelcomes)
        }

    /** A store an older version wrote as one blob (layout 1, 2 or 3) moves into records on first read. */
    @Test
    fun aSingleBlobStoreMovesIntoRecords() =
        runBlocking<Unit> {
            val a = "a1".repeat(32)
            val b = "b2".repeat(32)
            // As layout 3 held it: the Welcomes name no upgrade.
            val legacy =
                ReInitStoreState(
                    pendingWelcomes = listOf(welcome(1, ""), welcome(2, "")),
                    lineage = mapOf(a to "d4".repeat(32)),
                    predecessors = listOf(ReInitPredecessor(b, 1_700_000_000, 1_700_600_000)),
                    acceptedWelcomes = listOf("07".repeat(32)),
                ).encode()
            assertTrue(legacy.decodeToString().contains(ReInitStoreState.FORMAT_V3))
            val store = RecordingStore(legacy)
            val alice = Member()
            alice.manager.reInit.store = store
            alice.manager.reInit.restore()

            assertNull(store.loadLegacy(), "the blob is gone once its records are written")
            assertEquals(setOf(a, b, ReInitStoreState.GLOBAL_KEY), store.keys())
            assertEquals(mapOf(a to "d4".repeat(32)), alice.manager.reInit.lineage())
            assertEquals(
                1_700_600_000,
                alice.manager.reInit
                    .predecessorRecord(b)
                    ?.abandonmentDeadline,
            )
            // Welcomes of no known upgrade stay in the global record, and a delivery writes only it.
            assertEquals(2, ReInitStoreState.decode(store.load(ReInitStoreState.GLOBAL_KEY)).pendingWelcomes.size)
            store.writes.clear()
            alice.manager.reInit.welcomeDelivered(welcome(1, "").id)
            assertEquals(listOf(ReInitStoreState.GLOBAL_KEY), store.writes)
            assertEquals(listOf(welcome(2, "").id), ReInitStoreState.decode(store.load(ReInitStoreState.GLOBAL_KEY)).pendingWelcomes.map { it.id })
        }

    @Test
    fun aBackupOfThePredecessorRestoresIntoTheSuccessorThroughItsReInitLink() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member(deviceGroups = true)
            classicalGroup(alice, bob)
            val before = alice.manager.buildTextMessage(g, "before the upgrade")
            val oldChat =
                alice.manager.groupManager
                    .getGroup(g)!!
                    .groupId
                    .toHexKey()
            var mark = bus.size
            alice.manager.reInit.advance()
            bob.sync(mark)
            mark = bus.size - 1
            alice.sync(mark)
            mark = bus.size
            alice.manager.reInit.advance()
            bob.sync(mark)
            alice.settle()
            bob.settle()
            alice.manager.reInit.advance()
            val successor = assertNotNull(alice.manager.reInit.successorOf(g))
            assertIs<MarmotIngestResult.JoinedGroup>(
                bob.manager.ingest(
                    alice.manager.reInit
                        .pendingWelcomes()
                        .single()
                        .giftWrapEvent,
                ),
            )
            val groups = bob.manager.deviceGroups!!
            val newChat =
                bob.manager.groupManager
                    .getGroup(successor)!!
                    .groupId
                    .toHexKey()

            // Bob's lineage link is the ReInit the successor's origin names.
            val link = groups.backupReInitLinks().single()
            assertEquals(oldChat, link.predecessor)
            assertEquals(newChat, link.successor)
            assertEquals(pq.id, link.ciphersuite)

            // A bundle of the predecessor (a device that no longer holds it) lands in the successor.
            val item = HistoryEvent(before.innerEvent, assertNotNull(before.outbound.epoch))
            val bundle = HistoryBundles.Parsed(oldChat, item.position, item.position, listOf(item))
            val forged = ReInitLink(link.predecessor, link.successor, link.oldEpoch + 1, link.ciphersuite)
            assertEquals(MarmotDeviceGroupManager.BackupImport.NOT_A_MEMBER, groups.importBackupBundle(newChat, bundle, listOf(forged)), "an epoch the origin does not name is refused")
            assertFalse(bob.manager.loadStoredMessages(successor).any { "before the upgrade" in it })
            assertEquals(MarmotDeviceGroupManager.BackupImport.IMPORTED, groups.importBackupBundle(newChat, bundle, listOf(link)))
            assertTrue(bob.manager.loadStoredMessages(successor).any { "before the upgrade" in it })
        }

    @Test
    fun advanceRunsTheWholeUpgradeOnItsOwn() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            var mark = bus.size
            assertEquals(listOf(g), alice.manager.reInit.advance())
            bob.sync(mark)
            mark = bus.size - 1
            alice.sync(mark)
            mark = bus.size
            assertEquals(listOf(g), alice.manager.reInit.advance(), "commits once every offer is in")
            bob.sync(mark)
            alice.settle()
            bob.settle()
            assertEquals(listOf(g), alice.manager.reInit.advance(), "then creates the successor")
            val successor = assertNotNull(alice.manager.reInit.successorOf(g))
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcome.giftWrapEvent))
            assertEquals(successor, bob.manager.reInit.successorOf(g))
            assertTrue(
                alice.manager.reInit
                    .advance()
                    .isEmpty(),
                "nothing left to do",
            )
        }

    /**
     * Interop cell 155's shape: Bob joins while running only the classical suite, so his leaf lists
     * neither `0x0020` nor `0x8010`. He turns the suite on and his stale-leaf refresh commits a leaf
     * that lists both; only then does Alice's auto-upgrade ask, and Bob, whose sync replays the
     * request after answering it (its key spent), still follows into the successor.
     */
    @Test
    fun aMemberThatTurnsTheSuiteOnAfterJoiningRefreshesItsLeafThenFollows() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member(suites = listOf(1))
            classicalGroup(alice, bob)
            assertNotNull(alice.manager.reInit.upgradeBlocker(g), "bob's leaf does not list 0x0020")
            assertTrue(
                alice.manager.reInit
                    .advance()
                    .isEmpty(),
            )

            bob.manager.supportedCiphersuites = listOf(1, pq.id)
            var mark = bus.size
            // As `amy marmot pq-key refresh` runs it: the first pass draws the delay, the second is past it.
            assertEquals(listOf(g), bob.manager.refreshStaleLeaves() + bob.manager.refreshStaleLeaves(now = Long.MAX_VALUE / 2))
            alice.sync(mark)
            assertEquals(
                bob.manager.groupManager
                    .getGroup(g)!!
                    .epoch,
                alice.manager.groupManager
                    .getGroup(g)!!
                    .epoch,
            )
            assertNull(alice.manager.reInit.upgradeBlocker(g), "bob's refreshed leaf lists 0x0020 and 0x8010")

            mark = bus.size
            assertEquals(listOf(g), alice.manager.reInit.advance(), "the request")
            val request = bus.drop(mark).single()
            bob.sync(mark)
            val offer = bus.drop(mark + 1).single()
            assertFalse(bob.manager.ingest(request) is MarmotIngestResult.Message, "a replayed request is never a message")
            assertTrue(bus.last() === offer, "nor is it answered twice")
            alice.sync(mark + 1)
            assertTrue(
                alice.manager.reInit
                    .missingOffers(g)
                    .isEmpty(),
            )

            mark = bus.size
            assertEquals(listOf(g), alice.manager.reInit.advance(), "commits once every offer is in")
            bob.sync(mark)
            alice.settle()
            bob.settle()
            assertEquals(listOf(g), alice.manager.reInit.advance(), "then creates the successor")
            val successor = assertNotNull(alice.manager.reInit.successorOf(g))
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcome.giftWrapEvent))
            assertEquals(successor, bob.manager.reInit.successorOf(g))
            assertEquals(
                pq.id,
                bob.manager.groupManager
                    .getGroup(successor)!!
                    .cipherSuite.id,
            )
        }

    @Test
    fun theAutoUpgradeTiersPickWhichGroupsStart() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            alice.manager.reInit.autoUpgrade = ReInitAutoUpgradeTiers(directMessages = false, multiMemberGroups = true)
            assertTrue(
                alice.manager.reInit
                    .advance()
                    .isEmpty(),
                "a two-account chat is a direct message",
            )
            alice.manager.reInit.autoUpgrade = ReInitAutoUpgradeTiers(directMessages = true, multiMemberGroups = false)
            assertEquals(listOf(g), alice.manager.reInit.advance())
        }

    @Test
    fun aWelcomeAheadOfItsCommitIsDeferredThenJoins() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            var mark = bus.size
            alice.manager.reInit.requestUpgrade(g)
            bob.sync(mark)
            alice.sync(bus.size - 1)
            mark = bus.size
            assertTrue(alice.manager.reInit.commitUpgrade(g))
            val commit = bus.drop(mark).single()
            alice.settle()
            val successor = assertNotNull(alice.manager.reInit.completeUpgrade(g))
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()
            assertEquals(MarmotIngestResult.Ignored(MarmotGroupReInit.DEFERRED), bob.manager.ingest(welcome.giftWrapEvent))
            assertNull(bob.manager.groupManager.getGroup(successor))
            bob.manager.ingest(commit)
            assertNull(bob.manager.groupManager.getGroup(successor), "still waits for the ReInit's convergence pass")
            bob.settle()
            assertNotNull(bob.manager.groupManager.getGroup(successor), "the deferred Welcome joined once the commit applied")
        }

    @Test
    fun aClientWithoutTheSuiteAdvertisesNothingToUpgrade() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member(suites = listOf(1))
            classicalGroup(alice, bob)
            assertNotNull(alice.manager.reInit.upgradeBlocker(g), "bob's leaf does not list 0x0020")
            assertTrue(
                alice.manager.reInit
                    .advance()
                    .isEmpty(),
            )
        }

    @Test
    fun onlyADeviceRunningAnUpgradableSuiteAdvertises0x8010() =
        runBlocking<Unit> {
            val classical = Member(suites = listOf(1))
            val pqCapable = Member()

            suspend fun advertises(m: Member) =
                GroupReInitRules.advertisedComponents(
                    KeyPackageUtils.decodeKeyPackage(Base64.decode(m.manager.generateKeyPackageEvent(relays = emptyList()).content)).leafNode,
                )
            assertFalse(GroupReInitV1.COMPONENT_ID in advertises(classical))
            assertFalse(classical.manager.reInit.isSupported)
            assertTrue(GroupReInitV1.COMPONENT_ID in advertises(pqCapable))
            assertTrue(pqCapable.manager.reInit.isSupported)
        }

    @Test
    fun aClientWithoutTheComponentIsNotReady() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member(components = CurrentProfileGroupFactory.SUPPORTED_COMPONENTS - GroupReInitV1.COMPONENT_ID)
            classicalGroup(alice, bob)
            assertNotNull(alice.manager.reInit.upgradeBlocker(g))
        }

    @Test
    fun onlyAnActiveAdminUpgrades() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            assertNotNull(bob.manager.reInit.upgradeBlocker(g))
            assertFailsWith<IllegalStateException> { bob.manager.reInit.requestUpgrade(g) }
        }

    @Test
    fun aReInitWithAPathOrWithoutARotatedRoutingIsRefused() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            val group = alice.manager.groupManager.getGroup(g)!!
            val key = MlsCipherSuite.forId(pq.id).generateSignatureKeyPair().publicKey
            val good = GroupReInitRules.buildReInitExtensions(group.view().extensions, group.groupId, group.epoch, key, Random.nextBytes(32))
            // With an UpdatePath.
            assertFailsWith<IllegalStateException> {
                alice.manager.groupManager.stageOwn(g) { clone ->
                    clone.proposeReInit(Random.nextBytes(32), 1, MlsCipherSuite.forId(pq.id), good)
                    clone.commit()
                }
            }
            // The successor keeps the predecessor's nostr_group_id.
            val dictionary = AppDataDictionary.fromExtensionsOrEmpty(good)
            val sameRouting = dictionary.with(NostrRoutingV1.COMPONENT_ID, AppDataDictionary.fromExtensionsOrEmpty(group.view().extensions)[NostrRoutingV1.COMPONENT_ID]!!)
            val stale = good.map { if (it.extensionType == AppDataDictionary.EXTENSION_TYPE) sameRouting.toExtension() else it }
            assertFailsWith<IllegalStateException> {
                alice.manager.groupManager.stageOwn(g) { clone ->
                    clone.proposeReInit(Random.nextBytes(32), 1, MlsCipherSuite.forId(pq.id), stale)
                    clone.commit(pathWhenOptional = false)
                }
            }
            // Not an upgrade.
            assertFailsWith<IllegalStateException> {
                alice.manager.groupManager.stageOwn(g) { clone ->
                    clone.proposeReInit(Random.nextBytes(32), 1, MlsCipherSuite.DEFAULT, good)
                    clone.commit(pathWhenOptional = false)
                }
            }
            // The valid one passes.
            alice.manager.groupManager.stageOwn(g) { clone ->
                clone.proposeReInit(Random.nextBytes(32), 1, MlsCipherSuite.forId(pq.id), good)
                clone.commit(pathWhenOptional = false)
            }
            assertFalse(alice.manager.isReInitialized(g), "staging never applies")
        }

    /** Runs the whole upgrade of [g] with [alice] as admin; returns the successor id, Welcomes not yet ingested. */
    private suspend fun upgradeUpToWelcomes(
        alice: Member,
        others: List<Member>,
    ): String {
        var mark = bus.size
        alice.manager.reInit.requestUpgrade(g)
        others.forEach { it.sync(mark) }
        alice.sync(mark + 1)
        mark = bus.size
        assertTrue(alice.manager.reInit.commitUpgrade(g))
        others.forEach { it.sync(mark) }
        (others + alice).forEach { it.settle() }
        return assertNotNull(alice.manager.reInit.completeUpgrade(g))
    }

    @Test
    fun aMemberWithoutAWrapKeyGetsAKind444NamingItsOfferByRef() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member(components = withReInit - AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1)
            val carol = Member()
            classicalGroup(alice, bob, carol)
            val successor = upgradeUpToWelcomes(alice, listOf(bob, carol))
            val welcomes =
                alice.manager.reInit
                    .pendingWelcomes()
                    .associateBy { it.recipientPubKey }
            assertEquals(444, welcomes.getValue(bob.pubKey).welcomeKind)
            assertEquals(442, welcomes.getValue(carol.pubKey).welcomeKind)
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcomes.getValue(bob.pubKey).giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(carol.manager.ingest(welcomes.getValue(carol.pubKey).giftWrapEvent))
            assertEquals(
                3,
                bob.manager.groupManager
                    .getGroup(successor)!!
                    .memberCount,
            )
        }

    @Test
    fun theSuccessorTreeMustBeABijectionOfThePredecessors() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            val carol = Member()
            classicalGroup(alice, bob, carol)
            val successor = upgradeUpToWelcomes(alice, listOf(bob, carol))
            val old = alice.manager.groupManager.getGroup(g)!!
            val new = alice.manager.groupManager.getGroup(successor)!!
            val origin = assertNotNull(GroupReInitV1.originIn(new.view().extensions))
            val oldLeaves = GroupReInitRules.oldLeavesOf(old.view())
            val newLeaves = new.members().map { it.second }
            val creator = new.members().first { it.first == new.leafIndex }.second

            fun verify(
                leaves: List<LeafNode>,
                sender: LeafNode = creator,
                oldOnes: List<GroupReInitRules.OldLeaf> = oldLeaves,
            ) = GroupReInitRules.verifySuccessorTree(old.groupId, old.cipherSuite.id, oldOnes, origin.primaryCreatorSignatureKey, sender, leaves)

            assertEquals(old.leafIndex, verify(newLeaves), "the creator's old leaf is the one no proof names")
            // A leaf left out.
            assertFailsWith<IllegalStateException> { verify(newLeaves.filter { GroupReInitV1.leafProofOf(it)?.oldLeafIndex != 1L }) }
            // A proof under another old leaf's key.
            val swapped = oldLeaves.map { if (it.index == 1) GroupReInitRules.OldLeaf(1, oldLeaves.first { o -> o.index == 2 }.signatureKey, it.identity) else it }
            assertFailsWith<IllegalStateException> { verify(newLeaves, oldOnes = swapped) }
            // A GroupInfo signed by anyone but the named creator.
            assertFailsWith<IllegalStateException> { verify(newLeaves, sender = newLeaves.first { it !== creator }) }
        }
}
