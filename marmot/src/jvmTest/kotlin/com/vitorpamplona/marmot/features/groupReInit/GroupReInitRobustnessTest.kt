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

import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.appComponents.GroupReInitV1
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.MarmotPublisher
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlob
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlobs
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeSendPolicy
import com.vitorpamplona.marmot.foundation.appEvents.MarmotAppEvent
import com.vitorpamplona.marmot.foundation.appEvents.MarmotSystemEvent
import com.vitorpamplona.marmot.foundation.appEvents.MarmotSystemType
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSigner
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip57Zaps.ZapRequestEvent
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.util.concurrent.ConcurrentHashMap
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The ReInit flow when things go wrong: an unconfirmed publish, a stale offer, a crash between two
 * stores, a slow signer, two commits at once, a Welcome that waits.
 */
class GroupReInitRobustnessTest {
    private val g = "7".repeat(64)
    private val pq = MlsCiphersuite.PQ

    /** Every event any member published, for the others to ingest. */
    private val bus = mutableListOf<Event>()

    /** Signs through [inner], but waits on [gate] first while one is set: a remote signer waiting on the user. */
    private class GatedSigner(
        private val inner: NostrSigner,
    ) : NostrSigner(inner.pubKey) {
        @Volatile
        var gate: CompletableDeferred<Unit>? = null

        /** Completed when a signature starts waiting on [gate]. */
        @Volatile
        var waiting = CompletableDeferred<Unit>()

        override fun isWriteable() = inner.isWriteable()

        override suspend fun <T : Event> sign(
            createdAt: Long,
            kind: Int,
            tags: Array<Array<String>>,
            content: String,
        ): T {
            gate?.let {
                waiting.complete(Unit)
                it.await()
            }
            return inner.sign(createdAt, kind, tags, content)
        }

        override suspend fun nip04Encrypt(
            plaintext: String,
            toPublicKey: HexKey,
        ) = inner.nip04Encrypt(plaintext, toPublicKey)

        override suspend fun nip04Decrypt(
            ciphertext: String,
            fromPublicKey: HexKey,
        ) = inner.nip04Decrypt(ciphertext, fromPublicKey)

        override suspend fun nip44Encrypt(
            plaintext: String,
            toPublicKey: HexKey,
        ) = inner.nip44Encrypt(plaintext, toPublicKey)

        override suspend fun nip44Decrypt(
            ciphertext: String,
            fromPublicKey: HexKey,
        ) = inner.nip44Decrypt(ciphertext, fromPublicKey)

        override suspend fun decryptZapEvent(event: ZapRequestEvent) = inner.decryptZapEvent(event)

        override suspend fun deriveKey(nonce: HexKey) = inner.deriveKey(nonce)

        override suspend fun signPsbt(psbtHex: String) = inner.signPsbt(psbtHex)

        override fun hasForegroundSupport() = inner.hasForegroundSupport()
    }

    /** A [MarmotReInitStore] that counts its writes and can fail one, as a process killed mid-write. */
    private class CrashingStore : MarmotReInitStore {
        private val records = ConcurrentHashMap<String, ByteArray>()
        var saves = 0

        /** The next record save whose state matches fails, once. */
        var crashWhen: ((ReInitStoreState) -> Boolean)? = null

        override suspend fun load(key: String): ByteArray? = records[key]?.copyOf()

        override suspend fun save(
            key: String,
            bytes: ByteArray,
        ) {
            crashWhen?.let { crash ->
                if (crash(ReInitStoreState.decode(bytes))) {
                    crashWhen = null
                    throw IllegalStateException("killed while saving")
                }
            }
            saves++
            records[key] = bytes.copyOf()
        }

        override suspend fun delete(key: String) {
            records.remove(key)
        }

        override suspend fun keys(): Set<String> = records.keys.toSet()

        fun state() = ReInitStoreState.merge(records.mapValues { ReInitStoreState.decode(it.value) })
    }

    /** A Blossom stand-in: every upload lands at one root. */
    private class MemoryBlobs : RatchetTreeBlobs {
        val stored = mutableMapOf<String, ByteArray>()
        var uploads = 0
        var fetches = 0

        override suspend fun upload(
            blob: ByteArray,
            preferredServers: List<String>,
        ): List<String> {
            uploads++
            stored["$ROOT/${RatchetTreeBlob.hashOf(blob)}"] = blob
            return listOf("$ROOT/")
        }

        override suspend fun fetch(
            url: String,
            maxBytes: Long,
        ): ByteArray? {
            fetches++
            return stored[url]?.takeIf { it.size <= maxBytes }
        }

        companion object {
            const val ROOT = "https://blobs.invalid"
        }
    }

    private inner class Member(
        blobs: RatchetTreeBlobs? = null,
    ) {
        val signer = GatedSigner(NostrSignerInternal(KeyPair()))
        val published = mutableListOf<Event>()

        /** False: a relay takes each kind 445 Commit but its acknowledgement never arrives. */
        @Volatile
        var ackCommits = true
        val store = CrashingStore()
        val manager =
            MarmotManager(
                signer,
                SnapshotStateStore(),
                SnapshotMessageStore(),
                SnapshotBundleStore(),
                publisher =
                    MarmotPublisher { event, _ ->
                        published.add(event)
                        bus.add(event)
                        event.kind != 445 || ackCommits
                    },
                supportedComponents = CurrentProfileGroupFactory.SUPPORTED_COMPONENTS,
            ).also {
                it.supportedCiphersuites = listOf(1, pq.id)
                it.reInit.autoUpgradeDelayMaxSecs = 0
                it.reInit.store = store
                if (blobs != null) {
                    it.ratchetTreeBlobs = blobs
                    it.ratchetTreeSendPolicy = RatchetTreeSendPolicy.WHEN_SUPPORTED
                }
            }
        val pubKey get() = signer.pubKey

        suspend fun settle() = manager.driveConvergenceToSettlement(pollMs = 5)

        suspend fun sync(from: Int = 0): List<MarmotIngestResult> = bus.drop(from).filter { it !in published }.map { manager.ingest(it) }

        fun reInitRows(): List<MarmotSystemEvent> =
            runBlocking {
                manager
                    .loadStoredMessages(g)
                    .mapNotNull { Event.fromJsonOrNull(it) }
                    .filter { it.kind == MarmotAppEvent.KIND_SYSTEM }
                    .mapNotNull { MarmotSystemEvent.fromAppEvent(MarmotAppEvent.fromEvent(it)) }
                    .filter { it.systemType == MarmotSystemType.GROUP_REINITIALIZED }
            }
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
        return alice
    }

    /** The request, and every other member's offer recorded by [alice]. */
    private suspend fun collectOffers(
        alice: Member,
        others: List<Member>,
    ) {
        val mark = bus.size
        alice.manager.reInit.requestUpgrade(g)
        others.forEach { it.sync(mark) }
        alice.sync(mark + 1)
        assertTrue(
            alice.manager.reInit
                .missingOffers(g)
                .isEmpty(),
        )
    }

    /** Through Phase 1, every member settled: returns nothing; [alice] then runs Phase 2. */
    private suspend fun commitAndSettle(
        alice: Member,
        others: List<Member>,
    ) {
        collectOffers(alice, others)
        val mark = bus.size
        assertTrue(alice.manager.reInit.commitUpgrade(g))
        others.forEach { it.sync(mark) }
        (others + alice).forEach { it.settle() }
    }

    @Test
    fun anUnconfirmedReInitPublishKeepsTheCreatorKeyAndFinishesOnceARetryLands() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            collectOffers(alice, listOf(bob))

            // The relay takes the ReInit, but its acknowledgement is lost.
            alice.ackCommits = false
            var mark = bus.size
            assertFalse(alice.manager.reInit.commitUpgrade(g))
            assertEquals(
                ReInitAdminUpgrade.PHASE_COMMITTED,
                alice.manager.reInit
                    .upgradeIn(g)
                    ?.phase,
                "an unconfirmed publish keeps the creator key",
            )
            bob.sync(mark)
            bob.settle()
            assertTrue(bob.manager.isReInitialized(g), "members froze on the relay's copy")

            // The next pass retries the publish obligation, then Phase 2 runs.
            alice.ackCommits = true
            mark = bus.size
            alice.manager.reInit.advance()
            alice.settle()
            alice.manager.reInit.advance()
            val successor = assertNotNull(alice.manager.reInit.successorOf(g), "the successor exists")
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcome.giftWrapEvent))
            assertEquals(successor, bob.manager.reInit.successorOf(g))
            assertEquals(alice.pubKey, alice.reInitRows().single().actor, "the ReInit's row, once")
            assertTrue(bus.size > mark)
        }

    @Test
    fun anOfferFromALeafThatLeftIsNotSelectedForTheSuccessor() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            val carol = Member()
            classicalGroup(alice, bob, carol)
            collectOffers(alice, listOf(bob, carol))
            assertEquals(
                2,
                alice.manager.reInit
                    .upgradeIn(g)!!
                    .offers.size,
            )

            // Carol goes while Alice collects: her offer stays behind in the record.
            val carolLeaf =
                alice.manager.groupManager
                    .getGroup(g)!!
                    .members()
                    .first { alice.manager.groupManager.memberIdentityHex(g, it.first) == carol.pubKey }
                    .first
            var mark = bus.size
            alice.manager.removeMember(g, carolLeaf)
            bob.sync(mark)
            collectOffers(alice, listOf(bob))

            mark = bus.size
            assertTrue(alice.manager.reInit.commitUpgrade(g))
            assertEquals(
                1,
                alice.manager.reInit
                    .upgradeIn(g)!!
                    .offers.size,
                "the commit keeps only the offers it selected",
            )
            bob.sync(mark)
            alice.settle()
            bob.settle()
            val successor = assertNotNull(alice.manager.reInit.completeUpgrade(g), "Phase 2 ignores the stale offer")
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()
            assertEquals(bob.pubKey, welcome.recipientPubKey)
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcome.giftWrapEvent))
            assertEquals(
                2,
                bob.manager.groupManager
                    .getGroup(successor)!!
                    .memberCount,
            )
        }

    @Test
    fun aCrashDuringPhase2ResumesIntoTheSameSuccessor() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            commitAndSettle(alice, listOf(bob))

            alice.store.crashWhen = { it.lineage.containsKey(g) }
            assertTrue(runCatching { alice.manager.reInit.completeUpgrade(g) }.isFailure, "killed while saving Phase 2")

            val successor = assertNotNull(alice.manager.reInit.completeUpgrade(g), "the next pass finishes Phase 2")
            assertEquals(successor, alice.manager.reInit.successorOf(g))
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcome.giftWrapEvent))
            assertEquals(successor, bob.manager.reInit.successorOf(g))
            val hello =
                alice.manager
                    .buildTextMessage(successor, "same successor")
                    .outbound.signedEvent
            assertIs<MarmotIngestResult.Message>(bob.manager.ingest(hello))
        }

    @Test
    fun aPhase2StagedButNeverAdoptedIsAdoptedFromItsSavedState() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            commitAndSettle(alice, listOf(bob))
            alice.store.crashWhen = { it.lineage.containsKey(g) }
            assertTrue(runCatching { alice.manager.reInit.completeUpgrade(g) }.isFailure)
            val staged =
                alice.store
                    .state()
                    .phase2
                    .single()
            // As if the process died before the successor's state was written.
            alice.manager.groupManager.removeGroupState(staged.newNostrGroupId)
            assertNull(alice.manager.groupManager.getGroup(staged.newNostrGroupId))

            assertEquals(staged.newNostrGroupId, alice.manager.reInit.completeUpgrade(g))
            assertTrue(
                alice.store
                    .state()
                    .phase2
                    .isEmpty(),
            )
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcome.giftWrapEvent))
            val reply =
                bob.manager
                    .buildTextMessage(staged.newNostrGroupId, "the staged successor")
                    .outbound.signedEvent
            assertIs<MarmotIngestResult.Message>(alice.manager.ingest(reply))
        }

    @Test
    fun aCrashAfterAMemberAdoptedTheSuccessorStillRecordsItsLineage() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            commitAndSettle(alice, listOf(bob))
            val successor = assertNotNull(alice.manager.reInit.completeUpgrade(g))
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()

            bob.store.crashWhen = { it.lineage.containsKey(g) }
            val first = bob.manager.ingest(welcome.giftWrapEvent)
            assertFalse(first is MarmotIngestResult.JoinedGroup, "killed while saving: $first")
            assertNotNull(bob.manager.groupManager.getGroup(successor), "the successor was adopted before the crash")

            bob.manager.ingest(welcome.giftWrapEvent)
            assertEquals(successor, bob.manager.reInit.successorOf(g), "the Welcome's second pass records the lineage")
            assertEquals(ReInitSuccessorStatus.RECEIVED, bob.manager.reInit.successorStatus(g))
            assertTrue(
                bob.store
                    .state()
                    .offers
                    .none { it.oldNostrGroupId == g },
                "the offers are gone",
            )
        }

    @Test
    fun aSignerWaitingOnTheUserDoesNotHoldTheReInitLock() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            val mark = bus.size
            alice.manager.reInit.requestUpgrade(g)

            bob.signer.gate = CompletableDeferred()
            val answering = launch { bob.sync(mark) }
            withTimeout(5_000) { bob.signer.waiting.await() }
            // Bob's signer waits for the user while minting his offer: ReInit reads still answer.
            withTimeout(2_000) {
                bob.manager.reInit.lineage()
                bob.manager.reInit.successorOf(g)
            }
            bob.signer.gate!!.complete(Unit)
            bob.signer.gate = null
            answering.join()
            alice.sync(mark + 1)
            assertTrue(
                alice.manager.reInit
                    .missingOffers(g)
                    .isEmpty(),
                "the offer still went out",
            )
        }

    @Test
    fun twoCommitsAtOnceCommitOneReInitWithTheKeyItNames() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            collectOffers(alice, listOf(bob))

            alice.signer.gate = CompletableDeferred()
            val calls = List(2) { async { runCatching { alice.manager.reInit.commitUpgrade(g) } } }
            delay(200)
            alice.signer.gate!!.complete(Unit)
            alice.signer.gate = null
            val results = calls.awaitAll()
            assertEquals(1, results.count { it.getOrNull() == true }, "one ReInit: $results")

            val upgrade = assertNotNull(alice.manager.reInit.upgradeIn(g))
            assertEquals(ReInitAdminUpgrade.PHASE_COMMITTED, upgrade.phase)
            val reinit =
                alice.manager.groupManager
                    .getGroup(g)!!
                    .reInitPending!!
            assertContentEquals(GroupReInitV1.originIn(reinit.extensions)!!.primaryCreatorSignatureKey, upgrade.creatorPublicKey, "the kept key is the one the ReInit names")
            alice.settle()
            assertNotNull(alice.manager.reInit.completeUpgrade(g))
        }

    @Test
    fun aDeferredWelcomeIsNotRewrittenOnEveryPass() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            collectOffers(alice, listOf(bob))
            val mark = bus.size
            assertTrue(alice.manager.reInit.commitUpgrade(g))
            val commit = bus.drop(mark).single()
            alice.settle()
            val successor = assertNotNull(alice.manager.reInit.completeUpgrade(g))
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()
            assertEquals(MarmotIngestResult.Ignored(MarmotGroupReInit.DEFERRED), bob.manager.ingest(welcome.giftWrapEvent))

            val before = bob.store.saves
            repeat(3) { bob.manager.reInit.advance() }
            assertEquals(before, bob.store.saves, "a Welcome whose commit has not settled is left alone")
            assertEquals(
                1,
                bob.store
                    .state()
                    .deferredWelcomes.size,
            )

            bob.manager.ingest(commit)
            bob.settle()
            assertNotNull(bob.manager.groupManager.getGroup(successor), "it joins once its commit settles")
            assertTrue(
                bob.store
                    .state()
                    .deferredWelcomes
                    .isEmpty(),
            )
        }

    @Test
    fun anOwnOfferPastItsLifetimeIsPruned() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            collectOffers(alice, listOf(bob))
            val offer =
                bob.store
                    .state()
                    .offers
                    .single()
            bob.manager.reInit.advance(now = offer.notAfter + 1)
            assertTrue(
                bob.store
                    .state()
                    .offers
                    .isEmpty(),
                "an offer past its not_after is erased",
            )
        }

    @Test
    fun phase2SendsTheTreeByReferenceWhenEveryOfferTakesIt() =
        runBlocking<Unit> {
            val server = MemoryBlobs()
            val alice = Member(server)
            val bob = Member(server)
            val carol = Member(server)
            classicalGroup(alice, bob, carol)
            val uploadsBefore = server.uploads
            commitAndSettle(alice, listOf(bob, carol))
            val successor = assertNotNull(alice.manager.reInit.completeUpgrade(g))
            assertEquals(uploadsBefore + 1, server.uploads, "the successor's tree was stored once")
            val welcomes = alice.manager.reInit.pendingWelcomes()
            assertEquals(2, welcomes.size)
            for (w in welcomes) {
                val member = if (w.recipientPubKey == bob.pubKey) bob else carol
                val fetched = server.fetches
                val joined = member.manager.ingest(w.giftWrapEvent)
                assertIs<MarmotIngestResult.JoinedGroup>(joined, (joined as? MarmotIngestResult.Failure)?.message)
                assertTrue(server.fetches > fetched, "the member fetched the tree the Welcome names")
                assertEquals(
                    3,
                    member.manager.groupManager
                        .getGroup(successor)!!
                        .memberCount,
                )
            }
        }

    @Test
    fun anInlineWelcomePastTheRelayEventSizeRefusesTheCommit() {
        assertEquals(null, MarmotGroupReInit.inlineWelcomeProblem(estimatedTreeBytes = 100_000, memberCount = 20))
        assertNotNull(MarmotGroupReInit.inlineWelcomeProblem(estimatedTreeBytes = 1_500_000, memberCount = 300))
    }
}
