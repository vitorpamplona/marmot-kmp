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
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.MarmotPublisher
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.marmot.protocolCore.GroupLifecycleState
import com.vitorpamplona.mls.InternalMlsApi
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.quartz.marmot.mip03GroupMessages.GroupEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.io.File
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The places our ReInit used to differ from MDK 0.24.0 (`marmot/plans/2026-12-30-group-reinit.md`,
 * "Simplified against MDK"), each pinned to MDK's behaviour.
 */
class GroupReInitMdkParityTest {
    private val g = "7".repeat(64)
    private val pq = MlsCiphersuite.PQ
    private val prettyJson = Json { prettyPrint = true }

    /** Every event any member published, for the others to ingest. */
    private val bus = mutableListOf<Event>()

    private inner class Member(
        delayMax: Long = 0,
    ) {
        val signer = NostrSignerInternal(KeyPair())
        val published = mutableListOf<Event>()

        /** Whether a relay takes what this member publishes. */
        var online = true
        val manager =
            MarmotManager(
                signer,
                SnapshotStateStore(),
                SnapshotMessageStore(),
                SnapshotBundleStore(),
                publisher =
                    MarmotPublisher { event, _ ->
                        if (online) {
                            published.add(event)
                            bus.add(event)
                        }
                        online
                    },
                supportedComponents = CurrentProfileGroupFactory.SUPPORTED_COMPONENTS,
            ).also {
                it.supportedCiphersuites = listOf(1, pq.id)
                it.reInit.autoUpgradeDelayMaxSecs = delayMax
            }
        val pubKey get() = signer.pubKey

        suspend fun sync(from: Int = 0): List<MarmotIngestResult> = bus.drop(from).filter { it !in published }.map { manager.ingest(it) }

        suspend fun settle() = manager.driveConvergenceToSettlement(pollMs = 5)

        suspend fun stored(): ReInitStoreState = manager.reInit.store.let { store -> ReInitStoreState.merge(store.keys().associateWith { ReInitStoreState.decode(store.load(it)) }) }
    }

    private suspend fun classicalGroup(vararg members: Member) {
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
    }

    private fun kinds(from: Int) = bus.drop(from).count { it is GroupEvent }

    /** Request, offers and the settled commit; returns the bus mark before the commit. */
    private suspend fun committed(
        alice: Member,
        others: List<Member>,
    ): Int {
        var mark = bus.size
        alice.manager.reInit.requestUpgrade(g)
        others.forEach { it.sync(mark) }
        alice.sync(mark + 1)
        mark = bus.size
        assertTrue(alice.manager.reInit.commitUpgrade(g))
        others.forEach { it.sync(mark) }
        (others + alice).forEach { it.settle() }
        return mark
    }

    @Test
    fun aMemberAnswersARequestAfterMdksJitter() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member(delayMax = 900)
            classicalGroup(alice, bob)
            val now = TimeUtils.now()
            val mark = bus.size
            alice.manager.reInit.requestUpgrade(g, now = now)
            bob.sync(mark)
            assertEquals(1, kinds(mark), "no offer before the 5-60 s jitter")
            bob.manager.reInit.advance(now + 4)
            assertEquals(1, kinds(mark), "the jitter is at least 5 s")
            bob.manager.reInit.advance(now + 61)
            assertEquals(2, kinds(mark), "the offer goes out once the jitter ran out")
            alice.sync(mark + 1)
            assertTrue(
                alice.manager.reInit
                    .missingOffers(g)
                    .isEmpty(),
            )
        }

    @Test
    fun anOwedAnswerOutlivesARestart() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member(delayMax = 900)
            classicalGroup(alice, bob)
            val now = TimeUtils.now()
            val mark = bus.size
            alice.manager.reInit.requestUpgrade(g, now = now)
            bob.sync(mark)
            // A one-shot client (`amy`) exits inside the jitter: the answer it owes is in the store.
            assertEquals(1, bob.stored().owedAnswers.size)
            // A restart of a version before the store's records: the whole state as one blob.
            bob.manager.reInit.store = InMemoryMarmotReInitStore(legacy = bob.stored().encode())
            bob.manager.reInit.restore()
            // The one-shot client's verbs send what is owed without running the admin timer.
            assertEquals(1, bob.manager.reInit.sendOwed(now + 61))
            assertEquals(2, kinds(mark), "the restarted member still answers")
            assertTrue(bob.stored().owedAnswers.isEmpty())
        }

    @Test
    fun theAutoUpgradeWaitsARandomDelayBeforeTheRequestAndBeforeTheCommit() =
        runBlocking<Unit> {
            val alice = Member(delayMax = 900)
            val bob = Member()
            classicalGroup(alice, bob)
            val now = TimeUtils.now()
            val mark = bus.size
            alice.manager.reInit.advance(now)
            val scheduled = assertNotNull(alice.manager.reInit.upgradeIn(g))
            assertEquals(ReInitAdminUpgrade.PHASE_SCHEDULED, scheduled.phase)
            assertTrue(scheduled.dueAt in now..now + 900)
            if (scheduled.dueAt > now) assertEquals(0, kinds(mark), "nothing goes out before the delay")
            alice.manager.reInit.advance(now + 900)
            assertEquals(
                ReInitAdminUpgrade.PHASE_COLLECTING,
                alice.manager.reInit
                    .upgradeIn(g)!!
                    .phase,
            )
            assertEquals(1, kinds(mark))
            bob.sync(mark)
            alice.sync(mark + 1)
            // Every offer is in: the commit waits a second delay, then goes out.
            alice.manager.reInit.advance(now + 900)
            val countdown = alice.manager.reInit.upgradeIn(g)!!
            assertTrue(countdown.dueAt in now + 900..now + 1800)
            alice.manager.reInit.advance(now + 1800)
            assertTrue(alice.manager.isReInitialized(g))
        }

    @Test
    fun anUnansweredRequestIsSentAgainADayLater() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            val now = TimeUtils.now()
            alice.manager.reInit.requestUpgrade(g, now = now)
            val first =
                alice.manager.reInit
                    .upgradeIn(g)!!
                    .requestId
            val mark = bus.size
            alice.manager.reInit.advance(now + 3600)
            assertEquals(0, kinds(mark), "an hour is not a day")
            alice.manager.reInit.advance(now + MarmotGroupReInit.REREQUEST_SECS)
            assertEquals(1, kinds(mark))
            assertNotEquals(
                first,
                alice.manager.reInit
                    .upgradeIn(g)!!
                    .requestId,
            )
        }

    @Test
    fun aRequestFromAnOlderEpochIsReplacedByAFreshOne() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            alice.manager.reInit.requestUpgrade(g)
            val first =
                alice.manager.reInit
                    .upgradeIn(g)!!
                    .requestId
            alice.manager.setGroupProfile(g, "renamed", "")
            alice.manager.reInit.advance()
            val next = alice.manager.reInit.upgradeIn(g)!!
            assertNotEquals(first, next.requestId)
            assertEquals(1, kinds(bus.size - 1), "the fresh request went out at once (no delay configured)")
            assertEquals(ReInitAdminUpgrade.PHASE_COLLECTING, next.phase)
        }

    @Test
    fun anOfferWithLessThanAWeekLeftIsRecordedButNotSelectable() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            val mark = bus.size
            alice.manager.reInit.requestUpgrade(g)
            bob.sync(mark)
            alice.sync(mark + 1)
            val offer =
                alice.manager.reInit
                    .upgradeIn(g)!!
                    .offers
                    .single()
            assertTrue(
                alice.manager.reInit
                    .missingOffers(g)
                    .isEmpty(),
            )
            val sixDaysLeft = offer.notAfter - 6 * 86_400
            assertEquals(listOf(1), alice.manager.reInit.missingOffers(g, sixDaysLeft))
            assertFailsWith<IllegalStateException> { alice.manager.reInit.commitUpgrade(g, sixDaysLeft) }
        }

    @Test
    fun theSuccessorGroupIdIsSixteenBytesAndTheReInitSettlesThroughAConvergencePass() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            val mark = bus.size
            alice.manager.reInit.requestUpgrade(g)
            bob.sync(mark)
            alice.sync(mark + 1)
            assertTrue(alice.manager.reInit.commitUpgrade(g))
            assertEquals(GroupLifecycleState.RECOVERING, alice.manager.lifecycle(g), "MDK's detect_fork before Reinitialized")
            assertNull(alice.manager.reInit.completeUpgrade(g), "Phase 2 waits for branch selection")
            alice.settle()
            assertEquals(GroupLifecycleState.STABLE, alice.manager.lifecycle(g))
            assertEquals(
                16,
                alice.manager.groupManager
                    .getGroup(g)!!
                    .reInitPending!!
                    .groupId.size,
            )
            assertNotNull(alice.manager.reInit.completeUpgrade(g))
        }

    @Test
    fun aSettledPredecessorDropsItsTraffic() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            val late =
                bob.manager
                    .buildTextMessage(g, "sent before the ReInit")
                    .outbound.signedEvent
            committed(alice, listOf(bob))
            assertEquals(MarmotIngestResult.Ignored(MarmotGroupReInit.RETIRED), alice.manager.ingest(late))
        }

    @Test
    fun aSuccessorThatNeverArrivesRaisesTheNoticeAndADismissalErasesThePredecessor() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            committed(alice, listOf(bob))
            assertNotNull(alice.manager.reInit.completeUpgrade(g))
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()
            val now = TimeUtils.now()
            assertEquals(ReInitSuccessorStatus.AWAITING, bob.manager.reInit.successorStatus(g, now))
            assertEquals(ReInitSuccessorStatus.NOT_RECEIVED, bob.manager.reInit.successorStatus(g, now + MarmotGroupReInit.SUCCESSOR_NOTICE_DELAY_SECS + 1))
            bob.manager.reInit.dismissSuccessorNotice(g)
            assertEquals(ReInitSuccessorStatus.DISMISSED, bob.manager.reInit.successorStatus(g))
            assertTrue(bob.stored().offers.isEmpty(), "the dismissal erased the unused offer")
            assertIs<MarmotIngestResult.Failure>(bob.manager.ingest(welcome.giftWrapEvent), "no ReInit Welcome joins an erased predecessor")
            assertEquals(ReInitSuccessorStatus.RECEIVED, alice.manager.reInit.successorStatus(g))
        }

    @Test
    fun thePredecessorIsErasedAtItsAbandonmentDeadline() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            committed(alice, listOf(bob))
            bob.manager.reInit.advance()
            val record = assertNotNull(bob.manager.reInit.predecessorRecord(g))
            val offer = bob.stored().offers.single()
            assertEquals(offer.notAfter, record.abandonmentDeadline, "a member's deadline is its latest offer's not_after")
            bob.manager.reInit.advance(record.abandonmentDeadline)
            assertTrue(bob.stored().offers.isEmpty())
            assertTrue(
                bob.manager.reInit
                    .predecessorRecord(g)!!
                    .erased,
            )
        }

    @Test
    fun aDeferredWelcomeWaitsInTheStoreAndJoinsOnce() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            var mark = bus.size
            alice.manager.reInit.requestUpgrade(g)
            bob.sync(mark)
            alice.sync(mark + 1)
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
            assertEquals(1, bob.stored().deferredWelcomes.size, "durable, not in memory")
            // A restart: the in-memory state is gone, the store is not.
            bob.manager.reInit.restore()
            bob.manager.ingest(commit)
            bob.settle()
            assertNotNull(bob.manager.groupManager.getGroup(successor))
            assertTrue(bob.stored().deferredWelcomes.isEmpty())
            assertEquals(1, bob.stored().acceptedWelcomes.size)
            // The offer it used is erased with the PSK, so a second copy is no ReInit Welcome any more.
            val again = bob.manager.ingest(welcome.giftWrapEvent)
            assertTrue(again !is MarmotIngestResult.JoinedGroup, "a second copy joins nothing: $again")
        }

    @Test
    fun anOrdinaryWelcomeIntoAKnownSuccessorOrPredecessorIsRefused() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            committed(alice, listOf(bob))
            val successor = assertNotNull(alice.manager.reInit.completeUpgrade(g))
            val group = alice.manager.groupManager.getGroup(successor)!!
            assertFailsWith<IllegalStateException> { alice.manager.reInit.admitOrdinaryWelcome(group, successor) }
            assertFailsWith<IllegalStateException> { alice.manager.reInit.admitOrdinaryWelcome(group, g) }
            // An epoch-1 group naming a ReInit origin is a successor whatever its id.
            assertNotNull(GroupReInitV1.originIn(group.view().extensions))
            assertFailsWith<IllegalStateException> { alice.manager.reInit.admitOrdinaryWelcome(group, "9".repeat(64)) }
        }

    @Test
    fun successorWelcomesLapseAfterTheirDeliveryWindow() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            committed(alice, listOf(bob))
            assertNotNull(alice.manager.reInit.completeUpgrade(g))
            val now = TimeUtils.now()
            assertEquals(
                1,
                alice.manager.reInit
                    .pendingWelcomes(now)
                    .size,
            )
            assertTrue(
                alice.manager.reInit
                    .pendingWelcomes(now + MarmotGroupReInit.WELCOME_DELIVERY_WINDOW_SECS + 1)
                    .isEmpty(),
            )
        }

    @Test
    fun requestsAndOffersStayOwedUntilARelayTakesThem() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            alice.online = false
            alice.manager.reInit.requestUpgrade(g)
            assertEquals(1, alice.stored().outbox.size, "the request is queued, not lost")
            // A restart in between: the queue is in the store.
            alice.manager.reInit.restore()
            val mark = bus.size
            alice.online = true
            alice.manager.reInit.advance()
            assertEquals(1, kinds(mark))
            assertTrue(alice.stored().outbox.isEmpty())

            // Bob's offer, the same way.
            bob.online = false
            bob.sync(mark)
            assertEquals(1, bob.stored().outbox.size)
            bob.online = true
            bob.manager.reInit.advance()
            assertTrue(bob.stored().outbox.isEmpty())
            alice.sync(mark + 1)
            assertTrue(
                alice.manager.reInit
                    .missingOffers(g)
                    .isEmpty(),
            )
        }

    @Test
    fun aQueuedMessageFromAnOlderEpochIsDropped() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            alice.online = false
            alice.manager.reInit.requestUpgrade(g)
            alice.online = true
            alice.manager.setGroupProfile(g, "renamed", "")
            assertEquals(0, alice.manager.reInit.flushOutbox(), "receivers could no longer act on it")
            assertTrue(alice.stored().outbox.isEmpty())
        }

    @Test
    fun requireV3OnlySwapsTheAccountProofTheSuccessorRequires() =
        runBlocking<Unit> {
            val alice = Member()
            classicalGroup(alice)
            val group = alice.manager.groupManager.getGroup(g)!!
            val key = MlsCipherSuite.forId(pq.id).generateSignatureKeyPair().publicKey

            fun required(v3Only: Boolean) =
                GroupReInitRules.requiredComponents(
                    GroupReInitRules.buildReInitExtensions(group.view().extensions, group.groupId, group.epoch, key, Random.nextBytes(32), requireV3Only = v3Only),
                )
            assertTrue(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2 in required(false))
            assertTrue(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 !in required(false))
            assertTrue(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2 !in required(true))
            assertTrue(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 in required(true))
            assertTrue(GroupReInitV1.COMPONENT_ID in required(true))
        }

    @Test
    fun bothSidesKeepTheReInitLinkMdksBackupsCheck() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            classicalGroup(alice, bob)
            val old = alice.manager.groupManager.getGroup(g)!!
            val oldGroupId = old.groupId
            val oldEpoch = old.epoch
            committed(alice, listOf(bob))
            val successor = assertNotNull(alice.manager.reInit.completeUpgrade(g))
            val welcome =
                alice.manager.reInit
                    .pendingWelcomes()
                    .single()
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(welcome.giftWrapEvent))
            val newGroupId =
                alice.manager.groupManager
                    .getGroup(successor)!!
                    .groupId
            for (member in listOf(alice, bob)) {
                val link =
                    member.manager.reInit
                        .reInitLinks()
                        .single()
                assertEquals(g, link.oldNostrGroupId)
                assertEquals(successor, link.successorNostrGroupId)
                assertContentEquals(oldGroupId, link.oldGroupId)
                assertContentEquals(newGroupId, link.successorGroupId)
                // MDK's `old_epoch`: the origin's `old_group_epoch`, the epoch the ReInit commit made.
                assertEquals(oldEpoch + 1, link.oldGroupEpoch)
                assertEquals(pq.id, link.ciphersuite)
                val origin =
                    GroupReInitV1.originIn(
                        member.manager.groupManager
                            .getGroup(successor)!!
                            .view()
                            .extensions,
                    )!!
                assertContentEquals(origin.primaryCreatorSignatureKey, link.primaryCreatorSignatureKey)
                // In the store, so a restart keeps it.
                assertEquals(1, member.stored().links.size)
            }
            // A link the store lacks (a layout-1 device) is read off the successor's origin.
            bob.manager.reInit.store = InMemoryMarmotReInitStore(legacy = bob.stored().copy(links = emptyList()).encode())
            bob.manager.reInit.restore()
            assertEquals(
                oldEpoch + 1,
                bob.manager.reInit
                    .reInitLinks()
                    .single()
                    .oldGroupEpoch,
            )
        }

    /**
     * Our own ReInit, for MDK to check (`marmot/tools/mdk-vector-gen/reinit`, the
     * `verify-amethyst-reinit` bin): the 462, the 463s, the ReInit proposal and the successor's
     * Epoch-1 tree, written to `build/amethyst-reinit.json` on every run. The checked-in copy beside
     * the bin is refreshed from it (`marmot/tools/mdk-vector-gen/README.md`).
     */
    @OptIn(InternalMlsApi::class)
    @Test
    fun writesOurReInitForMdkToVerify() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            val carol = Member()
            classicalGroup(alice, bob, carol)
            val old = alice.manager.groupManager.getGroup(g)!!
            val oldTree = old.exportTreeBytes()
            val oldGroupId = old.groupId
            val oldEpoch = old.epoch
            val mark = bus.size
            alice.manager.reInit.requestUpgrade(g)
            bob.sync(mark)
            carol.sync(mark)
            alice.sync(mark + 1)
            val upgrade = alice.manager.reInit.upgradeIn(g)!!
            assertEquals(2, upgrade.offers.size)
            assertTrue(alice.manager.reInit.commitUpgrade(g))
            alice.settle()
            val reinit =
                alice.manager.groupManager
                    .getGroup(g)!!
                    .reInitPending!!
            val successorId = assertNotNull(alice.manager.reInit.completeUpgrade(g))
            val successor = alice.manager.groupManager.getGroup(successorId)!!

            fun hex(b: ByteArray) = b.toHexKey()
            val extensions = TlsWriter().also { w -> w.putOpaqueVarInt(TlsWriter().also { inner -> reinit.extensions.forEach { it.encodeTls(inner) } }.toByteArray()) }.toByteArray()
            val json =
                buildJsonObject {
                    put("description", "A group ReInit from 0x0001 to 0x0020 run by marmot-kmp: Alice (admin) asks, Bob and Carol offer, Alice commits and creates the successor.")
                    putJsonObject("predecessor") {
                        put("group_id", hex(oldGroupId))
                        put("epoch", oldEpoch)
                        put("ciphersuite", old.cipherSuite.id)
                        put("ratchet_tree", hex(oldTree))
                    }
                    putJsonObject("request") {
                        put("sender_leaf_index", old.leafIndex)
                        put("content", ReInitKeyPackageRequestV1(pq.id, upgrade.requestId).encode())
                    }
                    putJsonArray("offers") {
                        upgrade.offers.forEach { o ->
                            add(
                                buildJsonObject {
                                    put("sender_leaf_index", o.senderLeafIndex)
                                    put("content", ReInitKeyPackageOfferV1(pq.id, o.senderLeafIndex.toLong(), o.sendingEpoch, o.keyPackage).encode())
                                },
                            )
                        }
                    }
                    putJsonObject("reinit") {
                        put("new_group_id", hex(reinit.groupId))
                        put("version", reinit.version)
                        put("ciphersuite", reinit.cipherSuite)
                        put("extensions", hex(extensions))
                    }
                    putJsonObject("successor") {
                        put("group_id", hex(successor.groupId))
                        put("epoch", successor.epoch)
                        put("ratchet_tree", hex(successor.exportTreeBytes()))
                        put("creator_leaf_index", successor.leafIndex)
                        put("nostr_group_id", successorId)
                    }
                }
            val out = File("build/amethyst-reinit.json")
            out.parentFile?.mkdirs()
            out.writeText(prettyJson.encodeToString(JsonObject.serializer(), json) + "\n")
            assertEquals(oldEpoch + 1, GroupReInitV1.originIn(successor.view().extensions)!!.oldGroupEpoch)
        }

    /** Layout 3 (layout 2 plus the staged Phase 2s), every field but the outbox (whose bytes are [DeviceGroupOutbox]'s own, frozen there), frozen. */
    @Test
    fun aLayoutThreeStoreIsFrozen() {
        val state = layoutTwoState().copy(phase2 = listOf(ReInitPhase2Staged("09".repeat(32), "0a".repeat(32), byteArrayOf(17, 18), listOf(ReInitPendingWelcome("0b".repeat(32), "0c".repeat(32), "{\"kind\":1059}", 442, 1_700_700_000)))))
        assertEquals(LAYOUT_THREE, state.encode().toHexKey())
        val back = ReInitStoreState.decode(LAYOUT_THREE.hexToBytes())
        assertEquals(LAYOUT_THREE, back.encode().toHexKey())
        val staged = back.phase2.single()
        assertEquals("0a".repeat(32), staged.newNostrGroupId)
        assertEquals(1_700_700_000, staged.welcomes.single().deliverUntil)
    }

    /** Layout 2 is never written any more, and always read: the same state as layout 3 without staged Phase 2s. */
    @Test
    fun aLayoutTwoStoreStillReads() {
        val back = ReInitStoreState.decode(LAYOUT_TWO.hexToBytes())
        assertEquals(layoutTwoState().encode().toHexKey(), back.encode().toHexKey())
        assertTrue(back.phase2.isEmpty())
        assertEquals(7, back.upgrades.single().requestEpoch)
        assertEquals(1_700_000_060, back.owedAnswers.single().dueAt)
        assertEquals(8, back.links.single().oldGroupEpoch)
    }

    private fun layoutTwoState() =
        ReInitStoreState(
            offers = listOf(ReInitOwnOffer("aa".repeat(32), 1, byteArrayOf(1, 2), 0x20, byteArrayOf(3), byteArrayOf(4), 1_800_000_000, listOf("bb".repeat(32)))),
            upgrades =
                listOf(
                    ReInitAdminUpgrade(
                        "cc".repeat(32),
                        "dd".repeat(32),
                        0x20,
                        1_700_000_000,
                        listOf(ReInitReceivedOffer(2, "ee".repeat(32), byteArrayOf(5, 6), 1_800_000_000, sendingEpoch = 7)),
                        byteArrayOf(8),
                        byteArrayOf(9),
                        byteArrayOf(10),
                        byteArrayOf(11),
                        "ff".repeat(32),
                        ReInitAdminUpgrade.PHASE_SCHEDULED,
                        dueAt = 1_700_000_100,
                        requestEpoch = 7,
                        commitEpoch = -1,
                    ),
                ),
            pendingWelcomes = listOf(ReInitPendingWelcome("01".repeat(32), "02".repeat(32), "{}", 444, 1_700_600_000)),
            lineage = mapOf("03".repeat(32) to "04".repeat(32)),
            predecessors = listOf(ReInitPredecessor("03".repeat(32), 1_700_000_200, 1_707_261_400, erased = true, dismissed = false)),
            acceptedWelcomes = listOf("05".repeat(32)),
            deferredWelcomes = listOf(ReInitDeferredWelcome("06".repeat(32), "{\"kind\":444}")),
            owedAnswers = listOf(ReInitOwedAnswer("07".repeat(32), 0x20, "08".repeat(32), 1_700_000_060)),
            links = listOf(ReInitLineageLink("03".repeat(32), "04".repeat(32), byteArrayOf(12, 13), byteArrayOf(14, 15), 8, 0x20, byteArrayOf(16))),
        )

    @Test
    fun aLayoutOneStoreStillReads() {
        val v1 =
            "106d61726d6f742d7265696e69742d763100000001404061616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161000000010201020020030304050106000000006b49d20000000001404062626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262000000014040636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363634040646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464640020000000006553f1000000000100000002404065656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565020708000000006b49d2010109010a010b010c4040666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666660100000001404030313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031404030323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032027b7d01bc00000001404030333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033404030343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034"
        val s = ReInitStoreState.decode(v1.hexToBytes())
        assertEquals(1_800_000_000, s.offers.single().notAfter)
        val u = s.upgrades.single()
        assertEquals(ReInitAdminUpgrade.PHASE_COMMITTED, u.phase)
        assertEquals(-1, u.requestEpoch)
        assertEquals(0, u.offers.single().sendingEpoch)
        assertEquals(Long.MAX_VALUE, s.pendingWelcomes.single().deliverUntil)
        assertEquals(mapOf("03".repeat(32) to "04".repeat(32)), s.lineage)
        assertTrue(s.outbox.isEmpty() && s.predecessors.isEmpty())
        // Written back, it is the current layout and reads the same.
        val again = ReInitStoreState.decode(s.encode())
        assertEquals("ff".repeat(32), again.upgrades.single().newNostrGroupId)
        assertEquals(-1, again.upgrades.single().requestEpoch)
        assertTrue(s.encode().decodeToString().contains(ReInitStoreState.FORMAT_V3))
    }

    private companion object {
        const val LAYOUT_THREE =
            "106d61726d6f742d7265696e69742d76330000000140406161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616100000001020102002001030104000000006b49d20000000001404062626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262000000014040636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363634040646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464640020000000006553f1000000000100000002404065656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565020506000000006b49d200000000000000000701080109010a010b40406666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666602000000006553f1640000000000000007ffffffffffffffff00000001404030313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031404030323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032027b7d01bc00000000655d18c00000000140403033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303340403034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303400000001404030333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033000000006553f1c80000000065c2bdd8010000000001404030353035303530353035303530353035303530353035303530353035303530353035303530353035303530353035303530353035303530353035303530353035000000014040303630363036303630363036303630363036303630363036303630363036303630363036303630363036303630363036303630363036303630363036303630360c7b226b696e64223a3434347d020100000000014040303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730370020404030383038303830383038303830383038303830383038303830383038303830383038303830383038303830383038303830383038303830383038303830383038000000006553f13c00000001404030333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033404030343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034020c0d020e0f00000000000000080020011000000001404030393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039404030613061306130613061306130613061306130613061306130613061306130613061306130613061306130613061306130613061306130613061306130613061021112000000014040306230623062306230623062306230623062306230623062306230623062306230623062306230623062306230623062306230623062306230623062306230624040306330633063306330633063306330633063306330633063306330633063306330633063306330633063306330633063306330633063306330633063306330630d7b226b696e64223a313035397d01ba00000000655e9f60"

        const val LAYOUT_TWO =
            "106d61726d6f742d7265696e69742d76320000000140406161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616100000001020102002001030104000000006b49d20000000001404062626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262626262000000014040636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363634040646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464646464640020000000006553f1000000000100000002404065656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565656565020506000000006b49d200000000000000000701080109010a010b40406666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666602000000006553f1640000000000000007ffffffffffffffff00000001404030313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031303130313031404030323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032303230323032027b7d01bc00000000655d18c00000000140403033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303340403034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303400000001404030333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033000000006553f1c80000000065c2bdd8010000000001404030353035303530353035303530353035303530353035303530353035303530353035303530353035303530353035303530353035303530353035303530353035000000014040303630363036303630363036303630363036303630363036303630363036303630363036303630363036303630363036303630363036303630363036303630360c7b226b696e64223a3434347d020100000000014040303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730373037303730370020404030383038303830383038303830383038303830383038303830383038303830383038303830383038303830383038303830383038303830383038303830383038000000006553f13c00000001404030333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033303330333033404030343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034303430343034020c0d020e0f000000000000000800200110"
    }

    private fun String.hexToBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
