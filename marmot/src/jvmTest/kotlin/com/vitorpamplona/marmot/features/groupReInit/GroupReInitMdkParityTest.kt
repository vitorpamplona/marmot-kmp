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
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.quartz.marmot.mip03GroupMessages.GroupEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.runBlocking
import kotlin.random.Random
import kotlin.test.Test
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

        suspend fun stored(): ReInitStoreState = ReInitStoreState.decode(manager.reInit.store.load())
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
        // Written back, it is layout 2 and reads the same.
        val again = ReInitStoreState.decode(s.encode())
        assertEquals("ff".repeat(32), again.upgrades.single().newNostrGroupId)
        assertEquals(-1, again.upgrades.single().requestEpoch)
        assertTrue(s.encode().decodeToString().contains(ReInitStoreState.FORMAT_V2))
    }

    private fun String.hexToBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
