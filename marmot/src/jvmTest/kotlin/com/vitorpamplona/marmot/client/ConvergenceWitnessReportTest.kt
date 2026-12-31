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
package com.vitorpamplona.marmot.client

import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.protocolCore.BranchSelector
import com.vitorpamplona.marmot.protocolCore.ConvergenceResolution
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * A settled pass reports the selected branch's witness quorum and app-witness score
 * (`protocol-core/convergence.md`, "Branch selection"), the two facts MDK's
 * `convergence_decision` vectors assert beside the decisive rule.
 *
 * Alice and Bob self-update from the same epoch. Bob's key is the lower, so with nothing else
 * between them his branch wins the committer tie-break. Carol and Dave apply Alice's Commit
 * first, and the app messages Carol then opens on it are its witnesses.
 */
class ConvergenceWitnessReportTest {
    private val nostrGroupId = "f".repeat(64)

    private class Member(
        keyPair: KeyPair = KeyPair(),
    ) {
        val manager =
            MarmotManager(
                NostrSignerInternal(keyPair),
                SnapshotStateStore(),
                SnapshotMessageStore(),
                SnapshotBundleStore(),
                publisher = MarmotPublisher { _, _ -> true },
            )

        fun context(groupId: String) =
            manager.groupManager
                .snapshot(groupId)!!
                .groupContext
                .toTlsBytes()
    }

    private class Race(
        val alice: Member,
        val bob: Member,
        val carol: Member,
        val dave: Member,
    )

    /** Alice founds the group, and Bob's key sorts below Alice's. */
    private suspend fun race(): Race {
        val (low, high) = KeyPair().let { a -> KeyPair().let { b -> if (a.pubKey.toHexKey() < b.pubKey.toHexKey()) a to b else b to a } }
        val alice = Member(high)
        val bob = Member(low)
        val carol = Member()
        val dave = Member()
        alice.manager.createCurrentProfileGroup(nostrGroupId, listOf("wss://relay.invalid"), GroupProfileV1("witness", ""))
        val joined = mutableListOf<Member>()
        for (m in listOf(bob, carol, dave)) {
            val kp = m.manager.generateKeyPackageEvent(relays = emptyList())
            val (commit, welcome) = alice.manager.addMember(nostrGroupId, kp, emptyList())
            joined.forEach { it.manager.ingest(commit!!.signedEvent) }
            m.manager.ingest(welcome!!.giftWrapEvent)
            joined.add(m)
        }
        return Race(alice, bob, carol, dave)
    }

    /** Carol's settled decision after [witnesses] open on Alice's branch and Bob's Commit arrives. */
    private suspend fun Race.settle(witnesses: List<Member>): ConvergenceResolution {
        val a = alice.manager.selfUpdate(nostrGroupId).signedEvent
        val b = bob.manager.selfUpdate(nostrGroupId).signedEvent
        carol.manager.ingest(a)
        dave.manager.ingest(a)
        for (w in witnesses) {
            carol.manager.ingest(
                w.manager
                    .buildTextMessage(nostrGroupId, "on a", persistOwn = false)
                    .outbound.signedEvent,
            )
        }
        carol.manager.ingest(b)
        withTimeout(30_000) { carol.manager.driveConvergenceToSettlement(pollMs = 20) }
        return assertNotNull(carol.manager.inboundProcessor.lastContestedResolution(nostrGroupId))
    }

    @Test
    fun noWitnessesLeaveItToTheCommitter() =
        runBlocking {
            val race = race()
            val decision = race.settle(witnesses = emptyList())
            assertEquals(BranchSelector.DecisiveRule.TIP_COMMITTER, decision.decisiveRule)
            assertEquals(false, decision.witnessQuorumMet)
            assertEquals(0L, decision.appWitnessScore)
            assertContentEquals(race.bob.context(nostrGroupId), race.carol.context(nostrGroupId))
        }

    @Test
    fun oneWitnessIsAScoreButNoQuorum() =
        runBlocking {
            val race = race()
            val decision = race.settle(witnesses = listOf(race.alice))
            assertEquals(BranchSelector.DecisiveRule.APP_WITNESS_SCORE, decision.decisiveRule)
            assertEquals(false, decision.witnessQuorumMet)
            assertEquals(1L, decision.appWitnessScore)
            assertContentEquals(race.alice.context(nostrGroupId), race.carol.context(nostrGroupId))
        }

    @Test
    fun twoWitnessesInAnEpochMeetTheQuorum() =
        runBlocking {
            val race = race()
            val decision = race.settle(witnesses = listOf(race.alice, race.dave))
            assertEquals(BranchSelector.DecisiveRule.EFFECTIVE_COMMIT_DEPTH, decision.decisiveRule)
            assertEquals(true, decision.witnessQuorumMet)
            assertEquals(2L, decision.appWitnessScore)
            assertContentEquals(race.alice.context(nostrGroupId), race.carol.context(nostrGroupId))
        }
}
