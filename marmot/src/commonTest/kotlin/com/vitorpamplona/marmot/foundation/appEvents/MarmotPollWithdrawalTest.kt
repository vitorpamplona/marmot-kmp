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
package com.vitorpamplona.marmot.foundation.appEvents

import com.vitorpamplona.quartz.nip01Core.core.Event
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * MDK 0.24's withdrawals and same-second revisions (`crates/traits/src/polls.rs`,
 * `crates/marmot-uniffi/POLLS.md`): an empty selection is a withdrawal only with
 * `["marmot-poll-revision","<n>"]` as the second tag, each voter's response with the greatest
 * `(created_at, revision, id)` wins, and a winning withdrawal drops the voter.
 */
class MarmotPollWithdrawalTest {
    private val alice = "a".repeat(64)
    private val bob = "b".repeat(64)

    private fun poll(type: MarmotPolls.PollType = MarmotPolls.PollType.SINGLE_CHOICE): Event {
        val tags = MarmotPolls.pollTags(100, "Drink?", listOf("Tea", "Coffee", "Water"), type, 200)!!
        return Event("1".repeat(64), alice, 100, MarmotPolls.KIND_POLL, tags, "Drink?", "")
    }

    private fun response(
        id: Char,
        createdAt: Long,
        tags: Array<Array<String>>,
        voter: String = bob,
    ) = Event(id.toString().repeat(64), voter, createdAt, MarmotPolls.KIND_POLL_RESPONSE, tags, "", "")

    private fun e(pollId: String) = arrayOf("e", pollId)

    private fun rev(n: String) = arrayOf("marmot-poll-revision", n)

    @Test
    fun stampedTagsPutTheRevisionSecond() {
        val pollId = "1".repeat(64)
        val withdrawal = assertNotNull(MarmotPolls.responseTags(pollId, emptyList(), revision = 1))
        assertEquals(2, withdrawal.size)
        assertContentEquals(e(pollId), withdrawal[0])
        assertContentEquals(rev("1"), withdrawal[1])

        val stampedVote = assertNotNull(MarmotPolls.responseTags(pollId, listOf("0"), revision = 3))
        assertContentEquals(rev("3"), stampedVote[1])
        assertContentEquals(arrayOf("response", "0"), stampedVote[2])

        // Revision zero is the bare MDK 0.19 shape, and a bare response needs a selection.
        assertEquals(2, MarmotPolls.responseTags(pollId, listOf("0"), revision = 0)?.size)
        assertNull(MarmotPolls.responseTags(pollId, emptyList(), revision = 0))
        assertNull(MarmotPolls.responseTags(pollId, listOf("0"), revision = -1))
    }

    @Test
    fun anEmptyResponseNeedsAWellFormedRevisionSecond() {
        val pollId = "1".repeat(64)
        // MDK's `empty_response_requires_a_revision`.
        assertNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(e(pollId)))))
        assertNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(e(pollId), rev("01")))), "a leading zero")
        assertNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(e(pollId), rev("0")))), "zero is not a revision")
        assertNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(e(pollId), rev("-1")))))
        assertNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(e(pollId), rev("+1")))))
        assertNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(e(pollId), rev("9223372036854775808")))), "past i64")
        assertNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(e(pollId), arrayOf("marmot-poll-revision", "1", "x")))))
        assertNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(e(pollId), arrayOf("p", bob), rev("1")))), "not the second tag")
        assertNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(rev("1"), e(pollId)))), "not the second tag")

        val withdrawal = assertNotNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(e(pollId), rev("9223372036854775807")))))
        assertEquals(pollId, withdrawal.pollId)
        assertTrue(withdrawal.isWithdrawal)
        assertEquals(Long.MAX_VALUE, withdrawal.revision)

        val bare = assertNotNull(MarmotPolls.parseStampedResponse(response('2', 150, arrayOf(e(pollId), arrayOf("response", "0")))))
        assertEquals(0L, bare.revision)
        assertEquals(listOf("0"), bare.selections)

        // parseResponse keeps its shape and reads a withdrawal as an empty selection.
        assertEquals(pollId to emptyList(), MarmotPolls.parseResponse(response('2', 150, arrayOf(e(pollId), rev("1")))))
    }

    @Test
    fun aWithdrawalCastsNoOptionsInsideTheWindowOnly() {
        val p = poll()
        val definition = MarmotPolls.parsePoll(p)!!
        assertEquals(emptySet(), MarmotPolls.castVote(p.id, definition, response('2', 150, arrayOf(e(p.id), rev("1")))))
        assertNull(MarmotPolls.castVote(p.id, definition, response('2', 201, arrayOf(e(p.id), rev("1")))), "after endsAt")
        assertNull(MarmotPolls.castVote(p.id, definition, response('2', 99, arrayOf(e(p.id), rev("1")))), "before the poll")
    }

    @Test
    fun aWinningWithdrawalDropsTheVoter() {
        val p = poll()
        val definition = MarmotPolls.parsePoll(p)!!
        val responses =
            listOf(
                response('2', 110, arrayOf(e(p.id), arrayOf("response", "1"))),
                response('3', 120, arrayOf(e(p.id), rev("1"))),
                response('4', 115, arrayOf(e(p.id), arrayOf("response", "0")), voter = alice),
            )
        val tally = MarmotPolls.tally(p.id, definition, responses)
        assertNull(tally.votes[bob])
        assertEquals(1, tally.voters)
        assertEquals(mapOf("0" to 1), tally.counts())
        // Arrival order does not matter: the earlier vote arriving later does not bring it back.
        assertNull(MarmotPolls.tally(p.id, definition, responses.reversed()).votes[bob])
    }

    @Test
    fun aVoteAfterAWithdrawalCountsAgain() {
        val p = poll()
        val definition = MarmotPolls.parsePoll(p)!!
        val responses =
            listOf(
                response('2', 110, arrayOf(e(p.id), arrayOf("response", "1"))),
                response('3', 120, arrayOf(e(p.id), rev("1"))),
                response('4', 130, arrayOf(e(p.id), arrayOf("response", "2"))),
            )
        assertEquals(setOf("2"), MarmotPolls.tally(p.id, definition, responses).votes[bob]?.optionIds)
    }

    @Test
    fun withinOneSecondTheRevisionOrdersBeforeTheId() {
        val p = poll()
        val definition = MarmotPolls.parsePoll(p)!!
        // The withdrawal's id is the smaller one, but its revision is higher: it wins.
        val sameSecond =
            listOf(
                response('9', 110, arrayOf(e(p.id), arrayOf("response", "1"))),
                response('2', 110, arrayOf(e(p.id), rev("1"))),
            )
        assertNull(MarmotPolls.tally(p.id, definition, sameSecond).votes[bob])

        // A re-vote in the same second, revision 2, beats the revision-1 withdrawal.
        val revote = sameSecond + response('1', 110, arrayOf(e(p.id), rev("2"), arrayOf("response", "0")))
        val vote = assertNotNull(MarmotPolls.tally(p.id, definition, revote).votes[bob])
        assertEquals(setOf("0"), vote.optionIds)
        assertEquals("1".repeat(64), vote.responseId)
    }

    @Test
    fun anInvalidWithdrawalLeavesTheVoteStanding() {
        val p = poll()
        val definition = MarmotPolls.parsePoll(p)!!
        val responses =
            listOf(
                response('2', 110, arrayOf(e(p.id), arrayOf("response", "1"))),
                // The White Noise Android walk's withdrawal, but stamped after the deadline, and an
                // unstamped empty response: neither withdraws.
                response('3', 250, arrayOf(e(p.id), rev("1"))),
                response('4', 130, arrayOf(e(p.id))),
            )
        assertEquals(setOf("1"), MarmotPolls.tally(p.id, definition, responses).votes[bob]?.optionIds)
    }

    @Test
    fun nextRevisionFollowsMdksAllocation() {
        val p = poll()
        val mine = listOf(response('2', 110, arrayOf(e(p.id), arrayOf("response", "1"))))
        // MDK `client/mod.rs`: nothing of ours in that second → 1 for a withdrawal, 0 for a vote;
        // else one past the highest revision we used in that second.
        assertEquals(1L, MarmotPolls.nextRevision(bob, p.id, 111, mine, withdrawal = true))
        assertEquals(0L, MarmotPolls.nextRevision(bob, p.id, 111, mine, withdrawal = false))
        assertEquals(1L, MarmotPolls.nextRevision(bob, p.id, 110, mine, withdrawal = true))
        assertEquals(1L, MarmotPolls.nextRevision(bob, p.id, 110, mine, withdrawal = false))
        val stamped = mine + response('3', 110, arrayOf(e(p.id), rev("4")))
        assertEquals(5L, MarmotPolls.nextRevision(bob, p.id, 110, stamped, withdrawal = false))
        assertEquals(0L, MarmotPolls.nextRevision(alice, p.id, 110, stamped, withdrawal = false), "only the voter's own responses")
    }

    @Test
    fun withdrawRumorBuildsWhatWhiteNoiseSends() {
        val p = poll()
        val withdrawal = assertNotNull(MarmotPolls.withdrawRumor(bob, p, createdAt = 150, revision = 1))
        assertEquals(MarmotPolls.KIND_POLL_RESPONSE, withdrawal.kind)
        assertEquals("", withdrawal.content)
        assertEquals(2, withdrawal.tags.size)
        assertContentEquals(rev("1"), withdrawal.tags[1])
        assertEquals(emptySet(), MarmotPolls.castVote(p.id, MarmotPolls.parsePoll(p)!!, withdrawal))
        assertNull(MarmotPolls.withdrawRumor(bob, p, createdAt = 250, revision = 1), "a closed poll")
        assertNull(MarmotPolls.withdrawRumor(bob, p, createdAt = 150, revision = 0), "a withdrawal needs a revision")

        val revote = assertNotNull(MarmotPolls.voteRumor(bob, p, listOf("2"), createdAt = 150, revision = 2))
        assertContentEquals(rev("2"), revote.tags[1])
        assertEquals(setOf("2"), MarmotPolls.castVote(p.id, MarmotPolls.parsePoll(p)!!, revote))
    }
}
