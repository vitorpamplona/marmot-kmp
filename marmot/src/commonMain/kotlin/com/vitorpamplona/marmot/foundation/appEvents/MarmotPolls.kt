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

import androidx.compose.runtime.Immutable
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.signers.EventTemplate
import com.vitorpamplona.quartz.nip01Core.tags.people.PTag
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
import com.vitorpamplona.quartz.utils.TimeUtils

/**
 * Encrypted NIP-88 polls inside a Marmot group, in the bounded profile MDK
 * enforces (`crates/traits/src/polls.rs` and `POLLS.md` in marmot-protocol/mdk).
 *
 * A Marmot poll is not a public NIP-88 poll with a different transport: the
 * profile is stricter, and two clients that disagree on it show the same group
 * different results. So the rules here are MDK's, not NIP-88's looser ones —
 * a single-choice response naming two options is not "the first one counts",
 * it is no vote at all; an option id the poll never declared voids the whole
 * response instead of being dropped from it.
 *
 * Kind `1068` carries the question and options, kind `1018` one voter's
 * complete selection, or (MDK 0.24) no selection at all with a [TAG_POLL_REVISION]
 * second tag: a withdrawal, which takes the voter out of the tally. Both are ordinary unsigned app events inside MLS, so
 * the authenticated sender is the voter and votes are never anonymous.
 */
object MarmotPolls {
    const val KIND_POLL = MarmotAppEvent.KIND_POLL
    const val KIND_POLL_RESPONSE = MarmotAppEvent.KIND_POLL_RESPONSE

    const val MIN_OPTIONS = 2
    const val MAX_OPTIONS = 10
    const val MAX_QUESTION_BYTES = 1_024
    const val MAX_OPTION_BYTES = 256
    const val MAX_OPTION_ID_BYTES = 64
    const val MAX_LIFETIME_SECONDS = 30L * 24 * 60 * 60
    const val MAX_TAGS = 32

    private const val TAG_OPTION = "option"
    private const val TAG_POLL_TYPE = "polltype"
    private const val TAG_ENDS_AT = "endsAt"
    private const val TAG_RESPONSE = "response"
    private const val TAG_EVENT = "e"

    /**
     * MDK 0.24's second tag on a stamped response, `["marmot-poll-revision","<n>"]`: a positive
     * signed 64-bit decimal without leading zeros. It orders one voter's responses within the same
     * second, and makes an empty selection a withdrawal. A response without it has revision zero.
     */
    const val TAG_POLL_REVISION = "marmot-poll-revision"

    enum class PollType(
        val nip88: String,
    ) {
        SINGLE_CHOICE("singlechoice"),
        MULTIPLE_CHOICE("multiplechoice"),
    }

    @Immutable
    data class Option(
        val id: String,
        val label: String,
    )

    @Immutable
    data class Definition(
        val question: String,
        val options: List<Option>,
        val type: PollType,
        val endsAt: Long?,
        val createdAt: Long,
    ) {
        fun isOpen(nowSeconds: Long): Boolean = endsAt == null || nowSeconds <= endsAt
    }

    /**
     * The options [response] casts in the poll [pollId] defines as [poll], or null when it is no
     * vote under MDK's reading, so this client and White Noise count the same group alike.
     *
     * A response counts only when it is unsigned, well formed, names this poll, was sent while the
     * poll was open and fits its selection rules; anything else is no vote, and leaves the voter's
     * earlier valid vote standing. A valid withdrawal (an empty selection stamped with a
     * [TAG_POLL_REVISION]) casts the empty set: when it is the voter's winning response, they have
     * no vote ([tally] leaves them out). MDK also stops looking past a voter's newest 64 responses, so 64
     * newer malformed ones would hide an older valid vote there; a tally that keeps every response
     * differs in that one case.
     */
    fun castVote(
        pollId: HexKey,
        poll: Definition,
        response: Event,
    ): Set<String>? {
        // A member votes inside the group, as an unsigned rumor. A signed response came from a
        // relay outside it: knowing the poll's id must not be enough to vote in a group's poll.
        if (response.sig.isNotEmpty()) return null
        val parsed = parseStampedResponse(response) ?: return null
        if (parsed.pollId != pollId) return null
        if (parsed.isWithdrawal) return if (isInWindow(poll, response.createdAt)) emptySet() else null
        if (!isValidResponse(poll, response.createdAt, parsed.selections)) return null
        return parsed.selections.toSet()
    }

    /** MDK looks at no more than a voter's newest this many responses to one poll. */
    const val MAX_RESPONSES_PER_VOTER = 64

    /** One voter's counted vote: the response that cast it and the options it chose. */
    @Immutable
    data class Vote(
        val voter: HexKey,
        val optionIds: Set<String>,
        val votedAt: Long,
        val responseId: HexKey,
    )

    /** The counted vote of every voter of one poll. */
    @Immutable
    data class Tally(
        val votes: Map<HexKey, Vote>,
    ) {
        /** Distinct voters whose vote counts: the denominator of every share. */
        val voters: Int get() = votes.size

        /** Option id to how many voters chose it; options nobody chose are absent. */
        fun counts(): Map<String, Int> {
            val counts = HashMap<String, Int>()
            votes.values.forEach { vote -> vote.optionIds.forEach { counts[it] = (counts[it] ?: 0) + 1 } }
            return counts
        }

        /** The options [voter]'s counted vote chose, empty when they have none. */
        fun selectionOf(voter: HexKey): Set<String> = votes[voter]?.optionIds ?: emptySet()
    }

    /**
     * The effective votes on the poll [pollId] defines as [poll], from every response the group
     * holds, as MDK's timeline counts them (`effective_poll_votes`): each voter's newest response
     * that [castVote] accepts counts, newest by `created_at`, then by the larger
     * [TAG_POLL_REVISION], then by the larger id, and a later response that is no vote leaves it
     * standing. When that response is a withdrawal the voter has no vote and is absent from the
     * tally, even if an earlier vote arrives after it. Only a voter's newest [MAX_RESPONSES_PER_VOTER]
     * responses naming this poll are looked at, as MDK does. [responses] may hold anything; signed
     * events and responses to other polls are passed over. The caller leaves out responses that
     * were deleted (by their voter, or by an admin's removal), as MDK does.
     */
    fun tally(
        pollId: HexKey,
        poll: Definition,
        responses: Iterable<Event>,
    ): Tally {
        val byVoter = HashMap<HexKey, ArrayList<Event>>()
        for (response in responses) {
            if (response.kind != KIND_POLL_RESPONSE || response.sig.isNotEmpty()) continue
            if (response.tags.none { it.size > 1 && it[0] == TAG_EVENT && it[1] == pollId }) continue
            byVoter.getOrPut(response.pubKey) { ArrayList() }.add(response)
        }
        val votes = HashMap<HexKey, Vote>()
        for ((voter, list) in byVoter) {
            // The revision is read once per response, not inside the comparator on every comparison.
            val newest =
                list
                    .distinctBy { it.id }
                    .map { RankedResponse(it, rankRevision(it)) }
                    .sortedWith(NEWEST_FIRST)
                    .take(MAX_RESPONSES_PER_VOTER)
            for ((response) in newest) {
                val options = castVote(pollId, poll, response) ?: continue
                if (options.isNotEmpty()) votes[voter] = Vote(voter, options, response.createdAt, response.id)
                break
            }
        }
        return Tally(votes)
    }

    private data class RankedResponse(
        val event: Event,
        val revision: Long,
    )

    private val NEWEST_FIRST: Comparator<RankedResponse> =
        Comparator { a, b ->
            when {
                a.event.createdAt != b.event.createdAt -> b.event.createdAt.compareTo(a.event.createdAt)
                a.revision != b.revision -> b.revision.compareTo(a.revision)
                else -> b.event.id.compareTo(a.event.id)
            }
        }

    /**
     * The revision a response ranks by, read as MDK's SQL does (`POLL_REVISION_SQL`): the second
     * tag's number when it is a [TAG_POLL_REVISION] with a canonical integer, else zero. The full
     * parse still decides whether the response counts.
     */
    private fun rankRevision(response: Event): Long {
        val tag = response.tags.getOrNull(1) ?: return 0
        if (tag.size < 2 || tag[0] != TAG_POLL_REVISION) return 0
        return parseRevision(tag[1])?.coerceAtLeast(0) ?: 0
    }

    /**
     * The revision [voter]'s next response to [pollId] stamped [createdAt] carries, as MDK
     * allocates it (`client/mod.rs`): one past the highest revision among the voter's [responses]
     * to that poll in that same second, or, when there are none, 1 for a withdrawal and 0 for a
     * vote. Pass every response of the voter's this client knows of, sent or still pending, so a
     * retry never reuses one. Two devices of one account can still pick the same revision in the
     * same second; the event id then decides, as in MDK.
     */
    fun nextRevision(
        voter: HexKey,
        pollId: HexKey,
        createdAt: Long,
        responses: Iterable<Event>,
        withdrawal: Boolean,
    ): Long {
        var highest: Long? = null
        for (response in responses) {
            if (response.kind != KIND_POLL_RESPONSE || response.pubKey != voter || response.createdAt != createdAt) continue
            if (response.tags.none { it.size > 1 && it[0] == TAG_EVENT && it[1] == pollId }) continue
            val revision = rankRevision(response)
            if (highest == null || revision > highest) highest = revision
        }
        return when {
            highest == null -> if (withdrawal) 1 else 0
            highest == Long.MAX_VALUE -> Long.MAX_VALUE
            else -> highest + 1
        }
    }

    // ---- building ----------------------------------------------------------

    sealed class BuildError {
        data object InvalidQuestion : BuildError()

        data object InvalidOptionCount : BuildError()

        data object InvalidOptionLabel : BuildError()

        data object InvalidDeadline : BuildError()

        data object InvalidSelection : BuildError()
    }

    /**
     * The tags of a new poll, ids `"0".."9"` in display order. No `relay` tag:
     * authenticated group routing decides where a Marmot event goes, so a relay
     * hint inside one would only leak where the group lives.
     *
     * Returns null with the reason in [onError] when the input breaks the profile.
     */
    fun pollTags(
        createdAt: Long,
        question: String,
        labels: List<String>,
        type: PollType,
        endsAt: Long?,
        onError: (BuildError) -> Unit = {},
    ): Array<Array<String>>? {
        if (!isValidDisplayText(question, MAX_QUESTION_BYTES)) return null.also { onError(BuildError.InvalidQuestion) }
        if (labels.size !in MIN_OPTIONS..MAX_OPTIONS) return null.also { onError(BuildError.InvalidOptionCount) }
        if (labels.any { !isValidDisplayText(it, MAX_OPTION_BYTES) }) return null.also { onError(BuildError.InvalidOptionLabel) }
        if (!isValidDeadline(createdAt, endsAt)) return null.also { onError(BuildError.InvalidDeadline) }

        val tags = ArrayList<Array<String>>(labels.size + 2)
        labels.forEachIndexed { index, label -> tags.add(arrayOf(TAG_OPTION, index.toString(), label)) }
        tags.add(arrayOf(TAG_POLL_TYPE, type.nip88))
        if (endsAt != null) tags.add(arrayOf(TAG_ENDS_AT, endsAt.toString()))
        return tags.toTypedArray()
    }

    /**
     * The tags of a vote: exactly one two-element `e` tag naming the poll (no
     * relay hint — MDK rejects a third element) followed by one `response` tag
     * per chosen option. The content of a vote is always empty.
     *
     * A vote is a complete replacement of the voter's previous one, never a
     * delta, and an empty selection is not an unvote here: a withdrawal needs a
     * revision (the overload with one).
     */
    fun responseTags(
        pollEventId: HexKey,
        optionIds: List<String>,
    ): Array<Array<String>>? = responseTags(pollEventId, optionIds, revision = 0)

    /**
     * MDK 0.24's `stamped_poll_response_tags`: the `e` tag, then `["marmot-poll-revision","<n>"]`
     * when [revision] is positive, then one `response` tag per option. An empty [optionIds] is a
     * withdrawal and needs a positive [revision]; revision zero is the bare shape [responseTags]
     * builds. Null when the id, the selection or a negative revision breaks the profile.
     */
    fun responseTags(
        pollEventId: HexKey,
        optionIds: List<String>,
        revision: Long,
    ): Array<Array<String>>? {
        if (!isValidEventId(pollEventId)) return null
        if (revision < 0) return null
        if ((revision == 0L || optionIds.isNotEmpty()) && !isValidSelectionShape(optionIds, MAX_OPTIONS)) return null
        val tags = ArrayList<Array<String>>(optionIds.size + 2)
        tags.add(arrayOf(TAG_EVENT, pollEventId))
        if (revision > 0) tags.add(arrayOf(TAG_POLL_REVISION, revision.toString()))
        optionIds.forEach { tags.add(arrayOf(TAG_RESPONSE, it)) }
        return tags.toTypedArray()
    }

    /**
     * A poll by [author], as the unsigned rumor a member sends inside the group, or null when the
     * input breaks the profile ([pollTags]), with the reason in [onError]. [mentions] are the
     * accounts the question and options mention, `p`-tagged as a message tags them: MDK ignores
     * tags a poll does not define within [MAX_TAGS] in all, so a mention past that still reads as
     * a link in the text and just notifies no one. A repeated key is tagged once.
     */
    fun pollRumor(
        author: HexKey,
        question: String,
        options: List<String>,
        type: PollType,
        endsAt: Long?,
        mentions: List<PTag> = emptyList(),
        createdAt: Long = TimeUtils.now(),
        onError: (BuildError) -> Unit = {},
    ): Event? {
        val tags = pollTags(createdAt, question, options, type, endsAt, onError) ?: return null
        val room = (MAX_TAGS - tags.size).coerceAtLeast(0)
        val pTags = mentions.distinctBy { it.pubKey }.take(room).map { it.toTagArray() }
        return RumorAssembler.assembleRumor(author, EventTemplate<Event>(createdAt, KIND_POLL, tags + pTags, question))
    }

    /**
     * A vote by [author] on [poll] choosing [optionIds], as an unsigned rumor, or null when the poll
     * is closed or invalid, or the selection does not fit it. A vote is the voter's complete
     * selection, replacing any earlier one. The options go out in the poll's own order, so the same
     * choice is always the same tags; an id the poll does not define makes the selection invalid.
     */
    fun voteRumor(
        author: HexKey,
        poll: Event,
        optionIds: Collection<String>,
        createdAt: Long = TimeUtils.now(),
    ): Event? = voteRumor(author, poll, optionIds, createdAt, revision = 0)

    /**
     * [voteRumor] stamped with [revision] ([nextRevision]), so it outranks the voter's earlier
     * responses in the same second. Revision zero is the bare shape.
     */
    fun voteRumor(
        author: HexKey,
        poll: Event,
        optionIds: Collection<String>,
        createdAt: Long,
        revision: Long,
    ): Event? {
        val definition = parsePoll(poll) ?: return null
        val known = definition.options.map { it.id }
        if (optionIds.any { it !in known }) return null
        val ordered = known.filter { it in optionIds }
        if (!isValidResponse(definition, createdAt, ordered)) return null
        val tags = responseTags(poll.id, ordered, revision) ?: return null
        return RumorAssembler.assembleRumor(author, EventTemplate<Event>(createdAt, KIND_POLL_RESPONSE, tags, ""))
    }

    /**
     * A withdrawal by [author] of their vote on [poll], as the unsigned rumor White Noise sends
     * (kind 1018, the `e` tag, a [TAG_POLL_REVISION], no `response`), or null when the poll is
     * invalid or closed, or [revision] is not positive. Take [revision] from [nextRevision]. The
     * voter can vote again while the poll is open. MDK also refuses to withdraw when this device
     * knows of a vote of theirs stamped after [createdAt]; the caller checks that, since only it
     * holds the voter's responses.
     */
    fun withdrawRumor(
        author: HexKey,
        poll: Event,
        createdAt: Long = TimeUtils.now(),
        revision: Long = 1,
    ): Event? {
        if (revision <= 0) return null
        val definition = parsePoll(poll) ?: return null
        if (!isInWindow(definition, createdAt)) return null
        val tags = responseTags(poll.id, emptyList(), revision) ?: return null
        return RumorAssembler.assembleRumor(author, EventTemplate<Event>(createdAt, KIND_POLL_RESPONSE, tags, ""))
    }

    // ---- parsing -----------------------------------------------------------

    /**
     * The poll [event] defines, or null when it breaks the profile. A null for a
     * kind-1068 event is the "unsupported poll" state: the question must not be
     * shown as a usable poll.
     *
     * Unknown tags (NIP-88 relay hints, future extensions) are ignored so newer
     * senders degrade forward, while the known ones stay strict.
     */
    fun parsePoll(event: Event): Definition? {
        if (event.kind != KIND_POLL || event.tags.size > MAX_TAGS) return null
        val options = ArrayList<Option>()
        var type: PollType? = null
        var endsAt: Long? = null
        var sawEndsAt = false
        for (tag in event.tags) {
            when (tag.firstOrNull()) {
                TAG_OPTION -> {
                    if (tag.size != 3) return null
                    options.add(Option(tag[1], tag[2]))
                }

                TAG_POLL_TYPE -> {
                    if (tag.size != 2 || type != null) return null
                    type =
                        when (tag[1]) {
                            PollType.SINGLE_CHOICE.nip88 -> PollType.SINGLE_CHOICE
                            PollType.MULTIPLE_CHOICE.nip88 -> PollType.MULTIPLE_CHOICE
                            else -> return null
                        }
                }

                TAG_ENDS_AT -> {
                    if (tag.size != 2 || sawEndsAt) return null
                    sawEndsAt = true
                    endsAt = parseUnsigned(tag[1]) ?: return null
                }
            }
        }
        if (!isValidDisplayText(event.content, MAX_QUESTION_BYTES)) return null
        if (!isValidOptions(options)) return null
        if (!isValidDeadline(event.createdAt, endsAt)) return null
        return Definition(
            question = event.content,
            options = options,
            type = type ?: PollType.SINGLE_CHOICE,
            endsAt = endsAt,
            createdAt = event.createdAt,
        )
    }

    /**
     * The poll id and selection a kind-1018 [event] carries, or null when malformed. A withdrawal
     * ([parseStampedResponse]) reads as an empty selection.
     */
    fun parseResponse(event: Event): Pair<HexKey, List<String>>? = parseStampedResponse(event)?.let { it.pollId to it.selections }

    /** One kind-1018 response as MDK 0.24 reads it (`parse_poll_response`). */
    @Immutable
    data class Response(
        val pollId: HexKey,
        /** The chosen option ids, in tag order; empty for a withdrawal. */
        val selections: List<String>,
        /** The [TAG_POLL_REVISION], or zero for a bare response. */
        val revision: Long,
    ) {
        val isWithdrawal: Boolean get() = selections.isEmpty()
    }

    /**
     * The poll id, selection and revision a kind-1018 [event] carries, or null when malformed. A
     * [TAG_POLL_REVISION] is valid only as the second tag; an empty selection is valid only with
     * one (a withdrawal), and a response without one must choose at least one option.
     */
    fun parseStampedResponse(event: Event): Response? {
        if (event.kind != KIND_POLL_RESPONSE || event.content.isNotEmpty() || event.tags.size > MAX_TAGS) return null
        var target: String? = null
        val selections = ArrayList<String>()
        var revision = 0L
        for ((index, tag) in event.tags.withIndex()) {
            when (tag.firstOrNull()) {
                TAG_POLL_REVISION -> {
                    if (index != 1 || tag.size != 2) return null
                    revision = parseRevision(tag[1])?.takeIf { it > 0 } ?: return null
                }

                TAG_EVENT -> {
                    if (tag.size != 2 || target != null) return null
                    if (!isValidEventId(tag[1])) return null
                    target = tag[1]
                }

                TAG_RESPONSE -> {
                    if (tag.size != 2) return null
                    selections.add(tag[1])
                }
            }
        }
        if (target == null) return null
        if ((revision == 0L || selections.isNotEmpty()) && !isValidSelectionShape(selections, MAX_OPTIONS)) return null
        return Response(target, selections, revision)
    }

    /** A canonical signed 64-bit decimal: digits after an optional `-`, no leading zero, in range. */
    private fun parseRevision(value: String): Long? {
        val digits = if (value.startsWith("-")) value.substring(1) else value
        if (digits.isEmpty() || !digits.all { it in '0'..'9' }) return null
        if (digits.length > 1 && digits[0] == '0') return null
        return value.toLongOrNull()
    }

    private fun isInWindow(
        poll: Definition,
        respondedAt: Long,
    ): Boolean = respondedAt >= poll.createdAt && (poll.endsAt == null || respondedAt <= poll.endsAt)

    /** True when a response stamped [respondedAt] choosing [selections] counts for [poll]. */
    fun isValidResponse(
        poll: Definition,
        respondedAt: Long,
        selections: List<String>,
    ): Boolean {
        if (respondedAt < poll.createdAt) return false
        if (poll.endsAt != null && respondedAt > poll.endsAt) return false
        return isValidSelection(poll.type, poll.options.map { it.id }, selections)
    }

    fun isValidSelection(
        type: PollType,
        optionIds: List<String>,
        selections: List<String>,
    ): Boolean {
        if (!isValidSelectionShape(selections, optionIds.size)) return false
        if (type == PollType.SINGLE_CHOICE && selections.size != 1) return false
        val known = optionIds.toHashSet()
        return selections.all { it in known }
    }

    // ---- validation helpers ------------------------------------------------

    private fun isValidOptions(options: List<Option>): Boolean {
        if (options.size !in MIN_OPTIONS..MAX_OPTIONS) return false
        val ids = HashSet<String>()
        for (option in options) {
            if (!isValidOptionId(option.id) || !ids.add(option.id)) return false
            if (!isValidDisplayText(option.label, MAX_OPTION_BYTES)) return false
        }
        return true
    }

    private fun isValidOptionId(id: String): Boolean =
        id.isNotEmpty() &&
            id.length <= MAX_OPTION_ID_BYTES &&
            id.all { it in '0'..'9' || it in 'a'..'z' || it in 'A'..'Z' }

    private fun isValidSelectionShape(
        ids: List<String>,
        max: Int,
    ): Boolean {
        if (ids.isEmpty() || ids.size > max) return false
        val unique = HashSet<String>()
        return ids.all { isValidOptionId(it) && unique.add(it) }
    }

    private fun isValidEventId(value: String): Boolean = value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' }

    private fun isValidDeadline(
        createdAt: Long,
        endsAt: Long?,
    ): Boolean {
        if (endsAt == null) return true
        val lifetime = endsAt - createdAt
        return lifetime in 1..MAX_LIFETIME_SECONDS
    }

    /** MDK parses `endsAt` as a u64: digits only, no sign, no whitespace. */
    private fun parseUnsigned(value: String): Long? {
        if (value.isEmpty() || !value.all { it in '0'..'9' }) return null
        return value.toLongOrNull()
    }

    /**
     * Rust's `validate_display_text`: non-blank, not padded, within [maxBytes]
     * UTF-8 bytes, and free of control and bidirectional-override characters.
     */
    fun isValidDisplayText(
        value: String,
        maxBytes: Int,
    ): Boolean {
        if (value.isBlank()) return false
        if (value.trim() != value) return false
        if (value.encodeToByteArray().size > maxBytes) return false
        return value.none { isControl(it) || it in BIDI_CONTROLS }
    }

    private fun isControl(c: Char): Boolean = c.code in 0x00..0x1F || c.code in 0x7F..0x9F

    private val BIDI_CONTROLS =
        setOf(
            '\u061C',
            '\u200E',
            '\u200F',
            '\u202A',
            '\u202B',
            '\u202C',
            '\u202D',
            '\u202E',
            '\u2066',
            '\u2067',
            '\u2068',
            '\u2069',
        )
}
