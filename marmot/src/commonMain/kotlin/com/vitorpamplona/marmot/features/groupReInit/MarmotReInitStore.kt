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

import com.vitorpamplona.marmot.OutboundGroupEvent
import com.vitorpamplona.marmot.features.deviceGroup.DeviceGroupOutbox
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile

/**
 * Where [MarmotGroupReInit] keeps its state: this device's unpublished ReInit KeyPackage offers
 * (with their private keys), an admin's open upgrades (with the successor creator's private leaf
 * key), the Welcomes Phase 2 still owes, the predecessor-to-successor lineage, the reinitialized
 * predecessors' retirement clocks, the ReInit Welcomes waiting for their commit, the kind 462/463
 * messages no relay has taken yet, and a Phase 2 staged before its successor was adopted. It holds
 * private keys, so the app encrypts it at rest.
 *
 * Kept as records by key, like [MlsGroupStateStore][com.vitorpamplona.marmot.groups.MlsGroupStateStore]:
 * one per predecessor, keyed by its nostr group id (hex), holding everything about that group's
 * upgrade, and [ReInitStoreState.GLOBAL_KEY] for what belongs to no one group (the accepted
 * Welcome digests, and Welcomes an older version queued without their group). Each record is a
 * [ReInitStoreState] holding only its part, in [ReInitStoreState.encode]'s layout. A change to one
 * upgrade rewrites that upgrade's record alone; a change that spans records writes the groups'
 * first and [ReInitStoreState.GLOBAL_KEY]'s last, one record at a time.
 *
 * Versions before the records kept the whole state as one blob ([loadLegacy]): it is read once,
 * written out as records, then [deleteLegacy]d.
 */
interface MarmotReInitStore {
    /** The record saved under [key], null when there is none. Throws when the store cannot answer. */
    suspend fun load(key: String): ByteArray?

    /** Saves [bytes] under [key], over any record there. Durable before it returns. */
    suspend fun save(
        key: String,
        bytes: ByteArray,
    )

    /** Deletes the record under [key]; one that is not there is no error. */
    suspend fun delete(key: String)

    /** The key of every record here. */
    suspend fun keys(): Set<String>

    /** The single blob (layout 1, 2 or 3) a version before the records saved, null when none. */
    suspend fun loadLegacy(): ByteArray? = null

    /** Deletes the [loadLegacy] blob, once its content is saved as records. */
    suspend fun deleteLegacy() {}
}

/** A [MarmotReInitStore] in memory, starting from [legacy], an older version's single blob, if given. */
class InMemoryMarmotReInitStore(
    legacy: ByteArray? = null,
) : MarmotReInitStore {
    private val records = LinkedHashMap<String, ByteArray>()
    private val lock = Mutex()

    @Volatile
    private var legacy: ByteArray? = legacy?.copyOf()

    override suspend fun load(key: String): ByteArray? = lock.withLock { records[key]?.copyOf() }

    override suspend fun save(
        key: String,
        bytes: ByteArray,
    ) = lock.withLock { records[key] = bytes.copyOf() }

    override suspend fun delete(key: String) {
        lock.withLock { records.remove(key) }
    }

    override suspend fun keys(): Set<String> = lock.withLock { records.keys.toSet() }

    override suspend fun loadLegacy(): ByteArray? = legacy?.copyOf()

    override suspend fun deleteLegacy() {
        legacy = null
    }
}

/** One unpublished single-use KeyPackage this device offered in answer to a kind 462. */
class ReInitOwnOffer(
    val oldNostrGroupId: String,
    val oldLeafIndex: Int,
    val oldLeafSignatureKey: ByteArray,
    val targetCiphersuite: Int,
    /** `KeyPackageBundleCodec` bytes: the KeyPackage and its private keys. */
    val bundle: ByteArray,
    /** The `0x8014` wrap key's private half, empty when the offer carries none. */
    val wrapPrivateKey: ByteArray,
    val notAfter: Long,
    val answeredRequestIds: List<String>,
)

/** A kind 463 an admin received for its open upgrade. */
class ReInitReceivedOffer(
    val senderLeafIndex: Int,
    val senderPubKey: String,
    /** The offer's KeyPackage, as sent (framed). */
    val keyPackage: ByteArray,
    val notAfter: Long,
    /** The epoch the sender was at when it sent the offer (MDK keeps the newest per leaf by it). */
    val sendingEpoch: Long = 0,
)

/** An upgrade this device, an active admin, started in [nostrGroupId]. */
class ReInitAdminUpgrade(
    val nostrGroupId: String,
    val requestId: String,
    val targetCiphersuite: Int,
    val requestedAt: Long,
    val offers: List<ReInitReceivedOffer>,
    /** Set once the ReInit commit is staged: the successor creator's leaf key and its new ids. */
    val creatorPrivateKey: ByteArray = ByteArray(0),
    val creatorPublicKey: ByteArray = ByteArray(0),
    /** The creator leaf's extensions (its account proofs bind [creatorPublicKey]), TLS-encoded. */
    val creatorLeafExtensions: ByteArray = ByteArray(0),
    val newGroupId: ByteArray = ByteArray(0),
    val newNostrGroupId: String = "",
    val phase: Int = PHASE_COLLECTING,
    /**
     * The next step's due time, in seconds: in [PHASE_SCHEDULED] when the kind 462 goes out, in
     * [PHASE_COLLECTING] when the commit's countdown ends (0 while none runs), MDK's
     * `ReInitAutoUpgradeSchedule.due_at`.
     */
    val dueAt: Long = 0,
    /** The predecessor epoch the last kind 462 was sent in, -1 when unknown (a layout-1 blob). */
    val requestEpoch: Long = -1,
    /** The predecessor epoch the ReInit commit was staged on, in [PHASE_COMMITTED]. */
    val commitEpoch: Long = -1,
) {
    fun copy(
        requestId: String = this.requestId,
        requestedAt: Long = this.requestedAt,
        offers: List<ReInitReceivedOffer> = this.offers,
        creatorPrivateKey: ByteArray = this.creatorPrivateKey,
        creatorPublicKey: ByteArray = this.creatorPublicKey,
        creatorLeafExtensions: ByteArray = this.creatorLeafExtensions,
        newGroupId: ByteArray = this.newGroupId,
        newNostrGroupId: String = this.newNostrGroupId,
        phase: Int = this.phase,
        dueAt: Long = this.dueAt,
        requestEpoch: Long = this.requestEpoch,
        commitEpoch: Long = this.commitEpoch,
    ) = ReInitAdminUpgrade(nostrGroupId, requestId, targetCiphersuite, requestedAt, offers, creatorPrivateKey, creatorPublicKey, creatorLeafExtensions, newGroupId, newNostrGroupId, phase, dueAt, requestEpoch, commitEpoch)

    companion object {
        /** The kind 462 went out; offers are coming in. */
        const val PHASE_COLLECTING = 0

        /** The ReInit commit was published (Phase 1); the successor is created once it settles. */
        const val PHASE_COMMITTED = 1

        /** The kind 462 waits for [dueAt], MDK's random delay before a request. */
        const val PHASE_SCHEDULED = 2
    }
}

/** A Welcome into a successor Phase 2 produced, until the app reports it delivered. */
class ReInitPendingWelcome(
    val id: String,
    val recipientPubKey: String,
    /** The gift wrap's JSON. */
    val giftWrapJson: String,
    val welcomeKind: Int,
    /** MDK's `deliver_until`: `min(created + 7 days, KeyPackage not_after)`; past it the Welcome is dropped. */
    val deliverUntil: Long = Long.MAX_VALUE,
    /**
     * The predecessor whose Phase 2 sealed it, empty when unknown (queued by a version before the
     * store's records). Not in [ReInitStoreState.encode]'s bytes: the record's key carries it.
     */
    val oldNostrGroupId: String = "",
) {
    internal fun inGroup(nostrGroupId: String) = if (oldNostrGroupId == nostrGroupId) this else ReInitPendingWelcome(id, recipientPubKey, giftWrapJson, welcomeKind, deliverUntil, nostrGroupId)
}

/**
 * A predecessor whose ReInit settled here, and its retirement clock (`features/group-reinit.md`
 * "Abandonment"): MDK's tombstone.
 */
class ReInitPredecessor(
    val nostrGroupId: String,
    val settledAt: Long,
    /** After it the resumption PSK and every unused offer are erased, and no ReInit Welcome joins. */
    val abandonmentDeadline: Long,
    /**
     * MDK's `resumption_psk_erased`: the deadline passed, the successor joined, or the notice was
     * dismissed. Its unused offers are gone (their private keys zeroed in memory), no ReInit
     * Welcome joins it any more, and its resumption PSKs (the epoch secrets' and the retained ones)
     * are zeroed in the predecessor's MLS state, which is saved to the app's `MlsGroupStateStore`
     * wiped. The mark is saved first; should the process die before the wipe, the next
     * [MarmotGroupReInit.advance] sweep wipes every erased predecessor still holding its PSK.
     */
    val erased: Boolean = false,
    /** The user dismissed the "successor not received" notice. */
    val dismissed: Boolean = false,
) {
    fun copy(
        erased: Boolean = this.erased,
        dismissed: Boolean = this.dismissed,
    ) = ReInitPredecessor(nostrGroupId, settledAt, abandonmentDeadline, erased, dismissed)
}

/** A ReInit Welcome held until its predecessor's ReInit commit settles (MDK's `reinit_deferred` row). */
class ReInitDeferredWelcome(
    val oldNostrGroupId: String,
    /** The Welcome rumor's JSON: a kind 444 with an `i` tag, or a kind 442 with `delivery_kind = 2`. */
    val rumorJson: String,
)

/**
 * A kind 462 this member owes an offer to, sent once [dueAt] passes (MDK's `reinit_offers_owed`,
 * one per group). MDK holds it in memory; a one-shot client (`amy`) exits inside the jitter, so
 * it is stored here.
 */
class ReInitOwedAnswer(
    val nostrGroupId: String,
    val targetCiphersuite: Int,
    val requestId: String,
    val dueAt: Long,
)

/**
 * One ReInit this device took part in, what MDK keeps as a continuity edge
 * (`AppReInitContinuityEdge`) and a backup's lineage names (`{"predecessor", "successor",
 * "old_epoch", "ciphersuite"}`): the replaced group and the group that replaced it, by both ids,
 * and the successor's origin ([GroupReInitV1.Origin][com.vitorpamplona.marmot.appComponents.GroupReInitV1.Origin]).
 * MDK's restore refuses a link unless the successor's origin names [oldGroupId] and [oldGroupEpoch].
 */
class ReInitLineageLink(
    val oldNostrGroupId: String,
    val successorNostrGroupId: String,
    /** The replaced group's MLS group id: a backup link's `predecessor` (hex). */
    val oldGroupId: ByteArray,
    /** The successor's MLS group id: a backup link's `successor` (hex). */
    val successorGroupId: ByteArray,
    /** The origin's `old_group_epoch`: the predecessor's epoch after the ReInit commit, a backup link's `old_epoch`. */
    val oldGroupEpoch: Long,
    /** The successor's ciphersuite, a backup link's `ciphersuite`. */
    val ciphersuite: Int,
    /** The origin's `primary_creator_signature_key`. */
    val primaryCreatorSignatureKey: ByteArray,
)

/**
 * A Phase 2 built but not yet finished (`features/group-reinit.md`, Phase 2): the successor's
 * state and its sealed Welcomes, saved before the successor is adopted, so a crash between the
 * adoption and the bookkeeping resumes into this very successor instead of founding another one.
 */
class ReInitPhase2Staged(
    val oldNostrGroupId: String,
    val newNostrGroupId: String,
    /** The successor's `MlsGroupState`, TLS-encoded: it holds the creator's private keys. */
    val successorState: ByteArray,
    val welcomes: List<ReInitPendingWelcome>,
)

/** Everything [MarmotReInitStore] holds. */
class ReInitStoreState(
    val offers: List<ReInitOwnOffer> = emptyList(),
    val upgrades: List<ReInitAdminUpgrade> = emptyList(),
    val pendingWelcomes: List<ReInitPendingWelcome> = emptyList(),
    /** Predecessor nostr group id to successor nostr group id. */
    val lineage: Map<String, String> = emptyMap(),
    val predecessors: List<ReInitPredecessor> = emptyList(),
    /** SHA-256 (hex) of every ReInit Welcome this device joined from, MDK's `accepted_reinit_welcomes`. */
    val acceptedWelcomes: List<String> = emptyList(),
    val deferredWelcomes: List<ReInitDeferredWelcome> = emptyList(),
    /** Kind 462/463 messages, sealed for their group, that no relay took yet. */
    val outbox: List<OutboundGroupEvent> = emptyList(),
    val owedAnswers: List<ReInitOwedAnswer> = emptyList(),
    val links: List<ReInitLineageLink> = emptyList(),
    /** Phase 2s staged before their successor was adopted (layout 3). */
    val phase2: List<ReInitPhase2Staged> = emptyList(),
) {
    fun copy(
        offers: List<ReInitOwnOffer> = this.offers,
        upgrades: List<ReInitAdminUpgrade> = this.upgrades,
        pendingWelcomes: List<ReInitPendingWelcome> = this.pendingWelcomes,
        lineage: Map<String, String> = this.lineage,
        predecessors: List<ReInitPredecessor> = this.predecessors,
        acceptedWelcomes: List<String> = this.acceptedWelcomes,
        deferredWelcomes: List<ReInitDeferredWelcome> = this.deferredWelcomes,
        outbox: List<OutboundGroupEvent> = this.outbox,
        owedAnswers: List<ReInitOwedAnswer> = this.owedAnswers,
        links: List<ReInitLineageLink> = this.links,
        phase2: List<ReInitPhase2Staged> = this.phase2,
    ) = ReInitStoreState(offers, upgrades, pendingWelcomes, lineage, predecessors, acceptedWelcomes, deferredWelcomes, outbox, owedAnswers, links, phase2)

    /**
     * This state as [MarmotReInitStore]'s records: by predecessor nostr group id, each holding that
     * group's part only, and [GLOBAL_KEY] for the accepted Welcome digests and Welcomes of no known
     * group. Records with nothing in them are left out. [merge] puts them back together.
     */
    fun records(): Map<String, ReInitStoreState> {
        fun key(nostrGroupId: String) = nostrGroupId.ifEmpty { GLOBAL_KEY }
        val keys = LinkedHashSet<String>()
        if (acceptedWelcomes.isNotEmpty()) keys.add(GLOBAL_KEY)
        offers.forEach { keys.add(key(it.oldNostrGroupId)) }
        upgrades.forEach { keys.add(key(it.nostrGroupId)) }
        pendingWelcomes.forEach { keys.add(key(it.oldNostrGroupId)) }
        lineage.keys.forEach { keys.add(key(it)) }
        predecessors.forEach { keys.add(key(it.nostrGroupId)) }
        deferredWelcomes.forEach { keys.add(key(it.oldNostrGroupId)) }
        outbox.forEach { keys.add(key(it.nostrGroupId)) }
        owedAnswers.forEach { keys.add(key(it.nostrGroupId)) }
        links.forEach { keys.add(key(it.oldNostrGroupId)) }
        phase2.forEach { keys.add(key(it.oldNostrGroupId)) }
        return keys.associateWith { k ->
            fun mine(nostrGroupId: String) = key(nostrGroupId) == k
            ReInitStoreState(
                offers = offers.filter { mine(it.oldNostrGroupId) },
                upgrades = upgrades.filter { mine(it.nostrGroupId) },
                pendingWelcomes = pendingWelcomes.filter { mine(it.oldNostrGroupId) },
                lineage = lineage.filterKeys { mine(it) },
                predecessors = predecessors.filter { mine(it.nostrGroupId) },
                acceptedWelcomes = if (k == GLOBAL_KEY) acceptedWelcomes else emptyList(),
                deferredWelcomes = deferredWelcomes.filter { mine(it.oldNostrGroupId) },
                outbox = outbox.filter { mine(it.nostrGroupId) },
                owedAnswers = owedAnswers.filter { mine(it.nostrGroupId) },
                links = links.filter { mine(it.oldNostrGroupId) },
                phase2 = phase2.filter { mine(it.oldNostrGroupId) },
            )
        }
    }

    /**
     * Layout [FORMAT_V3]: layout 2 (layout 1's fields, in its order, each record extended at its
     * end, see [decode] for the field list, then the predecessors, accepted Welcome digests,
     * deferred Welcomes, the outbox ([DeviceGroupOutbox]'s bytes), the owed answers and the lineage
     * links), then the staged Phase 2s.
     */
    fun encode(): ByteArray {
        val w = TlsWriter()
        w.putOpaqueVarInt(FORMAT_V3.encodeToByteArray())
        w.putUint32(offers.size.toLong())
        for (o in offers) {
            w.putOpaqueVarInt(o.oldNostrGroupId.encodeToByteArray())
            w.putUint32(o.oldLeafIndex.toLong())
            w.putOpaqueVarInt(o.oldLeafSignatureKey)
            w.putUint16(o.targetCiphersuite)
            w.putOpaqueVarInt(o.bundle)
            w.putOpaqueVarInt(o.wrapPrivateKey)
            w.putUint64(o.notAfter)
            w.putUint32(o.answeredRequestIds.size.toLong())
            o.answeredRequestIds.forEach { w.putOpaqueVarInt(it.encodeToByteArray()) }
        }
        w.putUint32(upgrades.size.toLong())
        for (u in upgrades) {
            w.putOpaqueVarInt(u.nostrGroupId.encodeToByteArray())
            w.putOpaqueVarInt(u.requestId.encodeToByteArray())
            w.putUint16(u.targetCiphersuite)
            w.putUint64(u.requestedAt)
            w.putUint32(u.offers.size.toLong())
            for (r in u.offers) {
                w.putUint32(r.senderLeafIndex.toLong())
                w.putOpaqueVarInt(r.senderPubKey.encodeToByteArray())
                w.putOpaqueVarInt(r.keyPackage)
                w.putUint64(r.notAfter)
                w.putUint64(r.sendingEpoch)
            }
            w.putOpaqueVarInt(u.creatorPrivateKey)
            w.putOpaqueVarInt(u.creatorPublicKey)
            w.putOpaqueVarInt(u.creatorLeafExtensions)
            w.putOpaqueVarInt(u.newGroupId)
            w.putOpaqueVarInt(u.newNostrGroupId.encodeToByteArray())
            w.putUint8(u.phase)
            w.putUint64(u.dueAt)
            putSigned(w, u.requestEpoch)
            putSigned(w, u.commitEpoch)
        }
        putWelcomes(w, pendingWelcomes)
        w.putUint32(lineage.size.toLong())
        for ((old, new) in lineage) {
            w.putOpaqueVarInt(old.encodeToByteArray())
            w.putOpaqueVarInt(new.encodeToByteArray())
        }
        w.putUint32(predecessors.size.toLong())
        for (p in predecessors) {
            w.putOpaqueVarInt(p.nostrGroupId.encodeToByteArray())
            w.putUint64(p.settledAt)
            w.putUint64(p.abandonmentDeadline)
            w.putUint8(if (p.erased) 1 else 0)
            w.putUint8(if (p.dismissed) 1 else 0)
        }
        w.putUint32(acceptedWelcomes.size.toLong())
        acceptedWelcomes.forEach { w.putOpaqueVarInt(it.encodeToByteArray()) }
        w.putUint32(deferredWelcomes.size.toLong())
        for (d in deferredWelcomes) {
            w.putOpaqueVarInt(d.oldNostrGroupId.encodeToByteArray())
            w.putOpaqueVarInt(d.rumorJson.encodeToByteArray())
        }
        w.putOpaqueVarInt(DeviceGroupOutbox(outbox).encode())
        w.putUint32(owedAnswers.size.toLong())
        for (o in owedAnswers) {
            w.putOpaqueVarInt(o.nostrGroupId.encodeToByteArray())
            w.putUint16(o.targetCiphersuite)
            w.putOpaqueVarInt(o.requestId.encodeToByteArray())
            w.putUint64(o.dueAt)
        }
        w.putUint32(links.size.toLong())
        for (l in links) {
            w.putOpaqueVarInt(l.oldNostrGroupId.encodeToByteArray())
            w.putOpaqueVarInt(l.successorNostrGroupId.encodeToByteArray())
            w.putOpaqueVarInt(l.oldGroupId)
            w.putOpaqueVarInt(l.successorGroupId)
            w.putUint64(l.oldGroupEpoch)
            w.putUint16(l.ciphersuite)
            w.putOpaqueVarInt(l.primaryCreatorSignatureKey)
        }
        w.putUint32(phase2.size.toLong())
        for (p in phase2) {
            w.putOpaqueVarInt(p.oldNostrGroupId.encodeToByteArray())
            w.putOpaqueVarInt(p.newNostrGroupId.encodeToByteArray())
            w.putOpaqueVarInt(p.successorState)
            putWelcomes(w, p.welcomes)
        }
        return w.toByteArray()
    }

    companion object {
        /** [MarmotReInitStore]'s key for the record of what belongs to no one predecessor. */
        const val GLOBAL_KEY = "global"

        /**
         * [records] put back together: every record's lists, [GLOBAL_KEY]'s first. A group's record
         * names the predecessor of the Welcomes it holds.
         */
        fun merge(records: Map<String, ReInitStoreState>): ReInitStoreState {
            val ordered = records.entries.sortedBy { it.key != GLOBAL_KEY }
            val lineage = LinkedHashMap<String, String>()
            ordered.forEach { lineage.putAll(it.value.lineage) }

            fun welcomes(
                key: String,
                list: List<ReInitPendingWelcome>,
            ) = if (key == GLOBAL_KEY) list else list.map { it.inGroup(key) }
            return ReInitStoreState(
                offers = ordered.flatMap { it.value.offers },
                upgrades = ordered.flatMap { it.value.upgrades },
                pendingWelcomes = ordered.flatMap { welcomes(it.key, it.value.pendingWelcomes) },
                lineage = lineage,
                predecessors = ordered.flatMap { it.value.predecessors },
                acceptedWelcomes = ordered.flatMap { it.value.acceptedWelcomes },
                deferredWelcomes = ordered.flatMap { it.value.deferredWelcomes },
                outbox = ordered.flatMap { it.value.outbox },
                owedAnswers = ordered.flatMap { it.value.owedAnswers },
                links = ordered.flatMap { it.value.links },
                phase2 = ordered.flatMap { it.value.phase2 },
            )
        }

        /** Layout 1's tag. Never written any more, always read. */
        const val FORMAT = "marmot-reinit-v1"

        /** Layout 2's tag. Never written any more, always read. */
        const val FORMAT_V2 = "marmot-reinit-v2"

        /** The layout [encode] writes: layout 2 plus the staged Phase 2s. A new layout is a new tag; this one never changes. */
        const val FORMAT_V3 = "marmot-reinit-v3"

        private fun putWelcomes(
            w: TlsWriter,
            welcomes: List<ReInitPendingWelcome>,
        ) {
            w.putUint32(welcomes.size.toLong())
            for (p in welcomes) {
                w.putOpaqueVarInt(p.id.encodeToByteArray())
                w.putOpaqueVarInt(p.recipientPubKey.encodeToByteArray())
                w.putOpaqueVarInt(p.giftWrapJson.encodeToByteArray())
                w.putUint16(p.welcomeKind)
                w.putUint64(p.deliverUntil)
            }
        }

        private fun readWelcomes(
            r: TlsReader,
            v2: Boolean,
        ): List<ReInitPendingWelcome> =
            List(r.readUint32().toInt()) {
                ReInitPendingWelcome(
                    r.readOpaqueVarInt().decodeToString(),
                    r.readOpaqueVarInt().decodeToString(),
                    r.readOpaqueVarInt().decodeToString(),
                    r.readUint16(),
                    if (v2) r.readUint64() else Long.MAX_VALUE,
                )
            }

        /** -1 (unknown) is stored as `u64::MAX`. */
        private fun putSigned(
            w: TlsWriter,
            value: Long,
        ) = w.putUint64(if (value < 0) -1L else value)

        /**
         * [encode] read back, layout 1, 2 or 3; null bytes are an empty state, an unknown layout
         * throws. An older blob reads with every later field at its default.
         */
        fun decode(bytes: ByteArray?): ReInitStoreState {
            if (bytes == null) return ReInitStoreState()
            val r = TlsReader(bytes)
            val layout =
                when (r.readOpaqueVarInt().decodeToString()) {
                    FORMAT -> 1
                    FORMAT_V2 -> 2
                    FORMAT_V3 -> 3
                    else -> throw IllegalArgumentException("unknown ReInit store layout")
                }
            val v2 = layout >= 2
            val offers =
                List(r.readUint32().toInt()) {
                    ReInitOwnOffer(
                        oldNostrGroupId = r.readOpaqueVarInt().decodeToString(),
                        oldLeafIndex = r.readUint32().toInt(),
                        oldLeafSignatureKey = r.readOpaqueVarInt(),
                        targetCiphersuite = r.readUint16(),
                        bundle = r.readOpaqueVarInt(),
                        wrapPrivateKey = r.readOpaqueVarInt(),
                        notAfter = r.readUint64(),
                        answeredRequestIds = List(r.readUint32().toInt()) { r.readOpaqueVarInt().decodeToString() },
                    )
                }
            val upgrades =
                List(r.readUint32().toInt()) {
                    val groupId = r.readOpaqueVarInt().decodeToString()
                    val requestId = r.readOpaqueVarInt().decodeToString()
                    val suite = r.readUint16()
                    val requestedAt = r.readUint64()
                    val received =
                        List(r.readUint32().toInt()) {
                            ReInitReceivedOffer(
                                senderLeafIndex = r.readUint32().toInt(),
                                senderPubKey = r.readOpaqueVarInt().decodeToString(),
                                keyPackage = r.readOpaqueVarInt(),
                                notAfter = r.readUint64(),
                                sendingEpoch = if (v2) r.readUint64() else 0,
                            )
                        }
                    ReInitAdminUpgrade(
                        nostrGroupId = groupId,
                        requestId = requestId,
                        targetCiphersuite = suite,
                        requestedAt = requestedAt,
                        offers = received,
                        creatorPrivateKey = r.readOpaqueVarInt(),
                        creatorPublicKey = r.readOpaqueVarInt(),
                        creatorLeafExtensions = r.readOpaqueVarInt(),
                        newGroupId = r.readOpaqueVarInt(),
                        newNostrGroupId = r.readOpaqueVarInt().decodeToString(),
                        phase = r.readUint8(),
                        dueAt = if (v2) r.readUint64() else 0,
                        requestEpoch = if (v2) r.readUint64() else -1,
                        commitEpoch = if (v2) r.readUint64() else -1,
                    )
                }
            val welcomes = readWelcomes(r, v2)
            val lineage = LinkedHashMap<String, String>()
            repeat(r.readUint32().toInt()) { lineage[r.readOpaqueVarInt().decodeToString()] = r.readOpaqueVarInt().decodeToString() }
            if (!v2) {
                r.requireFullyConsumed("ReInitStoreState")
                return ReInitStoreState(offers, upgrades, welcomes, lineage)
            }
            val predecessors =
                List(r.readUint32().toInt()) {
                    ReInitPredecessor(r.readOpaqueVarInt().decodeToString(), r.readUint64(), r.readUint64(), readFlag(r), readFlag(r))
                }
            val accepted = List(r.readUint32().toInt()) { r.readOpaqueVarInt().decodeToString() }
            val deferred = List(r.readUint32().toInt()) { ReInitDeferredWelcome(r.readOpaqueVarInt().decodeToString(), r.readOpaqueVarInt().decodeToString()) }
            val outbox = DeviceGroupOutbox.decode(r.readOpaqueVarInt()).events
            val owed = List(r.readUint32().toInt()) { ReInitOwedAnswer(r.readOpaqueVarInt().decodeToString(), r.readUint16(), r.readOpaqueVarInt().decodeToString(), r.readUint64()) }
            val links =
                List(r.readUint32().toInt()) {
                    ReInitLineageLink(
                        oldNostrGroupId = r.readOpaqueVarInt().decodeToString(),
                        successorNostrGroupId = r.readOpaqueVarInt().decodeToString(),
                        oldGroupId = r.readOpaqueVarInt(),
                        successorGroupId = r.readOpaqueVarInt(),
                        oldGroupEpoch = r.readUint64(),
                        ciphersuite = r.readUint16(),
                        primaryCreatorSignatureKey = r.readOpaqueVarInt(),
                    )
                }
            val phase2 =
                if (layout >= 3) {
                    List(r.readUint32().toInt()) {
                        ReInitPhase2Staged(
                            oldNostrGroupId = r.readOpaqueVarInt().decodeToString(),
                            newNostrGroupId = r.readOpaqueVarInt().decodeToString(),
                            successorState = r.readOpaqueVarInt(),
                            welcomes = readWelcomes(r, v2 = true),
                        ).let { staged -> ReInitPhase2Staged(staged.oldNostrGroupId, staged.newNostrGroupId, staged.successorState, staged.welcomes.map { it.inGroup(staged.oldNostrGroupId) }) }
                    }
                } else {
                    emptyList()
                }
            r.requireFullyConsumed("ReInitStoreState")
            return ReInitStoreState(offers, upgrades, welcomes, lineage, predecessors, accepted, deferred, outbox, owed, links, phase2)
        }

        private fun readFlag(r: TlsReader): Boolean =
            when (r.readUint8()) {
                0 -> false
                1 -> true
                else -> throw IllegalArgumentException("invalid ReInit store flag")
            }
    }
}
