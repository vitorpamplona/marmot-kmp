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

import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import kotlin.concurrent.Volatile

/**
 * Where [MarmotGroupReInit] keeps its state, as one blob: this device's unpublished ReInit
 * KeyPackage offers (with their private keys), an admin's open upgrades (with the successor
 * creator's private leaf key), the Welcomes Phase 2 still owes, and the predecessor-to-successor
 * lineage. It holds private keys, so the app encrypts it at rest.
 */
interface MarmotReInitStore {
    /** The saved blob, null when none was ever saved. Throws when the store cannot answer. */
    suspend fun load(): ByteArray?

    suspend fun save(bytes: ByteArray)
}

/** A [MarmotReInitStore] in memory. */
class InMemoryMarmotReInitStore : MarmotReInitStore {
    @Volatile
    private var bytes: ByteArray? = null

    override suspend fun load(): ByteArray? = bytes?.copyOf()

    override suspend fun save(bytes: ByteArray) {
        this.bytes = bytes.copyOf()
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
) {
    fun copy(
        offers: List<ReInitReceivedOffer> = this.offers,
        creatorPrivateKey: ByteArray = this.creatorPrivateKey,
        creatorPublicKey: ByteArray = this.creatorPublicKey,
        creatorLeafExtensions: ByteArray = this.creatorLeafExtensions,
        newGroupId: ByteArray = this.newGroupId,
        newNostrGroupId: String = this.newNostrGroupId,
        phase: Int = this.phase,
    ) = ReInitAdminUpgrade(nostrGroupId, requestId, targetCiphersuite, requestedAt, offers, creatorPrivateKey, creatorPublicKey, creatorLeafExtensions, newGroupId, newNostrGroupId, phase)

    companion object {
        /** The kind 462 went out; offers are coming in. */
        const val PHASE_COLLECTING = 0

        /** The ReInit commit was published (Phase 1); the successor is created once it settles. */
        const val PHASE_COMMITTED = 1
    }
}

/** A Welcome into a successor Phase 2 produced, until the app reports it delivered. */
class ReInitPendingWelcome(
    val id: String,
    val recipientPubKey: String,
    /** The gift wrap's JSON. */
    val giftWrapJson: String,
    val welcomeKind: Int,
)

/** Everything [MarmotReInitStore] holds. */
class ReInitStoreState(
    val offers: List<ReInitOwnOffer> = emptyList(),
    val upgrades: List<ReInitAdminUpgrade> = emptyList(),
    val pendingWelcomes: List<ReInitPendingWelcome> = emptyList(),
    /** Predecessor nostr group id to successor nostr group id. */
    val lineage: Map<String, String> = emptyMap(),
) {
    fun copy(
        offers: List<ReInitOwnOffer> = this.offers,
        upgrades: List<ReInitAdminUpgrade> = this.upgrades,
        pendingWelcomes: List<ReInitPendingWelcome> = this.pendingWelcomes,
        lineage: Map<String, String> = this.lineage,
    ) = ReInitStoreState(offers, upgrades, pendingWelcomes, lineage)

    fun encode(): ByteArray {
        val w = TlsWriter()
        w.putOpaqueVarInt(FORMAT.encodeToByteArray())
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
            }
            w.putOpaqueVarInt(u.creatorPrivateKey)
            w.putOpaqueVarInt(u.creatorPublicKey)
            w.putOpaqueVarInt(u.creatorLeafExtensions)
            w.putOpaqueVarInt(u.newGroupId)
            w.putOpaqueVarInt(u.newNostrGroupId.encodeToByteArray())
            w.putUint8(u.phase)
        }
        w.putUint32(pendingWelcomes.size.toLong())
        for (p in pendingWelcomes) {
            w.putOpaqueVarInt(p.id.encodeToByteArray())
            w.putOpaqueVarInt(p.recipientPubKey.encodeToByteArray())
            w.putOpaqueVarInt(p.giftWrapJson.encodeToByteArray())
            w.putUint16(p.welcomeKind)
        }
        w.putUint32(lineage.size.toLong())
        for ((old, new) in lineage) {
            w.putOpaqueVarInt(old.encodeToByteArray())
            w.putOpaqueVarInt(new.encodeToByteArray())
        }
        return w.toByteArray()
    }

    companion object {
        /** The blob's layout tag. A new layout is a new tag; this one never changes. */
        const val FORMAT = "marmot-reinit-v1"

        /** [encode] read back; null bytes are an empty state, an unknown layout throws. */
        fun decode(bytes: ByteArray?): ReInitStoreState {
            if (bytes == null) return ReInitStoreState()
            val r = TlsReader(bytes)
            require(r.readOpaqueVarInt().decodeToString() == FORMAT) { "unknown ReInit store layout" }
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
                            ReInitReceivedOffer(r.readUint32().toInt(), r.readOpaqueVarInt().decodeToString(), r.readOpaqueVarInt(), r.readUint64())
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
                    )
                }
            val welcomes =
                List(r.readUint32().toInt()) {
                    ReInitPendingWelcome(r.readOpaqueVarInt().decodeToString(), r.readOpaqueVarInt().decodeToString(), r.readOpaqueVarInt().decodeToString(), r.readUint16())
                }
            val lineage = LinkedHashMap<String, String>()
            repeat(r.readUint32().toInt()) { lineage[r.readOpaqueVarInt().decodeToString()] = r.readOpaqueVarInt().decodeToString() }
            r.requireFullyConsumed("ReInitStoreState")
            return ReInitStoreState(offers, upgrades, welcomes, lineage)
        }
    }
}
