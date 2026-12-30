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
package com.vitorpamplona.marmot.appComponents

import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.mls.tree.LeafNode

/**
 * `marmot.group.reinit.v1` (`0x8010`, `app-components/group-reinit-v1.md`; MDK
 * `traits/src/app_components/group_reinit.rs`): the binding between a reinitialized group `G_new`
 * and the group it replaces, `G_old`.
 *
 * ```text
 * enum { reserved(0), reinit_origin(1), leaf_proof(2), (255) } ReInitRecordType;
 * struct { opaque old_group_id<1..255>; uint64 old_group_epoch; opaque primary_creator_signature_key<1..8192>; } GroupReInitOriginV1;
 * struct { uint32 old_leaf_index; opaque predecessor_signature<1..8192>; } ReInitLeafProofV1;
 * struct { ReInitRecordType record_type; select (record_type) { ... } } GroupReInitComponentV1;
 * ```
 *
 * The origin lives in `G_new`'s GroupContext dictionary (and so in the ReInit proposal's
 * extensions); a leaf proof in the leaf dictionary of a non-creator's unpublished ReInit
 * KeyPackage and of the `G_new` epoch-1 leaf it becomes. Anywhere else, `0x8010` is invalid.
 */
sealed class GroupReInitV1 {
    /** `reinit_origin(1)`: which group and epoch `G_new` continues, and its creator's new key. */
    class Origin(
        val oldGroupId: ByteArray,
        val oldGroupEpoch: Long,
        val primaryCreatorSignatureKey: ByteArray,
    ) : GroupReInitV1() {
        init {
            require(oldGroupId.size in 1..MAX_GROUP_ID) { "reinit old_group_id must be 1 to $MAX_GROUP_ID bytes" }
            require(primaryCreatorSignatureKey.size in 1..MAX_KEY_OR_SIGNATURE) { "reinit primary_creator_signature_key must be 1 to $MAX_KEY_OR_SIGNATURE bytes" }
        }

        override fun encode(): ByteArray {
            val w = TlsWriter()
            w.putUint8(RECORD_ORIGIN)
            w.putOpaqueVarInt(oldGroupId)
            w.putUint64(oldGroupEpoch)
            w.putOpaqueVarInt(primaryCreatorSignatureKey)
            return w.toByteArray()
        }

        override fun equals(other: Any?): Boolean = other is Origin && oldGroupId.contentEquals(other.oldGroupId) && oldGroupEpoch == other.oldGroupEpoch && primaryCreatorSignatureKey.contentEquals(other.primaryCreatorSignatureKey)

        override fun hashCode(): Int = oldGroupId.contentHashCode() * 31 + oldGroupEpoch.hashCode()
    }

    /** `leaf_proof(2)`: the holder of [oldLeafIndex]'s key in `G_old` vouches for this leaf's key. */
    class LeafProof(
        val oldLeafIndex: Long,
        val predecessorSignature: ByteArray,
    ) : GroupReInitV1() {
        init {
            require(oldLeafIndex in 0..0xFFFFFFFFL) { "reinit old_leaf_index is a uint32" }
            require(predecessorSignature.size in 1..MAX_KEY_OR_SIGNATURE) { "reinit predecessor_signature must be 1 to $MAX_KEY_OR_SIGNATURE bytes" }
        }

        override fun encode(): ByteArray {
            val w = TlsWriter()
            w.putUint8(RECORD_LEAF_PROOF)
            w.putUint32(oldLeafIndex)
            w.putOpaqueVarInt(predecessorSignature)
            return w.toByteArray()
        }

        override fun equals(other: Any?): Boolean = other is LeafProof && oldLeafIndex == other.oldLeafIndex && predecessorSignature.contentEquals(other.predecessorSignature)

        override fun hashCode(): Int = oldLeafIndex.hashCode() * 31 + predecessorSignature.contentHashCode()
    }

    abstract fun encode(): ByteArray

    companion object {
        const val COMPONENT_ID: Int = 0x8010
        const val RECORD_ORIGIN: Int = 1
        const val RECORD_LEAF_PROOF: Int = 2
        const val MAX_GROUP_ID: Int = 255
        const val MAX_KEY_OR_SIGNATURE: Int = 8192

        /** `SignWithLabel`'s label for a leaf proof; the engine prefixes `"MLS 1.0 "`. */
        const val LEAF_PROOF_LABEL: String = "MarmotReInitLeafV1"

        /** At least 7 days left on every staged offer when the ReInit is committed. */
        const val MIN_OFFER_REMAINING_LIFETIME_SECS: Long = 604_800

        /** An offer's longest lifetime and the predecessor PSK's longest wait, 84 days. */
        const val MAX_OFFER_LIFETIME_SECS: Long = 7_261_200

        /** One component value with zero trailing bytes; a reserved or unknown record type throws. */
        fun decode(bytes: ByteArray): GroupReInitV1 {
            val r = TlsReader(bytes)
            val decoded =
                when (val type = r.readUint8()) {
                    RECORD_ORIGIN -> {
                        Origin(r.readOpaqueVarInt(), r.readUint64(), r.readOpaqueVarInt())
                    }

                    RECORD_LEAF_PROOF -> {
                        LeafProof(r.readUint32(), r.readOpaqueVarInt())
                    }

                    0 -> {
                        throw IllegalArgumentException("invalid_encoding: reinit component uses reserved record_type 0")
                    }

                    else -> {
                        throw IllegalArgumentException("invalid_encoding: reinit component has unknown record_type $type")
                    }
                }
            r.requireFullyConsumed("GroupReInitComponentV1")
            return decoded
        }

        /** [decode], requiring `reinit_origin(1)`: the only record a GroupContext may hold. */
        fun decodeOrigin(bytes: ByteArray): Origin = decode(bytes) as? Origin ?: throw IllegalArgumentException("invalid_encoding: a GroupContext 0x8010 must be reinit_origin(1)")

        /** [decode], requiring `leaf_proof(2)`: the only record a LeafNode may hold. */
        fun decodeLeafProof(bytes: ByteArray): LeafProof = decode(bytes) as? LeafProof ?: throw IllegalArgumentException("invalid_encoding: a LeafNode 0x8010 must be leaf_proof(2)")

        /** The origin a GroupContext's [extensions] carry, null when none. */
        fun originIn(extensions: List<Extension>): Origin? = AppDataDictionary.fromExtensionsOrEmpty(extensions)[COMPONENT_ID]?.let { decodeOrigin(it) }

        /** Whether [leaf] carries a `0x8010` entry, whatever it holds. */
        fun leafCarries(leaf: LeafNode): Boolean = AppDataDictionary.fromExtensionsOrEmpty(leaf.extensions).contains(COMPONENT_ID)

        /** The leaf proof [leaf] carries, null when none; malformed bytes throw. */
        fun leafProofOf(leaf: LeafNode): LeafProof? = AppDataDictionary.fromExtensionsOrEmpty(leaf.extensions)[COMPONENT_ID]?.let { decodeLeafProof(it) }

        /**
         * `ReInitLeafProofContentV1`, the bytes a leaf proof signs:
         * `struct { opaque old_group_id<1..255>; uint32 old_leaf_index; opaque old_leaf_signature_key<1..8192>; opaque new_leaf_signature_key<1..8192>; }`.
         */
        fun leafProofContent(
            oldGroupId: ByteArray,
            oldLeafIndex: Long,
            oldLeafSignatureKey: ByteArray,
            newLeafSignatureKey: ByteArray,
        ): ByteArray {
            require(oldGroupId.size in 1..MAX_GROUP_ID) { "reinit leaf proof old_group_id must be 1 to $MAX_GROUP_ID bytes" }
            require(oldLeafSignatureKey.size in 1..MAX_KEY_OR_SIGNATURE && newLeafSignatureKey.size in 1..MAX_KEY_OR_SIGNATURE) { "reinit leaf proof keys must be 1 to $MAX_KEY_OR_SIGNATURE bytes" }
            val w = TlsWriter()
            w.putOpaqueVarInt(oldGroupId)
            w.putUint32(oldLeafIndex)
            w.putOpaqueVarInt(oldLeafSignatureKey)
            w.putOpaqueVarInt(newLeafSignatureKey)
            return w.toByteArray()
        }

        /**
         * The proof that our leaf in [oldGroup] vouches for [newLeafSignatureKey]: signed with that
         * leaf's own key, in the old group's suite.
         */
        fun signLeafProof(
            oldGroup: MlsGroup,
            newLeafSignatureKey: ByteArray,
        ): LeafProof {
            val ownKey =
                checkNotNull(
                    oldGroup
                        .members()
                        .firstOrNull { it.first == oldGroup.leafIndex }
                        ?.second
                        ?.signatureKey,
                ) { "not a member of the group" }
            val content = leafProofContent(oldGroup.groupId, oldGroup.leafIndex.toLong(), ownKey, newLeafSignatureKey)
            return LeafProof(oldGroup.leafIndex.toLong(), oldGroup.signWithOwnLeafKey(LEAF_PROOF_LABEL, content))
        }

        /** Whether [proof] verifies under [oldLeafSignatureKey] (of [oldSuite]) for [newLeafSignatureKey]. */
        fun verifyLeafProof(
            proof: LeafProof,
            oldSuite: MlsCipherSuite,
            oldGroupId: ByteArray,
            oldLeafSignatureKey: ByteArray,
            newLeafSignatureKey: ByteArray,
        ): Boolean =
            try {
                oldSuite.verifyWithLabel(oldLeafSignatureKey, LEAF_PROOF_LABEL, leafProofContent(oldGroupId, proof.oldLeafIndex, oldLeafSignatureKey, newLeafSignatureKey), proof.predecessorSignature)
            } catch (e: IllegalArgumentException) {
                false
            }
    }
}
