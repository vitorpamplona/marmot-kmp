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
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * The in-group app events of `features/group-reinit.md`: inner Marmot app events, only ever inside
 * an MLS application message of the group being upgraded (`G_old`).
 */
object MarmotReInitKinds {
    /** An active admin asks every member for a single-use KeyPackage of the target suite. */
    const val KEY_PACKAGE_REQUEST = 462

    /** A member's unpublished single-use ReInit KeyPackage, in answer. */
    const val KEY_PACKAGE_OFFER = 463

    fun isReInitKind(kind: Int): Boolean = kind == KEY_PACKAGE_REQUEST || kind == KEY_PACKAGE_OFFER
}

/**
 * Kind 462 content: `{"target_ciphersuite":32,"request_id":"<64 lowercase hex>"}`, canonical
 * (MDK's serde order, minified, no other field). Anything else is `invalid_encoding`.
 */
class ReInitKeyPackageRequestV1(
    val targetCiphersuite: Int,
    val requestId: String,
) {
    init {
        require(targetCiphersuite in 0..0xFFFF) { "target_ciphersuite is a uint16" }
        require(isValidRequestId(requestId)) { "request_id must be 64 lowercase hex characters" }
    }

    fun encode(): String = "{\"target_ciphersuite\":$targetCiphersuite,\"request_id\":\"$requestId\"}"

    override fun equals(other: Any?): Boolean = other is ReInitKeyPackageRequestV1 && targetCiphersuite == other.targetCiphersuite && requestId == other.requestId

    override fun hashCode(): Int = targetCiphersuite * 31 + requestId.hashCode()

    companion object {
        private val CANONICAL = Regex("""^\{"target_ciphersuite":(0|[1-9][0-9]{0,4}),"request_id":"([0-9a-f]{64})"\}$""")

        fun isValidRequestId(id: String): Boolean = id.length == 64 && id.all { it in '0'..'9' || it in 'a'..'f' }

        /** Decode [content], refusing anything that is not the canonical form. */
        fun decode(content: String): ReInitKeyPackageRequestV1 {
            val match = CANONICAL.matchEntire(content) ?: throw IllegalArgumentException("invalid_encoding: kind 462 content is not canonical JSON")
            val suite = match.groupValues[1].toInt()
            require(suite <= 0xFFFF) { "invalid_encoding: target_ciphersuite is a uint16" }
            return ReInitKeyPackageRequestV1(suite, match.groupValues[2])
        }
    }
}

/**
 * Kind 463 content: standard padded base64 of
 *
 * ```text
 * struct {
 *   uint8 version;                  // 1
 *   uint16 target_ciphersuite;
 *   uint32 sender_leaf_index;
 *   uint64 sending_epoch;
 *   opaque key_package<1..65535>;   // TLS-serialized MLS KeyPackage carrying LeafNode[0x8010]
 *   uint16 padding_len;             // 0..2047
 *   opaque padding[padding_len];    // zeros, total length == 0 mod 2048
 * } ReInitKeyPackageOfferV1;
 * ```
 */
class ReInitKeyPackageOfferV1(
    val targetCiphersuite: Int,
    val senderLeafIndex: Long,
    val sendingEpoch: Long,
    val keyPackage: ByteArray,
) {
    init {
        require(targetCiphersuite in 0..0xFFFF) { "target_ciphersuite is a uint16" }
        require(senderLeafIndex in 0..0xFFFFFFFFL) { "sender_leaf_index is a uint32" }
        require(keyPackage.size in 1..MAX_KEY_PACKAGE) { "kind 463 key_package length must be 1..$MAX_KEY_PACKAGE" }
    }

    fun encodeBinary(): ByteArray {
        val w = TlsWriter()
        w.putUint8(VERSION)
        w.putUint16(targetCiphersuite)
        w.putUint32(senderLeafIndex)
        w.putUint64(sendingEpoch)
        w.putOpaqueVarInt(keyPackage)
        val header = w.toByteArray()
        val rem = (header.size + 2) % ALIGNMENT
        val padding = if (rem == 0) 0 else ALIGNMENT - rem
        val out = ByteArray(header.size + 2 + padding)
        header.copyInto(out)
        out[header.size] = (padding shr 8).toByte()
        out[header.size + 1] = padding.toByte()
        return out
    }

    @OptIn(ExperimentalEncodingApi::class)
    fun encode(): String = Base64.Default.encode(encodeBinary())

    companion object {
        const val VERSION: Int = 1
        const val ALIGNMENT: Int = 2048
        const val MAX_KEY_PACKAGE: Int = 65_535

        /** Decode kind 463 [content]: canonical base64 of the aligned binary form. */
        @OptIn(ExperimentalEncodingApi::class)
        fun decode(content: String): ReInitKeyPackageOfferV1 {
            val bytes =
                try {
                    Base64.Default.decode(content)
                } catch (e: IllegalArgumentException) {
                    throw IllegalArgumentException("invalid_encoding: kind 463 content is not base64")
                }
            require(Base64.Default.encode(bytes) == content) { "invalid_encoding: kind 463 content is not canonical base64" }
            return decodeBinary(bytes)
        }

        fun decodeBinary(bytes: ByteArray): ReInitKeyPackageOfferV1 {
            require(bytes.isNotEmpty() && bytes.size % ALIGNMENT == 0) { "invalid_encoding: kind 463 length is not a positive multiple of $ALIGNMENT" }
            val r = TlsReader(bytes)
            try {
                require(r.readUint8() == VERSION) { "invalid_encoding: unsupported kind 463 version" }
                val suite = r.readUint16()
                val leaf = r.readUint32()
                val epoch = r.readUint64()
                val keyPackage = r.readOpaqueVarInt()
                require(keyPackage.size in 1..MAX_KEY_PACKAGE) { "invalid_encoding: kind 463 key_package length out of bounds" }
                val paddingLen = r.readUint16()
                require(paddingLen < ALIGNMENT) { "invalid_encoding: kind 463 padding_len must be < $ALIGNMENT" }
                val padding = r.readBytes(paddingLen)
                r.requireFullyConsumed("ReInitKeyPackageOfferV1")
                require(padding.all { it == 0.toByte() }) { "invalid_encoding: kind 463 padding is not zero" }
                return ReInitKeyPackageOfferV1(suite, leaf, epoch, keyPackage)
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("invalid_encoding: kind 463 offer is truncated: ${e.message}")
            }
        }
    }
}
