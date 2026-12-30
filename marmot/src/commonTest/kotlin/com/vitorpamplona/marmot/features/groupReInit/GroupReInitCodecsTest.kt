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

import com.vitorpamplona.marmot.appComponents.GroupReInitV1
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.group.MlsGroup
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The `0x8010` component and the kind 462/463 contents, against MDK's codec tests (`group_reinit.rs`, `reinit.rs`). */
class GroupReInitCodecsTest {
    @Test
    fun originAndLeafProofRoundTripAndKeepTheirPlaces() {
        val origin = GroupReInitV1.Origin(ByteArray(16) { 0x11 }, 7, ByteArray(32) { 0x22 })
        val encoded = origin.encode()
        assertEquals(1, encoded[0].toInt())
        // record_type, varint length 16, the id, the epoch, varint length 32, the key.
        assertEquals(1 + 1 + 16 + 8 + 1 + 32, encoded.size)
        assertEquals(origin, GroupReInitV1.decodeOrigin(encoded))
        assertFailsWith<IllegalArgumentException> { GroupReInitV1.decodeLeafProof(encoded) }
        assertFailsWith<IllegalArgumentException> { GroupReInitV1.decode(encoded + 0) }
        assertFailsWith<Exception> { GroupReInitV1.decode(encoded.copyOf(encoded.size - 1)) }

        val proof = GroupReInitV1.LeafProof(3, ByteArray(64) { 0x33 })
        val proofBytes = proof.encode()
        assertEquals(2, proofBytes[0].toInt())
        assertEquals(proof, GroupReInitV1.decodeLeafProof(proofBytes))
        assertFailsWith<IllegalArgumentException> { GroupReInitV1.decodeOrigin(proofBytes) }

        val reserved = encoded.copyOf().also { it[0] = 0 }
        assertFailsWith<IllegalArgumentException> { GroupReInitV1.decode(reserved) }
        reserved[0] = 3
        assertFailsWith<IllegalArgumentException> { GroupReInitV1.decode(reserved) }
    }

    @Test
    fun boundsAreEnforced() {
        assertFailsWith<IllegalArgumentException> { GroupReInitV1.Origin(ByteArray(0), 1, ByteArray(32)) }
        assertFailsWith<IllegalArgumentException> { GroupReInitV1.Origin(ByteArray(256), 1, ByteArray(32)) }
        assertFailsWith<IllegalArgumentException> { GroupReInitV1.LeafProof(0, ByteArray(0)) }
        assertFailsWith<IllegalArgumentException> { GroupReInitV1.LeafProof(0, ByteArray(8193)) }
    }

    @Test
    fun aLeafProofIsSignedByTheOldLeafKeyOverTheNewOne() {
        val alice = MlsGroup.create("alice".encodeToByteArray())
        val newKey = MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44.generateSignatureKeyPair().publicKey
        val proof = GroupReInitV1.signLeafProof(alice, newKey)
        val oldKey =
            alice
                .members()
                .first()
                .second.signatureKey
        assertTrue(GroupReInitV1.verifyLeafProof(proof, MlsCipherSuite.DEFAULT, alice.groupId, oldKey, newKey))
        // Bound to the new key, the old key, the group and the slot.
        assertFalse(GroupReInitV1.verifyLeafProof(proof, MlsCipherSuite.DEFAULT, alice.groupId, oldKey, newKey.copyOf().also { it[0] = (it[0] + 1).toByte() }))
        assertFalse(GroupReInitV1.verifyLeafProof(proof, MlsCipherSuite.DEFAULT, ByteArray(32), oldKey, newKey))
        assertFalse(GroupReInitV1.verifyLeafProof(GroupReInitV1.LeafProof(1, proof.predecessorSignature), MlsCipherSuite.DEFAULT, alice.groupId, oldKey, newKey))
    }

    @Test
    fun kind462IsCanonicalJson() {
        val id = "a".repeat(64)
        val request = ReInitKeyPackageRequestV1(0x0020, id)
        val encoded = request.encode()
        assertEquals("{\"target_ciphersuite\":32,\"request_id\":\"$id\"}", encoded)
        assertEquals(request, ReInitKeyPackageRequestV1.decode(encoded))
        assertFailsWith<IllegalArgumentException> { ReInitKeyPackageRequestV1(0x0020, "A".repeat(64)) }
        assertFailsWith<IllegalArgumentException> { ReInitKeyPackageRequestV1(0x0020, "a".repeat(63)) }
        assertFailsWith<IllegalArgumentException> { ReInitKeyPackageRequestV1.decode("{\"target_ciphersuite\":32,\"request_id\":\"$id\",\"extra\":1}") }
        assertFailsWith<IllegalArgumentException> { ReInitKeyPackageRequestV1.decode("{ \"target_ciphersuite\": 32, \"request_id\": \"$id\" }") }
        assertFailsWith<IllegalArgumentException> { ReInitKeyPackageRequestV1.decode("{\"request_id\":\"$id\",\"target_ciphersuite\":32}") }
        assertFailsWith<IllegalArgumentException> { ReInitKeyPackageRequestV1.decode("{\"target_ciphersuite\":032,\"request_id\":\"$id\"}") }
    }

    @OptIn(ExperimentalEncodingApi::class)
    @Test
    fun kind463PadsToExactly2048ByteBoundaries() {
        for (size in listOf(1, 46, 63, 64, 1964, 1965, 2028, 2029, 2030)) {
            val offer = ReInitKeyPackageOfferV1(0x0020, 3, 17, ByteArray(size) { 0xab.toByte() })
            val binary = offer.encodeBinary()
            assertEquals(0, binary.size % 2048, "key_package of $size bytes")
            val back = ReInitKeyPackageOfferV1.decodeBinary(binary)
            assertEquals(3, back.senderLeafIndex)
            assertEquals(17, back.sendingEpoch)
            assertContentEquals(offer.keyPackage, back.keyPackage)
            assertContentEquals(offer.keyPackage, ReInitKeyPackageOfferV1.decode(offer.encode()).keyPackage)
        }
        // 1 + 2 + 4 + 8 + 2 (varint) + 2029 + 2 = 2048: no padding at all.
        assertEquals(2048, ReInitKeyPackageOfferV1(0x0020, 0, 1, ByteArray(2029)).encodeBinary().size)

        val small = ReInitKeyPackageOfferV1(0x0020, 1, 2, ByteArray(32) { 0x11 })
        val corrupt = small.encodeBinary().also { it[it.size - 1] = 1 }
        assertFailsWith<IllegalArgumentException> { ReInitKeyPackageOfferV1.decodeBinary(corrupt) }
        assertFailsWith<IllegalArgumentException> { ReInitKeyPackageOfferV1.decodeBinary(small.encodeBinary() + 0) }
        // Non-canonical base64 (pad bits set) and whitespace are refused.
        val text = small.encode()
        assertFailsWith<IllegalArgumentException> { ReInitKeyPackageOfferV1.decode(text + "\n") }
        assertEquals("/w==", Base64.Default.encode(byteArrayOf(0xff.toByte())))
    }
}
