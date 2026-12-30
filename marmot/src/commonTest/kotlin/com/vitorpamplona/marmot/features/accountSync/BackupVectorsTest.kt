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
package com.vitorpamplona.marmot.features.accountSync

import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * The published vectors of `features/account-sync.md` ("Recovery key", "Backup archives", "Backup
 * pointer"), which MDK 0.24.0 checks too (`cgka-engine/src/recovery_key.rs`,
 * `marmot-app/src/backup_archive/tests.rs` `the_keys_derive_as_the_published_vectors`).
 */
class BackupVectorsTest {
    private val v2Zero = "abandon ".repeat(23) + "art"
    private val v2Legal = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
    private val v1Zero = "abandon ".repeat(11) + "about"
    private val v1Legal = "legal winner thank year wave sausage worth useful legal winner thank yellow"

    private fun words(s: String) = RecoveryKeys.wordsOf(s)

    @Test
    fun v2WordsDeriveThePublishedKeys() {
        val zero = assertNotNull(RecoveryKeys.entropyOf(words(v2Zero)))
        assertEquals("00".repeat(32), zero.toHexKey())
        assertEquals("1006a653d0c76102ba3ba0eccb6d15c9c97908769efa2348e6900dd0f4c9e8410b80f31d9d387104509d4819a8d26f4e", RecoveryKeys.v2Prk(zero).toHexKey())
        assertEquals("7f6dbd13a935c5176f705ca04997429e9a2b71aa5c369c34330e0c44f1834a65", RecoveryKeys.v2Ikm(zero).toHexKey())
        val pair = RecoveryKeys.deriveV2(zero)
        assertEquals("e9d414a7f8af00840fc0497146b3db82e97742c618690631d3a17c2fe003a7a0", pair.privateKeyForTests().toHexKey())
        assertEquals(1216, pair.publicKey.kemPublicKey.size)
        assertEquals(1223, pair.publicKey.encoded.size)
        assertEquals("ee20511931146eba686eda55417051ab6b4fc46ba9cdb64e76d85059065fcb67", sha256(pair.publicKey.kemPublicKey).toHexKey())
        assertEquals(TAGGED_SHA, sha256(pair.publicKey.encoded).toHexKey())
        assertEquals(
            "7788969e13549e3a4d03bcc0a3010600f6b36b7041023506dc359c95640cae33",
            pair.publicKey.kemPublicKey
                .copyOfRange(0, 32)
                .toHexKey(),
        )

        val legal = assertNotNull(RecoveryKeys.entropyOf(words(v2Legal)))
        assertEquals("7f".repeat(32), legal.toHexKey())
        assertEquals("46d3ae222f21a4d2da85439b95eb80b35de08019f88139cc1d99cfe9e98a3664b221f988f387c25d060e502cbcfb5867", RecoveryKeys.v2Prk(legal).toHexKey())
        assertEquals("4023ef0b5eed7add1129b641325932beacc227b567da15e4d39418fd72bbb030", RecoveryKeys.v2Ikm(legal).toHexKey())
        val legalPair = assertNotNull(RecoveryKeys.derive(words(v2Legal)))
        assertEquals("d03859ea58af08b5dad1a0642c35c42a0825f853cd9f6f639131ad2b36bb1077", legalPair.privateKeyForTests().toHexKey())
        assertEquals("8eb4091060d11c7f9e794ad2e801e38ee0472a19df178a0e04003bda783ab5ce", sha256(legalPair.publicKey.kemPublicKey).toHexKey())
    }

    @Test
    fun v1WordsDeriveThePublishedKeys() {
        val zero = assertNotNull(RecoveryKeys.entropyOf(words(v1Zero)))
        assertEquals("00".repeat(16), zero.toHexKey())
        assertEquals("f2b851179e27ff0fa2a197b538c8e525aac11fcf3d8570bc8afb3e5dd48aea28", RecoveryKeys.v1Ikm(zero).toHexKey())
        val pair = assertNotNull(RecoveryKeys.derive(words(v1Zero)))
        assertEquals(RecoveryKeyVersion.V1, pair.version)
        assertEquals("f99da3bd75751479570bd7d7a807bebb49c8da68aed12e813862cccdff5a577d", pair.privateKeyForTests().toHexKey())
        assertEquals(V1_PK, pair.publicKey.encoded.toHexKey())

        val legal = assertNotNull(RecoveryKeys.derive(words(v1Legal)))
        assertEquals("20d2dc269edddf61ef7859324c9459eb96ae0d34ffbace54b404d63862bba855", RecoveryKeys.v1Ikm("7f".repeat(16).hexToByteArray()).toHexKey())
        assertEquals("8570ead0cc10c1ae63c6357959fdb15996475dabe3b781c4ebecdacb2015ef83", legal.privateKeyForTests().toHexKey())
        assertEquals("9076c238afd9311184e7dda595f7d42f5c73b48bff561e88482c4435d5cb5f10", legal.publicKey.encoded.toHexKey())
    }

    @Test
    fun wordsThatAreNotRecoveryWordsDeriveNothing() {
        assertNull(RecoveryKeys.derive(words("abandon ".repeat(24))))
        assertNull(RecoveryKeys.derive(words("abandon ".repeat(17) + "agent")))
        assertNull(RecoveryKeys.derive(words(v1Zero.replace("about", "zzzz"))))
        assertNotNull(RecoveryKeys.derive(words("  " + v1Zero.uppercase() + "\n")))
        assertEquals(24, RecoveryKeys.generateWords().size)
        assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords()))
    }

    @Test
    fun recoveryPublicKeysParseByTheirEncoding() {
        val v2 = assertNotNull(RecoveryKeys.derive(words(v2Zero))).publicKey
        assertEquals(RecoveryKeyVersion.V2, RecoveryPublicKey.parse(v2.encoded)?.version)
        assertEquals(RecoveryKeyVersion.V1, RecoveryPublicKey.parse(ByteArray(32) { 2 })?.version)
        assertNull(RecoveryPublicKey.parse(ByteArray(33)))
        assertNull(RecoveryPublicKey.parse(v2.encoded.copyOf(v2.encoded.size - 1)))
        assertNull(RecoveryPublicKey.parse(v2.encoded.copyOf().also { it[2] = 0x7b }))
    }

    @Test
    fun v2ArchiveKeysDeriveThePublishedVectors() {
        val pk = assertNotNull(RecoveryKeys.derive(words(v2Zero))).publicKey
        val keys = BackupKeys(RecoveryKeyVersion.V2, ByteArray(32) { 1 })
        assertEquals("b09cf74af599bad05cb8929d06443f8cc6e75207e76c30790e6a044887f5dfa9", keys.blobKey(0).toHexKey())
        assertEquals("a7ccd8df15de74ce86f5c0a40674a84b6e1624ddd4df4b413aefe851d76ba04a", keys.blobKey(1).toHexKey())
        assertEquals("e82fc16ed215907ffc31a7539f159ee8fd33a122d52cb35dae582512151338c2", keys.smallStateKey().toHexKey())
        assertEquals("8602d6a2d6010ffb8c847d0379a77f2bd89e946e295fcbcdd33eb85df59a0aea", BackupKeys.indexKey(pk, ByteArray(16) { 2 }).toHexKey())
        assertEquals("4ff30d6dcba5289cbd25164f85e1fdde10eea202c4281b15e264db0dcb15c3b9", BackupKeys.pointerAddress(pk))
        assertEquals("b306030d7f5a82d3233e497307eee49e9f8992801819c47fb53d527543aac42f", BackupKeys.pointerKey(pk, ByteArray(32) { 3 }).toHexKey())
    }

    @Test
    fun v1ArchiveKeysDeriveThePublishedVectors() {
        val pk = assertNotNull(RecoveryPublicKey.parse(V1_PK.hexToByteArray()))
        val keys = BackupKeys(RecoveryKeyVersion.V1, ByteArray(32) { 1 })
        assertEquals("b3491be68bcd1393f68892cf51e46650f231cd91bf118e0a62a7cfa974e51a73", keys.blobKey(0).toHexKey())
        assertEquals("7ffee8e8a3c2e1546c3a652dc8244be7410707500f706d808461372c2e51f0f7", keys.blobKey(1).toHexKey())
        assertEquals("3f775330af21efc398c027d0fbc8775c6a0d521293c1be67bd73e1febb9dfc54", keys.smallStateKey().toHexKey())
        assertEquals("18da5e74bcd81f43d7e6639dfcc464515f380d6ce016496e07597f2a78ff6ffa", BackupKeys.indexKey(pk, ByteArray(16) { 2 }).toHexKey())
        assertEquals("ca91082df78442521072c16b0ac389d309233ec3aaca978e900e0077f06c7c58", BackupKeys.pointerAddress(pk))
        assertEquals("6ff7b6daf27f4a3077211f77a649015e7b970dd3a181880df03248fffbb2829b", BackupKeys.pointerKey(pk, ByteArray(32) { 3 }).toHexKey())
    }

    @Test
    fun aValueSealedToARecoveryKeyOpensOnlyWithItsWordsAndContext() {
        for (phrase in listOf(v2Zero, v1Zero)) {
            val pair = assertNotNull(RecoveryKeys.derive(words(phrase)))
            val sealed = RecoveryKeys.seal(pair.publicKey, "ctx".encodeToByteArray(), ByteArray(32) { 9 })
            assertEquals(ByteArray(32) { 9 }.toHexKey(), pair.open("ctx".encodeToByteArray(), sealed)?.toHexKey())
            assertNull(pair.open("other".encodeToByteArray(), sealed))
            assertNull(pair.open("ctx".encodeToByteArray(), sealed + 0))
            val other = assertNotNull(RecoveryKeys.derive(words(if (phrase == v2Zero) v2Legal else v1Legal)))
            assertNull(other.open("ctx".encodeToByteArray(), sealed))
        }
    }

    companion object {
        const val TAGGED_SHA = "9f94c4bcdedd802be34a04fe5d2995eb6e370850b868a95a5555d7aaddcc5994"
        const val V1_PK = "aed5608fc1960f7992decafb36786d19508dce48e02288785cf24e557d58a368"
    }
}
