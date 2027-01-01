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

import com.vitorpamplona.crypto.kdf.Hkdf
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.mls.DelicateMlsApi
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.crypto.HpkeCiphertext
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.quartz.nip06KeyDerivation.Bip39Mnemonics

/** The two recovery key versions (`account-sync.md` "Recovery key"): 12 words (v1) and 24 words (v2). */
enum class RecoveryKeyVersion(
    /** The `v` a head and a pointer under this version carry. */
    val wire: Int,
    val wordCount: Int,
    val entropyBytes: Int,
) {
    V1(1, 12, 16),
    V2(2, 24, 32),
    ;

    internal val hkdf: Hkdf get() = if (this == V1) HKDF_SHA256 else HKDF_SHA384

    internal companion object {
        val HKDF_SHA256 = Hkdf("HmacSHA256")
        val HKDF_SHA384 = Hkdf("HmacSHA384")
    }
}

/**
 * A recovery key's public encoding, as the roster's `recovery_public_key` holds it: exactly 32 bytes
 * is a v1 raw X25519 key; `0x02 || kem_id || kdf_id || aead_id || pk` is a v2 tagged key. [parse]
 * returns null for anything else, an unsealable hint to which nothing is sealed.
 */
class RecoveryPublicKey private constructor(
    val version: RecoveryKeyVersion,
    /** The bytes the roster carries and every public derivation (index, pointer) starts from. */
    val encoded: ByteArray,
) {
    /** The KEM public key: `pk` for v1, the tagged key's `pk_bytes` for v2. */
    val kemPublicKey: ByteArray get() = if (version == RecoveryKeyVersion.V1) encoded else encoded.copyOfRange(V2_HEADER, encoded.size)

    override fun equals(other: Any?): Boolean = other is RecoveryPublicKey && other.encoded.contentEquals(encoded)

    override fun hashCode(): Int = encoded.contentHashCode()

    override fun toString(): String = "RecoveryPublicKey(v${version.wire}, ${encoded.size} bytes)"

    companion object {
        const val V1_LENGTH = 32
        const val V2_TAG: Byte = 0x02
        internal const val V2_HEADER = 7
        const val KEM_MLKEM768_X25519 = 0x647a
        const val KDF_HKDF_SHA384 = 0x0002
        const val AEAD_CHACHA20_POLY1305 = 0x0003
        const val V2_DEFAULT_LENGTH = V2_HEADER + 1216

        fun parse(bytes: ByteArray): RecoveryPublicKey? {
            if (bytes.size == V1_LENGTH) return RecoveryPublicKey(RecoveryKeyVersion.V1, bytes.copyOf())
            if (bytes.size <= V2_HEADER || bytes[0] != V2_TAG) return null
            val kem = u16(bytes, 1)
            val kdf = u16(bytes, 3)
            val aead = u16(bytes, 5)
            // The one supported v2 suite; MDK's `RecoveryKeyHpkeSuite::from_ids` names no other.
            if (kem != KEM_MLKEM768_X25519 || kdf != KDF_HKDF_SHA384 || aead != AEAD_CHACHA20_POLY1305) return null
            if (bytes.size != V2_DEFAULT_LENGTH) return null
            return RecoveryPublicKey(RecoveryKeyVersion.V2, bytes.copyOf())
        }

        fun parseHex(hex: String?): RecoveryPublicKey? = hex?.let { h -> runCatching { h.hexToBytesStrict() }.getOrNull()?.let { parse(it) } }

        /** The tagged v2 key for the default suite around [pk]. */
        fun v2(pk: ByteArray): RecoveryPublicKey {
            val out = ByteArray(V2_HEADER + pk.size)
            out[0] = V2_TAG
            putU16(out, 1, KEM_MLKEM768_X25519)
            putU16(out, 3, KDF_HKDF_SHA384)
            putU16(out, 5, AEAD_CHACHA20_POLY1305)
            pk.copyInto(out, V2_HEADER)
            return requireNotNull(parse(out)) { "not an MLKEM768-X25519 public key" }
        }

        private fun u16(
            b: ByteArray,
            at: Int,
        ) = ((b[at].toInt() and 0xff) shl 8) or (b[at + 1].toInt() and 0xff)

        private fun putU16(
            b: ByteArray,
            at: Int,
            v: Int,
        ) {
            b[at] = (v ushr 8).toByte()
            b[at + 1] = v.toByte()
        }
    }
}

/**
 * A recovery key pair the user's words derive. Hold it only while the words are in hand: the spec
 * forbids writing the words, the entropy or the private half anywhere. [wipe] once done.
 */
class RecoveryKeyPair internal constructor(
    val publicKey: RecoveryPublicKey,
    private val privateKey: ByteArray,
) {
    val version: RecoveryKeyVersion get() = publicKey.version

    /** [sealed] opened with `DecryptWithLabel("Marmot Backup", context)`, or null. */
    fun open(
        context: ByteArray,
        sealed: ByteArray,
    ): ByteArray? = RecoveryKeys.open(this, privateKey, context, sealed)

    /** The private half, for the spec vectors only. */
    internal fun privateKeyForTests(): ByteArray = privateKey.copyOf()

    fun wipe() = privateKey.fill(0)

    override fun toString(): String = "RecoveryKeyPair($publicKey, private=<secret>)"
}

/**
 * Recovery words and keys (`account-sync.md` "Recovery key"): BIP-39 English words over 16 (v1) or
 * 32 (v2) bytes of entropy, never BIP-39's PBKDF2 seed and no passphrase; the HPKE key pair they
 * derive; and `EncryptWithLabel` / `DecryptWithLabel` under the label `"Marmot Backup"`.
 */
object RecoveryKeys {
    const val LABEL = "Marmot Backup"

    private val V1_SALT = "marmot recovery key v1".encodeToByteArray()
    private val V2_SALT = "marmot recovery key v2".encodeToByteArray()
    private val PAIR_INFO = "marmot recovery key pair".encodeToByteArray()

    private val V1_SUITE: MlsCipherSuite get() = MlsCipherSuite.DEFAULT

    /** The HPKE of the v2 default suite: X-Wing (`0x647a`), HKDF-SHA384, ChaCha20-Poly1305, as MLS ciphersuite `0x0020` has it. */
    private val V2_SUITE: MlsCipherSuite get() = MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44

    /** Fresh words for newly enabled backups or replaced words: always v2, 24 words. */
    fun generateWords(): List<String> {
        val entropy = RandomInstance.bytes(RecoveryKeyVersion.V2.entropyBytes)
        return try {
            Bip39Mnemonics.toMnemonics(entropy)
        } finally {
            entropy.fill(0)
        }
    }

    /** What a user typed, as words: lower case, split on any whitespace. */
    fun wordsOf(input: String): List<String> =
        input
            .trim()
            .lowercase()
            .split(Regex("\\s+"))
            .filter { it.isNotEmpty() }

    /** The version [words] select by their count (24 for v2, 12 for v1), or null for any other count. */
    fun versionOf(words: List<String>): RecoveryKeyVersion? = RecoveryKeyVersion.entries.firstOrNull { it.wordCount == words.size }

    /**
     * The entropy [words] encode, or null unless they are 12 or 24 English BIP-39 words whose
     * checksum holds.
     */
    fun entropyOf(words: List<String>): ByteArray? {
        val version = versionOf(words) ?: return null
        val list = Bip39Mnemonics.englishWordlist
        val bits = BooleanArray(words.size * 11)
        words.forEachIndexed { w, word ->
            val index = list.indexOf(word)
            if (index < 0) return null
            for (b in 0 until 11) bits[w * 11 + b] = (index shr (10 - b)) and 1 == 1
        }
        val entropy = ByteArray(version.entropyBytes)
        for (i in 0 until version.entropyBytes * 8) if (bits[i]) entropy[i / 8] = (entropy[i / 8].toInt() or (0x80 ushr (i % 8))).toByte()
        val check = sha256(entropy)
        val checksumBits = version.entropyBytes / 4
        for (i in 0 until checksumBits) {
            val expected = (check[i / 8].toInt() shr (7 - i % 8)) and 1 == 1
            if (bits[version.entropyBytes * 8 + i] != expected) {
                entropy.fill(0)
                return null
            }
        }
        return entropy
    }

    /** The key pair [words] derive, or null when they are not valid recovery words. */
    fun derive(words: List<String>): RecoveryKeyPair? {
        val entropy = entropyOf(words) ?: return null
        return try {
            if (entropy.size == RecoveryKeyVersion.V1.entropyBytes) deriveV1(entropy) else deriveV2(entropy)
        } finally {
            entropy.fill(0)
        }
    }

    /** `prk = HKDF-SHA256-Extract("marmot recovery key v1", entropy)`, `ikm = Expand(prk, "marmot recovery key pair", 32)`, `DeriveKeyPair(ikm)`. */
    fun deriveV1(entropy: ByteArray): RecoveryKeyPair {
        require(entropy.size == RecoveryKeyVersion.V1.entropyBytes) { "v1 recovery entropy is 16 bytes" }
        val ikm = v1Ikm(entropy)
        return try {
            val pair = V1_SUITE.deriveHpkeKeyPair(ikm)
            RecoveryKeyPair(requireNotNull(RecoveryPublicKey.parse(pair.publicKey)), pair.privateKey)
        } finally {
            ikm.fill(0)
        }
    }

    internal fun v1Ikm(entropy: ByteArray): ByteArray {
        val hkdf = RecoveryKeyVersion.V1.hkdf
        val prk = hkdf.extract(entropy, V1_SALT)
        return try {
            hkdf.expand(prk, PAIR_INFO, 32)
        } finally {
            prk.fill(0)
        }
    }

    internal fun v2Prk(entropy: ByteArray): ByteArray = RecoveryKeyVersion.V2.hkdf.extract(entropy, V2_SALT)

    internal fun v2Ikm(entropy: ByteArray): ByteArray {
        val prk = v2Prk(entropy)
        return try {
            RecoveryKeyVersion.V2.hkdf.expand(prk, PAIR_INFO + byteArrayOf(0x64, 0x7a), 32)
        } finally {
            prk.fill(0)
        }
    }

    /**
     * `prk = HKDF-SHA384-Extract("marmot recovery key v2", entropy)`,
     * `ikm = Expand(prk, "marmot recovery key pair" || u16(0x647a), 32)`, then X-Wing's labelled
     * `DeriveKeyPair(ikm)`.
     */
    @OptIn(DelicateMlsApi::class)
    fun deriveV2(entropy: ByteArray): RecoveryKeyPair {
        require(entropy.size == RecoveryKeyVersion.V2.entropyBytes) { "v2 recovery entropy is 32 bytes" }
        val ikm = v2Ikm(entropy)
        return try {
            val pair = V2_SUITE.deriveHpkeKeyPair(ikm)
            RecoveryKeyPair(RecoveryPublicKey.v2(pair.publicKey), pair.privateKey)
        } finally {
            ikm.fill(0)
        }
    }

    private fun suiteOf(version: RecoveryKeyVersion) = if (version == RecoveryKeyVersion.V1) V1_SUITE else V2_SUITE

    /** [plaintext] sealed to [key]: the `HPKECiphertext` of `EncryptWithLabel("Marmot Backup", context)`, TLS-encoded. */
    fun seal(
        key: RecoveryPublicKey,
        context: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        val ct = suiteOf(key.version).encryptWithLabel(key.kemPublicKey, LABEL, context, plaintext)
        return TlsWriter().also { ct.encodeTls(it) }.toByteArray()
    }

    internal fun open(
        pair: RecoveryKeyPair,
        privateKey: ByteArray,
        context: ByteArray,
        sealed: ByteArray,
    ): ByteArray? =
        runCatching {
            val reader = TlsReader(sealed)
            val ct = HpkeCiphertext.decodeTls(reader)
            if (reader.hasRemaining) return null
            suiteOf(pair.version).decryptWithLabel(privateKey, LABEL, context, ct.kemOutput, ct.ciphertext)
        }.getOrNull()

    /**
     * Two distinct word positions (0-based, ascending) for the user to type back, step 2 of turning
     * backups on.
     */
    fun confirmationPositions(wordCount: Int = RecoveryKeyVersion.V2.wordCount): List<Int> {
        val first = (RandomInstance.bytes(1)[0].toInt() and 0xff) % wordCount
        var second = (RandomInstance.bytes(1)[0].toInt() and 0xff) % (wordCount - 1)
        if (second >= first) second++
        return listOf(first, second).sorted()
    }

    /** Whether [typed] are the words of [words] at [positions], ignoring case and surrounding space. */
    fun confirms(
        words: List<String>,
        positions: List<Int>,
        typed: List<String>,
    ): Boolean = positions.size >= 2 && positions.size == typed.size && positions.indices.all { words.getOrNull(positions[it]) == typed[it].trim().lowercase() }
}

internal fun String.hexToBytesStrict(): ByteArray {
    require(length % 2 == 0 && all { it in '0'..'9' || it in 'a'..'f' }) { "not lowercase hex" }
    return ByteArray(length / 2) { ((this[it * 2].digitToInt(16) shl 4) or this[it * 2 + 1].digitToInt(16)).toByte() }
}
