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

import com.vitorpamplona.crypto.chacha.ChaCha20Poly1305
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.io.encoding.Base64

/**
 * The keys of one backup (`account-sync.md` "Backup archives", "Keys"): blob key `n` and the
 * small-state key derive from its fresh 32-byte archive key, under HKDF-SHA384 (v2) or HKDF-SHA256
 * (v1). The index and pointer keys derive from the recovery key's public encoding alone.
 */
class BackupKeys(
    val version: RecoveryKeyVersion,
    archiveKey: ByteArray,
) {
    private val prk: ByteArray

    init {
        require(archiveKey.size == ARCHIVE_KEY_BYTES) { "an archive key is 32 bytes" }
        prk = version.hkdf.extract(archiveKey, archiveSalt(version))
    }

    fun blobKey(n: Int): ByteArray {
        require(n >= 0) { "blob numbers start at 0" }
        val info = BLOB_INFO + byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
        return version.hkdf.expand(prk, info, 32)
    }

    fun smallStateKey(): ByteArray = version.hkdf.expand(prk, SMALL_STATE_INFO, 32)

    fun wipe() = prk.fill(0)

    companion object {
        const val ARCHIVE_KEY_BYTES = 32
        const val BACKUP_ID_BYTES = 16
        const val POINTER_NONCE_BYTES = 32

        private val BLOB_INFO = "marmot backup blob".encodeToByteArray()
        private val SMALL_STATE_INFO = "marmot backup small state".encodeToByteArray()
        private val ADDRESS_INFO = "marmot backup address".encodeToByteArray()
        private val POINTER_KEY_INFO = "marmot backup pointer key".encodeToByteArray()

        private fun archiveSalt(v: RecoveryKeyVersion) = "marmot backup v${v.wire}".encodeToByteArray()

        private fun indexSalt(v: RecoveryKeyVersion) = "marmot backup index v${v.wire}".encodeToByteArray()

        private fun pointerSalt(v: RecoveryKeyVersion) = "marmot backup pointer v${v.wire}".encodeToByteArray()

        /** `index key = Expand(Extract("marmot backup index vN", recovery key), backup id, 32)`. */
        fun indexKey(
            key: RecoveryPublicKey,
            backupId: ByteArray,
        ): ByteArray {
            val h = key.version.hkdf
            return BackupArchives.wiping(h.extract(key.encoded, indexSalt(key.version))) { h.expand(it, backupId, 32) }
        }

        /** The backup pointer's `d` tag, 64 lowercase hex characters. */
        fun pointerAddress(key: RecoveryPublicKey): HexKey {
            val h = key.version.hkdf
            return BackupArchives.wiping(h.extract(key.encoded, pointerSalt(key.version))) { h.expand(it, ADDRESS_INFO, 32).toHexKey() }
        }

        fun pointerKey(
            key: RecoveryPublicKey,
            nonce: ByteArray,
        ): ByteArray {
            val h = key.version.hkdf
            return BackupArchives.wiping(h.extract(key.encoded, pointerSalt(key.version))) { h.expand(it, POINTER_KEY_INFO + nonce, 32) }
        }
    }
}

/** Where a blob is (`Backup archives`, "Index"): its SHA-256, its length and the Blossom server that holds it. */
data class BlobLocator(
    val sha256: HexKey,
    val size: Long,
    val server: String,
) {
    fun isWellFormed(maxSize: Long = BackupArchives.MAX_BLOB_BYTES): Boolean = HistoryBundles.isHex(sha256, 32) && size in 1..maxSize && HistoryDelivery.normalizeServer(server) != null

    /** Whether [bytes] are the blob this names, by length and hash. */
    fun names(bytes: ByteArray): Boolean = bytes.size.toLong() == size && sha256(bytes).toHexKey() == sha256

    /** BUD-01: `server_root || "/" || hash_hex`. */
    fun url(): String = server.trimEnd('/') + "/" + sha256

    internal fun toJson(): JsonObject =
        buildJsonObject {
            put("sha256", sha256)
            put("size", size)
            put("server", server)
        }

    companion object {
        fun of(
            bytes: ByteArray,
            server: String,
        ) = BlobLocator(sha256(bytes).toHexKey(), bytes.size.toLong(), server)

        internal fun parse(e: JsonElement?): BlobLocator? {
            val o = e as? JsonObject ?: return null
            if (o.keys != setOf("sha256", "size", "server")) return null
            return BlobLocator(o.str("sha256") ?: return null, HistoryBundles.number(o["size"]) ?: return null, o.str("server") ?: return null)
        }
    }
}

/** One bundle blob of a backup: the stretch its bundle vouches for, when everything in it has expired, and where it is. */
data class IndexBlob(
    val from: HistoryPosition,
    val to: HistoryPosition,
    /** Null when an event's retention is `0` or absent, so the blob never expires. */
    val expires: Long?,
    val locator: BlobLocator,
) {
    fun isWellFormed() = from <= to && (expires == null || expires in 0..HistoryBundles.MAX_NUMBER) && locator.isWellFormed()

    internal fun toJson(): JsonObject =
        buildJsonObject {
            put("from", from.toJson())
            put("to", to.toJson())
            expires?.let { put("expires", it) }
            put("sha256", locator.sha256)
            put("size", locator.size)
            put("server", locator.server)
        }

    companion object {
        /** `expires`: the greatest `created_at + retention` over [events], capped; `0` with no events; null if one never expires. */
        fun expiresOf(events: List<HistoryEvent>): Long? {
            var latest = 0L
            for (e in events) {
                val r = e.retention
                if (r == null || r <= 0) return null
                val at = e.event.createdAt + r
                latest = maxOf(latest, if (at < 0 || at > HistoryBundles.MAX_NUMBER) HistoryBundles.MAX_NUMBER else at)
            }
            return latest
        }

        internal fun parse(e: JsonElement?): IndexBlob? {
            val o = e as? JsonObject ?: return null
            val required = setOf("from", "to", "sha256", "size", "server")
            if (!o.keys.containsAll(required) || !(o.keys - required).all { it == "expires" }) return null
            val from = HistoryPosition.parse(o["from"] as? JsonObject) ?: return null
            val to = HistoryPosition.parse(o["to"] as? JsonObject) ?: return null
            val expires = if ("expires" in o) HistoryBundles.number(o["expires"]) ?: return null else null
            val locator = BlobLocator(o.str("sha256") ?: return null, HistoryBundles.number(o["size"]) ?: return null, o.str("server") ?: return null)
            return IndexBlob(from, to, expires, locator)
        }
    }
}

/** One chat's bundle blobs, in chat order. [chat] is the MLS group id, hex. */
data class IndexChat(
    val chat: HexKey,
    val blobs: List<IndexBlob>,
)

/**
 * One MLS `ReInit` of a chat (`History bundles`, "lineage"): the group it replaced and the group that
 * replaced it (MLS group ids, hex), the replaced group's last epoch and the new ciphersuite. Members
 * in this order: `{"predecessor":…,"successor":…,"old_epoch":e,"ciphersuite":n}`.
 */
data class ReInitLink(
    val predecessor: HexKey,
    val successor: HexKey,
    val oldEpoch: Long,
    val ciphersuite: Int,
) {
    fun isWellFormed() = HistoryBundles.isChat(predecessor) && HistoryBundles.isChat(successor) && predecessor != successor && oldEpoch in 0..HistoryBundles.MAX_NUMBER && ciphersuite in 0..0xFFFF

    internal fun toJson(): JsonObject =
        buildJsonObject {
            put("predecessor", predecessor)
            put("successor", successor)
            put("old_epoch", oldEpoch)
            put("ciphersuite", ciphersuite)
        }

    companion object {
        internal fun parse(e: JsonElement?): ReInitLink? {
            val o = e as? JsonObject ?: return null
            if (o.keys != setOf("predecessor", "successor", "old_epoch", "ciphersuite")) return null
            val suite = HistoryBundles.number(o["ciphersuite"])?.takeIf { it <= 0xFFFF } ?: return null
            return ReInitLink(o.str("predecessor") ?: return null, o.str("successor") ?: return null, HistoryBundles.number(o["old_epoch"]) ?: return null, suite.toInt())
                .takeIf { it.isWellFormed() }
        }

        /** Whether [links] are well-formed chains of `ReInit`s: no group replaced twice or replacing two, and no cycle. */
        fun formChains(links: List<ReInitLink>): Boolean {
            val successors = HashMap<HexKey, HexKey>()
            val replaced = HashSet<HexKey>()
            for (l in links) {
                if (!l.isWellFormed() || successors.put(l.predecessor, l.successor) != null || !replaced.add(l.successor)) return false
            }
            // Each group replaces and is replaced at most once: walking from the chains' first groups
            // reaches every link only when no link lies on a cycle.
            var reached = 0
            for (first in successors.keys.filter { it !in replaced }) {
                var at = first
                while (true) {
                    at = successors[at] ?: break
                    reached++
                }
            }
            return reached == links.size
        }

        /**
         * The `ReInit`s of [links] from the chat [chat] on, oldest first, ending at the first chat
         * [isMember] holds, with that chat; null when no such chat follows (MDK `lineage_to_member`).
         */
        suspend fun pathToMember(
            links: List<ReInitLink>,
            chat: HexKey,
            isMember: suspend (HexKey) -> Boolean,
        ): Pair<HexKey, List<ReInitLink>>? {
            val path = ArrayList<ReInitLink>()
            var at = chat
            while (true) {
                val link = links.firstOrNull { it.predecessor == at } ?: return null
                // Links from two sources can close a cycle neither has alone.
                if (path.size == links.size) return null
                path.add(link)
                if (isMember(link.successor)) return link.successor to path
                at = link.successor
            }
        }
    }
}

/**
 * A backup's index (`Backup archives`, "Index"): readable by anyone holding the recovery key's public
 * half. Blob numbers run from 0 over every chat's blobs in index order ([numbered]). An index is
 * `v: 2` when it carries [lineage], the `ReInit`s between the chats it holds (MDK 0.24, mdk#3976),
 * so a reader that holds only a newer group restores the older groups' history into it; `v: 1`
 * otherwise.
 */
data class BackupIndex(
    val writtenAt: Long,
    /** The writer's slot, hex. */
    val writer: HexKey,
    val smallState: BlobLocator?,
    val chats: List<IndexChat>,
    val lineage: List<ReInitLink> = emptyList(),
) {
    /** Every bundle blob with its global number and its chat. */
    fun numbered(): List<Triple<Int, IndexChat, IndexBlob>> {
        var n = 0
        return chats.flatMap { chat -> chat.blobs.map { Triple(n++, chat, it) } }
    }

    /** Every blob this index names, the small state included. */
    fun locators(): List<BlobLocator> = listOfNotNull(smallState) + chats.flatMap { c -> c.blobs.map { it.locator } }

    fun encode(): String =
        buildJsonObject {
            put("v", if (lineage.isEmpty()) 1 else 2)
            put("written_at", writtenAt)
            put("writer", writer)
            smallState?.let { put("small_state", it.toJson()) }
            put(
                "chats",
                JsonArray(
                    chats.map { c ->
                        buildJsonObject {
                            put("chat", c.chat)
                            put("blobs", JsonArray(c.blobs.map { it.toJson() }))
                        }
                    },
                ),
            )
            if (lineage.isNotEmpty()) put("lineage", JsonArray(lineage.map { it.toJson() }))
        }.toString()

    companion object {
        /**
         * The index in [text], or null when anything breaks the encoding: a missing, extra or repeated
         * member, a value out of range, a chat named twice or with no blobs, a stretch whose `from` is
         * after its `to`, a `lineage` on a `v: 1` index, missing from a `v: 2` one, empty, or not
         * chains of `ReInit`s. Whitespace and member order are not checked.
         */
        fun decode(text: String): BackupIndex? =
            runCatching {
                val o = BackupArchives.parseObject(text) ?: return null
                val required = setOf("v", "written_at", "writer", "chats")
                if (!o.keys.containsAll(required) || !(o.keys - required).all { it == "small_state" || it == "lineage" }) return null
                val lineage =
                    when (HistoryBundles.number(o["v"])) {
                        1L -> if ("lineage" in o) return null else emptyList()
                        2L -> (o["lineage"] as? JsonArray ?: return null).map { ReInitLink.parse(it) ?: return null }.takeIf { it.isNotEmpty() && ReInitLink.formChains(it) } ?: return null
                        else -> return null
                    }
                val writtenAt = HistoryBundles.number(o["written_at"]) ?: return null
                val writer = o.str("writer")?.takeIf { HistoryBundles.isHex(it, 32) } ?: return null
                val smallState = if ("small_state" in o) BlobLocator.parse(o["small_state"])?.takeIf { it.isWellFormed() } ?: return null else null
                val seen = HashSet<String>()
                val chats =
                    (o["chats"] as? JsonArray ?: return null).map { e ->
                        val c = e as? JsonObject ?: return null
                        if (c.keys != setOf("chat", "blobs")) return null
                        val chat = c.str("chat")?.takeIf { HistoryBundles.isChat(it) && seen.add(it) } ?: return null
                        val blobs = (c["blobs"] as? JsonArray)?.map { b -> IndexBlob.parse(b)?.takeIf { it.isWellFormed() } ?: return null } ?: return null
                        if (blobs.isEmpty()) return null
                        IndexChat(chat, blobs)
                    }
                BackupIndex(writtenAt, writer, smallState, chats, lineage)
            }.getOrNull()
    }
}

/**
 * A backup's head (`Backup archives`, "Head"): `{"v":v,"id":"<32 hex>","key":"<b64>","index":"<b64>"}`,
 * the archive key sealed to the recovery key and the encrypted index. Not encrypted itself.
 */
class BackupHead(
    val version: RecoveryKeyVersion,
    val id: ByteArray,
    val sealedKey: ByteArray,
    val encryptedIndex: ByteArray,
) {
    val idHex: HexKey get() = id.toHexKey()

    fun encode(): ByteArray = """{"v":${version.wire},"id":"$idHex","key":"${Base64.encode(sealedKey)}","index":"${Base64.encode(encryptedIndex)}"}""".encodeToByteArray()

    /** The index, opened with the recovery key's public half; null when it does not open or breaks the encoding. */
    fun openIndex(key: RecoveryPublicKey): BackupIndex? {
        if (key.version != version) return null
        val plain = BackupArchives.wiping(BackupKeys.indexKey(key, id)) { ChaCha20Poly1305.decryptOrNull(encryptedIndex, INDEX_AAD, NONCE, it) } ?: return null
        return BackupIndex.decode(plain.decodeToString())
    }

    /** The archive key, opened with the words' key pair; null unless it opens to exactly 32 bytes. */
    fun openArchiveKey(pair: RecoveryKeyPair): ByteArray? {
        if (pair.version != version) return null
        val opened = pair.open(context(version, id, encryptedIndex), sealedKey) ?: return null
        if (opened.size != BackupKeys.ARCHIVE_KEY_BYTES) {
            opened.fill(0)
            return null
        }
        return opened
    }

    companion object {
        private val INDEX_AAD = "marmot backup index v1".encodeToByteArray()
        private val NONCE = ByteArray(12)

        /** `BackupKeyContextV1`: `purpose`, `id` and the SHA-256 of the encrypted index, each `opaque<V>`. */
        fun context(
            version: RecoveryKeyVersion,
            id: ByteArray,
            encryptedIndex: ByteArray,
        ): ByteArray {
            val w = TlsWriter()
            w.putOpaqueVarInt("marmot backup v${version.wire}".encodeToByteArray())
            w.putOpaqueVarInt(id)
            w.putOpaqueVarInt(sha256(encryptedIndex))
            return w.toByteArray()
        }

        /** The head of backup [id]: [archiveKey] sealed to [key] and [index] encrypted under the index key. Null when the head is too long. */
        fun seal(
            id: ByteArray,
            archiveKey: ByteArray,
            key: RecoveryPublicKey,
            index: BackupIndex,
        ): BackupHead? {
            require(id.size == BackupKeys.BACKUP_ID_BYTES) { "a backup id is 16 bytes" }
            val encrypted = BackupArchives.wiping(BackupKeys.indexKey(key, id)) { ChaCha20Poly1305.encrypt(index.encode().encodeToByteArray(), INDEX_AAD, NONCE, it) }
            val sealed = RecoveryKeys.seal(key, context(key.version, id, encrypted), archiveKey)
            return BackupHead(key.version, id.copyOf(), sealed, encrypted).takeIf { it.encode().size <= BackupArchives.MAX_HEAD_BYTES }
        }

        /** The head in [bytes], or null when it is too long or breaks the encoding (layout aside). */
        fun decode(bytes: ByteArray): BackupHead? {
            if (bytes.size > BackupArchives.MAX_HEAD_BYTES) return null
            return runCatching {
                val o = BackupArchives.parseObject(bytes.decodeToString()) ?: return null
                if (o.keys != setOf("v", "id", "key", "index")) return null
                val version = RecoveryKeyVersion.entries.firstOrNull { it.wire.toLong() == HistoryBundles.number(o["v"]) } ?: return null
                val id = o.str("id")?.takeIf { HistoryBundles.isHex(it, BackupKeys.BACKUP_ID_BYTES) }?.hexToBytesStrict() ?: return null
                val key = o.str("key")?.let { BackupArchives.base64(it) } ?: return null
                val index = o.str("index")?.let { BackupArchives.base64(it) } ?: return null
                BackupHead(version, id, key, index)
            }.getOrNull()
        }
    }
}

/** One backup a pointer lists. */
data class PointerEntry(
    val id: HexKey,
    val writtenAt: Long,
    val head: BlobLocator,
)

/**
 * The account's backup pointer under one recovery key (`Backup pointer`): at most 16 backups, newest
 * first by `written_at`, each id once.
 */
data class BackupPointer(
    val version: RecoveryKeyVersion,
    val backups: List<PointerEntry>,
) {
    fun encode(): String =
        buildJsonObject {
            put("v", version.wire)
            put(
                "backups",
                JsonArray(
                    backups.map { b ->
                        buildJsonObject {
                            put("id", b.id)
                            put("written_at", b.writtenAt)
                            put("head", b.head.toJson())
                        }
                    },
                ),
            )
        }.toString()

    /** The content of the pointer event: `base64(nonce || ChaCha20-Poly1305(pointer key, zero nonce, pointer))`. Null when too long. */
    fun seal(
        key: RecoveryPublicKey,
        nonce: ByteArray = RandomInstance.bytes(BackupKeys.POINTER_NONCE_BYTES),
    ): String? {
        require(key.version == version) { "a pointer is sealed under its own key version" }
        if (backups.size > BackupArchives.MAX_POINTER_BACKUPS) return null
        val ct = BackupArchives.wiping(BackupKeys.pointerKey(key, nonce)) { ChaCha20Poly1305.encrypt(encode().encodeToByteArray(), aad(version), NONCE, it) }
        return Base64.encode(nonce + ct).takeIf { it.length <= BackupArchives.MAX_POINTER_CONTENT_BYTES }
    }

    companion object {
        private val NONCE = ByteArray(12)

        private fun aad(v: RecoveryKeyVersion) = "marmot backup pointer v${v.wire}".encodeToByteArray()

        /** [backups] in pointer order: newest first, then the greater id first. */
        fun ordered(
            version: RecoveryKeyVersion,
            backups: List<PointerEntry>,
        ) = BackupPointer(version, backups.sortedWith(compareByDescending<PointerEntry> { it.writtenAt }.thenByDescending { it.id }))

        /**
         * The pointer in [content], or null when it is too long, does not decrypt or breaks the encoding:
         * another `v`, more than 16 entries, an id listed twice, an entry before a newer one, a bad head.
         */
        fun open(
            content: String,
            key: RecoveryPublicKey,
        ): BackupPointer? {
            if (content.length > BackupArchives.MAX_POINTER_CONTENT_BYTES) return null
            return runCatching {
                val sealed = BackupArchives.base64(content) ?: return null
                if (sealed.size < BackupKeys.POINTER_NONCE_BYTES) return null
                val nonce = sealed.copyOfRange(0, BackupKeys.POINTER_NONCE_BYTES)
                val ct = sealed.copyOfRange(BackupKeys.POINTER_NONCE_BYTES, sealed.size)
                val plain = BackupArchives.wiping(BackupKeys.pointerKey(key, nonce)) { ChaCha20Poly1305.decryptOrNull(ct, aad(key.version), NONCE, it) } ?: return null
                val o = BackupArchives.parseObject(plain.decodeToString()) ?: return null
                if (o.keys != setOf("v", "backups")) return null
                if (HistoryBundles.number(o["v"]) != key.version.wire.toLong()) return null
                val ids = HashSet<String>()
                val entries =
                    (o["backups"] as? JsonArray ?: return null).map { e ->
                        val b = e as? JsonObject ?: return null
                        if (b.keys != setOf("id", "written_at", "head")) return null
                        val id = b.str("id")?.takeIf { HistoryBundles.isHex(it, BackupKeys.BACKUP_ID_BYTES) && ids.add(it) } ?: return null
                        val writtenAt = HistoryBundles.number(b["written_at"]) ?: return null
                        val head = BlobLocator.parse(b["head"])?.takeIf { it.isWellFormed(BackupArchives.MAX_HEAD_BYTES.toLong()) } ?: return null
                        PointerEntry(id, writtenAt, head)
                    }
                if (entries.size > BackupArchives.MAX_POINTER_BACKUPS) return null
                if (entries.zipWithNext().any { (a, b) -> a.writtenAt < b.writtenAt }) return null
                BackupPointer(key.version, entries)
            }.getOrNull()
        }
    }
}

/** A listed backup, with its index when its head was fetched and opened. */
class ListedBackup(
    val entry: PointerEntry,
    val index: BackupIndex?,
) {
    /** Every blob of the backup this device knows: its head and, with an index, every blob it names. */
    fun locators(): List<BlobLocator> = listOf(entry.head) + (index?.locators() ?: emptyList())
}

/** Constants and the shared rules of `Backup archives` and `Backup pointer`. */
object BackupArchives {
    /** A bundle's most plaintext and the 16-byte tag. */
    const val MAX_BLOB_BYTES = HistoryBundles.MAX_BYTES.toLong() + 16
    const val MAX_HEAD_BYTES = HistoryBundles.MAX_BYTES
    const val MAX_SMALL_STATE_BYTES = HistoryBundles.MAX_BYTES
    const val MAX_POINTER_BACKUPS = 16
    const val MAX_POINTER_CONTENT_BYTES = 57_344

    /** A backup is due once the newest one listed is this old. */
    const val BACKUP_INTERVAL_SECS = 24 * 3600L

    /** A backup no relay accepted within this long of its `written_at` is abandoned. */
    const val ABANDON_AFTER_SECS = 24 * 3600L

    /** A condemned blob is deleted no sooner than this after condemning it… */
    const val DELETE_DELAY_SECS = 3600L

    /** …and given up this long after. */
    const val DELETE_GIVE_UP_SECS = 7 * 24 * 3600L

    /** A non-writer takes over after this long without a backup from the writer. */
    const val TAKEOVER_AFTER_SECS = 7 * 24 * 3600L

    /** A new pointer is dated after the one it replaces, at most this far past the writer's clock (MDK `MAX_POINTER_FUTURE_SKEW_SECS`). */
    const val MAX_POINTER_FUTURE_SKEW_SECS = 5 * 60L

    private val SMALL_STATE_AAD = "marmot backup small state v1".encodeToByteArray()
    private val NONCE = ByteArray(12)
    private val json = Json { isLenient = false }

    internal fun parseObject(text: String): JsonObject? {
        if (HistoryBundles.hasDuplicateMembers(text)) return null
        return json.parseToJsonElement(text) as? JsonObject
    }

    /**
     * [raw] as a backup names a Blossom server: in the WHATWG URL serialization MDK checks a locator
     * against (`blossom_server_is_valid`), so a bare host ends in `/` (`https://cdn.example/`). The
     * same normalizer as a history delivery's ([HistoryDelivery.normalizeServer]); null for a URL
     * neither may name.
     */
    fun normalizeServer(raw: String): String? = HistoryDelivery.normalizeServer(raw)

    /** Runs [use] with the derived [key], then wipes it. */
    internal inline fun <T> wiping(
        key: ByteArray,
        use: (ByteArray) -> T,
    ): T =
        try {
            use(key)
        } finally {
            key.fill(0)
        }

    internal fun base64(s: String): ByteArray? = runCatching { Base64.decode(s) }.getOrNull()?.takeIf { it.isNotEmpty() && Base64.encode(it) == s }

    /** Bundle blob [n]: [plaintext] encrypted as a history bundle, under blob key [n]. */
    fun sealBundle(
        keys: BackupKeys,
        n: Int,
        plaintext: String,
    ): ByteArray = wiping(keys.blobKey(n)) { HistoryBundles.encryptWith(plaintext.encodeToByteArray(), it) }

    /**
     * Bundle blob [n], which the index lists as [blob] of [chat]: its bundle, or null unless the bytes
     * are the blob the index names, decrypt under that number's key, and the bundle names that chat and
     * stretch. Events are checked as any imported bundle's ([HistoryBundles.parse]).
     */
    fun openBundle(
        keys: BackupKeys,
        n: Int,
        chat: IndexChat,
        blob: IndexBlob,
        ciphertext: ByteArray,
        now: Long,
    ): HistoryBundles.Parsed? {
        if (!blob.locator.names(ciphertext)) return null
        val plain = wiping(keys.blobKey(n)) { HistoryBundles.decrypt(ciphertext, it) } ?: return null
        val bundle = HistoryBundles.parse(plain.decodeToString(), chat.chat, now) ?: return null
        if (bundle.from != blob.from || bundle.to != blob.to) return null
        return bundle
    }

    /** The small-state blob: `{"v":1,"items":[...]}` of [items] (`read`, `pin`, `mute`, `archive` only). Null when it would be too long or empty. */
    fun sealSmallState(
        keys: BackupKeys,
        items: List<SmallStateItem>,
    ): ByteArray? {
        val kept = items.filter { it !is SmallStateItem.Invite }
        if (kept.isEmpty()) return null
        val plain = """{"v":1,"items":[${kept.joinToString(",") { it.toJson() }}]}""".encodeToByteArray()
        if (plain.size > MAX_SMALL_STATE_BYTES) return null
        return wiping(keys.smallStateKey()) { ChaCha20Poly1305.encrypt(plain, SMALL_STATE_AAD, NONCE, it) }
    }

    /** The small-state blob's plaintext, or null unless it is the blob [locator] names and decrypts. */
    fun openSmallState(
        keys: BackupKeys,
        locator: BlobLocator,
        ciphertext: ByteArray,
    ): String? {
        if (!locator.names(ciphertext)) return null
        return wiping(keys.smallStateKey()) { ChaCha20Poly1305.decryptOrNull(ciphertext, SMALL_STATE_AAD, NONCE, it) }?.decodeToString()
    }

    /**
     * `Retention`: [listed] split into the backups a new pointer keeps, newest first, and the ones it
     * drops, at [now]. Kept: the newest two; each older one whose head was not read; each older one
     * holding, for some chat, an unexpired stretch that starts before every unexpired stretch the newer
     * kept backups hold for it (any unexpired stretch when they hold none). At most 16, the newest.
     */
    fun retain(
        listed: List<ListedBackup>,
        now: Long,
    ): Pair<List<ListedBackup>, List<ListedBackup>> {
        val sorted = listed.sortedWith(compareByDescending<ListedBackup> { it.entry.writtenAt }.thenByDescending { it.entry.id })
        val kept = ArrayList<ListedBackup>()
        val dropped = ArrayList<ListedBackup>()
        for (b in sorted) {
            val keep = kept.size < 2 || b.index == null || holdsAnOlderStretch(b.index, kept, now)
            if (keep && kept.size < MAX_POINTER_BACKUPS) kept.add(b) else dropped.add(b)
        }
        return kept to dropped
    }

    private fun earliestUnexpired(
        chat: IndexChat,
        now: Long,
    ): HistoryPosition? = chat.blobs.filter { it.expires == null || it.expires > now }.minOfOrNull { it.from }

    private fun holdsAnOlderStretch(
        index: BackupIndex,
        newer: List<ListedBackup>,
        now: Long,
    ): Boolean =
        index.chats.any { chat ->
            val from = earliestUnexpired(chat, now) ?: return@any false
            newer
                .mapNotNull { it.index }
                .flatMap { it.chats }
                .filter { it.chat == chat.chat }
                .mapNotNull { earliestUnexpired(it, now) }
                .all { from < it }
        }
}

private fun JsonObject.str(name: String): String? = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content
