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
import com.vitorpamplona.marmot.appComponents.DeviceRosterV1
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlin.io.encoding.Base64

/**
 * The fakes and the reader of the MDK backup vectors (`marmot/tools/mdk-vector-gen/backup`): a
 * case's Blossom blobs, its pointer, and a reader that belongs to some chats, read the way
 * `backup_vectors.rs` `read` makes MDK read them, so the two readings compare as JSON.
 */
internal object BackupVectors {
    class Blossom(
        val blobs: MutableMap<String, ByteArray> = LinkedHashMap(),
    ) : BackupBlobs {
        val fetched = ArrayList<String>()

        override suspend fun upload(bytes: ByteArray): String {
            blobs[sha256(bytes).toHexKey()] = bytes
            return SERVER
        }

        override suspend fun fetch(
            url: String,
            maxBytes: Long,
        ): ByteArray? {
            val sha = url.substringAfterLast('/')
            fetched.add(sha)
            if (url != "$SERVER/$sha") return null
            return blobs[sha]?.takeIf { it.size <= maxBytes }
        }

        override suspend fun delete(
            server: String,
            sha256: HexKey,
        ) = blobs.remove(sha256) != null
    }

    class Relays : BackupPointerTransport {
        val events = HashMap<HexKey, Pair<String, Long>>()

        override suspend fun fetch(address: HexKey): PointerFetch = events[address].let { PointerFetch.Complete(it?.first, it?.second) }

        override suspend fun publish(
            address: HexKey,
            content: String,
            createdAt: Long,
        ): Boolean {
            events[address] = content to createdAt
            return true
        }
    }

    /** One import a restore made: what MDK's `RestoreBlob` and import record. */
    class Imported(
        val fromChat: HexKey,
        val intoChat: HexKey,
        val lineage: List<ReInitLink>,
        val events: List<HexKey>,
    )

    /**
     * A device that belongs to [members]. It takes a bundle through a `ReInit` only when the last link
     * is the one [origins] says the chat it ends at was created by (MDK `check_reinit_origin`).
     */
    class Host(
        val slot: HexKey,
        var roster: DeviceRosterV1? = null,
        val members: Set<HexKey>,
        var chats: List<Pair<HexKey, List<HistoryEvent>>> = emptyList(),
        val items: List<SmallStateItem> = emptyList(),
        val links: List<ReInitLink> = emptyList(),
        val origins: Map<HexKey, ReInitLink> = emptyMap(),
    ) : BackupHost {
        val imported = ArrayList<Imported>()

        override suspend fun ownSlot() = slot

        override suspend fun roster() = roster

        override suspend fun backupChats(now: Long) = chats

        override suspend fun smallStateItems() = items

        override suspend fun belongsTo(chat: HexKey) = chat in members

        override suspend fun reInitLinks() = links

        override suspend fun importBundle(
            chat: HexKey,
            bundle: HistoryBundles.Parsed,
        ) = importBundle(chat, bundle, emptyList())

        override suspend fun importBundle(
            chat: HexKey,
            bundle: HistoryBundles.Parsed,
            lineage: List<ReInitLink>,
        ): Boolean {
            if (chat !in members) return false
            if (lineage.isEmpty() && bundle.chat != chat) return false
            if (lineage.isNotEmpty() && (lineage.first().predecessor != bundle.chat || lineage.last() != origins[chat])) return false
            imported.add(Imported(bundle.chat, chat, lineage, bundle.events.map { it.event.id }))
            return true
        }
    }

    const val SERVER = "https://blossom.example"

    fun blobsOf(case: JsonObject): MutableMap<String, ByteArray> = case["blobs"]!!.jsonObject.mapValuesTo(LinkedHashMap()) { Base64.decode(it.value.jsonPrimitive.content) }

    fun linkJson(l: ReInitLink) =
        buildJsonObject {
            put("predecessor", l.predecessor)
            put("successor", l.successor)
            put("old_epoch", l.oldEpoch)
            put("ciphersuite", l.ciphersuite)
        }

    /**
     * What marmot-kmp reads out of [case]: the pointer, each backup's head, index, bundles and small
     * state, in the shape `backup_vectors.rs` `read` gives MDK's reading. Bundles are read at time 0,
     * so every event they hold is kept, and written back in the canonical order.
     */
    suspend fun read(
        case: JsonObject,
        now: Long,
    ): JsonObject {
        val words = RecoveryKeys.wordsOf(case["words"]!!.jsonPrimitive.content)
        val pair = checkNotNull(RecoveryKeys.derive(words)) { "the words derive no key" }
        val key = pair.publicKey
        val blobs = blobsOf(case)
        val content = case["pointer_event"]!!.jsonObject["content"]!!.jsonPrimitive.content
        val pointer = checkNotNull(BackupPointer.open(content, key)) { "the pointer does not open" }
        val backups =
            pointer.backups.map { entry ->
                val head = checkNotNull(BackupHead.decode(blobs.getValue(entry.head.sha256))) { "the head does not decode" }
                check(head.idHex == entry.id && entry.head.names(blobs.getValue(entry.head.sha256)))
                val index = checkNotNull(head.openIndex(key)) { "the index of ${entry.id} does not open" }
                val archiveKey = checkNotNull(head.openArchiveKey(pair)) { "the archive key does not open" }
                val keys = BackupKeys(key.version, archiveKey)
                val bundles =
                    index.numbered().map { (n, chat, blob) ->
                        val bundle = checkNotNull(BackupArchives.openBundle(keys, n, chat, blob, blobs.getValue(blob.locator.sha256), 0)) { "blob $n does not open" }
                        buildJsonObject {
                            put("number", n)
                            put("chat", chat.chat)
                            put("plaintext", HistoryBundles.encode(bundle.chat, bundle.from, bundle.to, bundle.events))
                        }
                    }
                val smallState = index.smallState?.let { checkNotNull(BackupArchives.openSmallState(keys, it, blobs.getValue(it.sha256))) { "the small state does not open" } }
                buildJsonObject {
                    put("id", entry.id)
                    put("written_at", entry.writtenAt)
                    put("head", entry.head.toJson())
                    put("index", index.encode())
                    put("bundles", JsonArray(bundles))
                    put("small_state", smallState?.let { JsonPrimitive(it) } ?: JsonNull)
                }
            }
        pair.wipe()
        return buildJsonObject {
            put("pointer", pointer.encode())
            put("backups", JsonArray(backups))
            put("restore", restore(case, now))
        }
    }

    /** What marmot-kmp's [MarmotBackups.restore] imports from [case] for its reader, who holds no `ReInit` link. */
    suspend fun restore(
        case: JsonObject,
        now: Long,
    ): JsonArray {
        val members = case["reader_members"]!!.jsonArray.map { it.jsonPrimitive.content }.toSet()
        val words = RecoveryKeys.wordsOf(case["words"]!!.jsonPrimitive.content)
        val key = checkNotNull(RecoveryKeys.derive(words)).publicKey
        val relays = Relays()
        val pointer = case["pointer_event"]!!.jsonObject
        relays.events[
            pointer["tags"]!!
                .jsonArray[0]
                .jsonArray[1]
                .jsonPrimitive.content,
        ] = pointer["content"]!!.jsonPrimitive.content to 1L
        check(
            BackupKeys.pointerAddress(key) ==
                pointer["tags"]!!
                    .jsonArray[0]
                    .jsonArray[1]
                    .jsonPrimitive.content,
        ) { "the pointer's d tag is not the words' address" }
        // The reader holds each successor's own origin: the ReInit its group was created by.
        val host = Host("09".repeat(32), members = members, origins = readerOrigins(case))
        val outcome = MarmotBackups(host, Blossom(blobsOf(case)), relays).restore(words, now)
        check(outcome is BackupRestoreOutcome.Restored) { "the restore did not run: $outcome" }
        return buildJsonArray {
            host.imported.forEach { i ->
                add(
                    buildJsonObject {
                        put("from_chat", i.fromChat)
                        put("into_chat", i.intoChat)
                        put("lineage", JsonArray(i.lineage.map { linkJson(it) }))
                        put("events", JsonArray(i.events.map { JsonPrimitive(it) }))
                    },
                )
            }
        }
    }

    /** The successors' origins: every ReInit an index of [case] lists (the reader joined each successor through it). */
    private fun readerOrigins(case: JsonObject): Map<HexKey, ReInitLink> {
        val key = checkNotNull(RecoveryKeys.derive(RecoveryKeys.wordsOf(case["words"]!!.jsonPrimitive.content))).publicKey
        val blobs = blobsOf(case)
        val pointer = checkNotNull(BackupPointer.open(case["pointer_event"]!!.jsonObject["content"]!!.jsonPrimitive.content, key))
        return pointer.backups
            .flatMap {
                BackupHead
                    .decode(blobs.getValue(it.head.sha256))
                    ?.openIndex(key)
                    ?.lineage
                    .orEmpty()
            }.associateBy { it.successor }
    }

    /** [restore] entries without the members only MDK's planner records (`backup`, `number`). */
    fun comparable(restore: JsonElement): JsonArray =
        JsonArray(
            restore.jsonArray.map { e ->
                JsonObject(e.jsonObject.filterKeys { it in setOf("from_chat", "into_chat", "lineage", "events") })
            },
        )
}
