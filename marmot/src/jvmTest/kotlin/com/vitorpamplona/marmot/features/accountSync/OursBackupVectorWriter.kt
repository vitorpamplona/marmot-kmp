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

import com.vitorpamplona.marmot.appComponents.AccountEntryV1
import com.vitorpamplona.marmot.appComponents.DeviceEntryV1
import com.vitorpamplona.marmot.appComponents.DeviceRosterV1
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.signers.eventTemplate
import com.vitorpamplona.quartz.nip06KeyDerivation.Bip39Mnemonics
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertIs

/**
 * Writes `marmot/backups/ours-backup.json`: backups marmot-kmp's own writer ([MarmotBackups.writeIfDue])
 * makes, for MDK to read (`marmot/tools/mdk-vector-gen/backup/gen.sh`). Runs only with
 * `-PbackupVectorsOut=<file>`; the same chats, ReInit and reader as MDK's own vectors.
 */
class OursBackupVectorWriter {
    private val bookClub = "5a".repeat(16)
    private val family = "6b".repeat(16)
    private val predecessor = "7c".repeat(32)
    private val successor = "7d".repeat(32)
    private val link = ReInitLink(predecessor, successor, 4, 0x0020)
    private val slot = "33".repeat(32)

    private fun event(
        pubkey: String,
        at: Long,
        kind: Int,
        content: String,
        tags: Array<Array<String>> = emptyArray(),
    ): Event =
        RumorAssembler.assembleRumor(
            pubkey.repeat(32),
            eventTemplate<Event>(kind = kind, description = content, createdAt = at) { tags.forEach { add(it) } },
        )

    private val items =
        listOf(
            SmallStateItem.Versioned(bookClub, "pin", "true", 3, "01".repeat(16)),
            SmallStateItem.Versioned(bookClub, "mute", "1800000000", 1, "02".repeat(16)),
            SmallStateItem.Versioned(family, "archive", "true", 2, "03".repeat(16)),
            SmallStateItem.Versioned(family, "mute", "true", 5, "04".repeat(16)),
            SmallStateItem.Versioned(successor, "pin", "false", 1, "05".repeat(16)),
            SmallStateItem.Read(bookClub, 1, 1_699_990_011, "cc".repeat(32)),
        )

    private suspend fun case(
        name: String,
        words: List<String>,
        passes: List<Pair<Long, List<Pair<HexKey, List<HistoryEvent>>>>>,
        items: List<SmallStateItem>,
        members: Set<HexKey>,
    ): JsonObject {
        val key = RecoveryKeys.derive(words)!!.publicKey
        val roster = DeviceRosterV1("44".repeat(32), listOf(DeviceEntryV1(slot, linkedAt = 1)), account = AccountEntryV1(slot, key.encoded.toHexKey()))
        val host = BackupVectors.Host(slot, roster, members = emptySet(), items = items, links = listOf(link))
        val blossom = BackupVectors.Blossom()
        val relays = BackupVectors.Relays()
        val writer = MarmotBackups(host, blossom, relays)
        for ((at, chats) in passes) {
            host.chats = chats
            assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(at))
        }
        val address = BackupKeys.pointerAddress(key)
        val content = relays.events.getValue(address).first
        val case =
            buildJsonObject {
                put("name", name)
                put("words", words.joinToString(" "))
                put("recovery_public_key", key.encoded.toHexKey())
                put(
                    "pointer_event",
                    buildJsonObject {
                        put("kind", 30078)
                        put(
                            "tags",
                            buildJsonArray {
                                add(
                                    buildJsonArray {
                                        add(JsonPrimitive("d"))
                                        add(JsonPrimitive(address))
                                    },
                                )
                            },
                        )
                        put("content", content)
                    },
                )
                put("blobs", JsonObject(blossom.blobs.mapValues { JsonPrimitive(Base64.encode(it.value)) }))
                put("reader_members", JsonArray(members.sorted().map { JsonPrimitive(it) }))
            }
        // What the writer wrote, as marmot-kmp reads it: MDK must read the same.
        return JsonObject(case + ("expected" to BackupVectors.read(case, NOW)))
    }

    @Test
    fun write() =
        runTest {
            val out = System.getProperty("marmot.backupVectorsOut") ?: return@runTest
            val liked = event("bb", 1_700_050_000, 9, "family news")
            val older =
                listOf(
                    bookClub to
                        listOf(
                            HistoryEvent(event("aa", 1_699_990_010, 9, "first in the book club"), 1),
                            HistoryEvent(event("bb", 1_699_990_011, 9, "second"), 1),
                        ),
                )
            val newer =
                listOf(
                    bookClub to listOf(HistoryEvent(event("bb", 1_700_070_000, 9, "the newer book club"), 3)),
                    family to
                        listOf(
                            HistoryEvent(liked, 3, retention = 86_400L * 30),
                            HistoryEvent(event("aa", 1_700_050_001, 7, "+", arrayOf(arrayOf("e", liked.id))), 3, retention = 86_400L * 30),
                            HistoryEvent(event("aa", 1_700_050_002, 4891, "", arrayOf(arrayOf("e", liked.id))), 3, grant = true),
                            // Expired by the restore: its blob holds an event that never expires, so it is fetched.
                            HistoryEvent(event("aa", 1_700_050_003, 9, "gone in a minute"), 3, retention = 60),
                        ),
                    predecessor to
                        listOf(
                            HistoryEvent(event("aa", 1_700_040_000, 9, "before the reinit"), 2),
                            HistoryEvent(event("bb", 1_700_040_001, 9, "still before"), 4),
                        ),
                    successor to listOf(HistoryEvent(event("bb", 1_700_060_000, 9, "after the reinit"), 0)),
                )
            val expiring = listOf(family to listOf(HistoryEvent(event("bb", 1_699_999_000, 9, "under v1 words, briefly"), 0, retention = 120)))
            val v2 = case("v2-two-backups-with-reinit", RecoveryKeys.generateWords(), listOf(1_700_000_000L to older, 1_700_086_400L to newer), items, setOf(bookClub, successor))
            val v1Words = Bip39Mnemonics.toMnemonics(ByteArray(16) { (0x0f + it * 9).toByte() })
            val v1 = case("v1-one-backup", v1Words, listOf(1_700_000_000L to (older + expiring)), emptyList(), setOf(bookClub, family))
            val vectors =
                buildJsonObject {
                    put("generator", "marmot-kmp OursBackupVectorWriter")
                    put("now", NOW)
                    put("cases", JsonArray(listOf(v2, v1)))
                }
            File(out).apply { parentFile?.mkdirs() }.writeText(vectors.toString())
        }

    companion object {
        /** The time `backup_vectors.rs` reads at. */
        const val NOW = 1_700_100_000L
    }
}
