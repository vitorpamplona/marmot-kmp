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

import com.vitorpamplona.marmot.TestResourceLoader
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Backups across MDK 0.24.0 and marmot-kmp, from `marmot/tools/mdk-vector-gen/backup`:
 *
 * - THEIRS → US: backups MDK wrote (v2 words with two backups, the newer a `v: 2` index whose
 *   `lineage` carries a `ReInit`; v1 words with one) read and restored by marmot-kmp, which must
 *   reach MDK's reading byte for byte and import what MDK's restore imports.
 * - OURS → THEM: backups marmot-kmp's writer wrote, with what MDK made of them.
 */
class MdkBackupVectorsTest {
    private fun load(name: String) = Json.parseToJsonElement(TestResourceLoader().loadString("marmot/backups/$name")).jsonObject

    private fun assertSameReading(
        expected: JsonObject,
        actual: JsonObject,
        name: String,
    ) {
        assertEquals(expected["pointer"], actual["pointer"], "$name: the pointer")
        val expectedBackups = expected["backups"]!!.jsonArray
        val actualBackups = actual["backups"]!!.jsonArray
        assertEquals(expectedBackups.size, actualBackups.size, "$name: backups listed")
        expectedBackups.zip(actualBackups).forEach { (e, a) ->
            val id = e.jsonObject["id"]!!.jsonPrimitive.content
            for (member in listOf("id", "written_at", "head", "index", "small_state")) {
                assertEquals(e.jsonObject[member], a.jsonObject[member], "$name: backup $id's $member")
            }
            val eb = e.jsonObject["bundles"]!!.jsonArray
            val ab = a.jsonObject["bundles"]!!.jsonArray
            assertEquals(eb.size, ab.size, "$name: backup $id's blobs")
            eb.zip(ab).forEach { (x, y) -> assertEquals(x, y, "$name: backup $id's blob ${x.jsonObject["number"]}") }
        }
        assertEquals(BackupVectors.comparable(expected["restore"]!!), BackupVectors.comparable(actual["restore"]!!), "$name: what the restore imports")
    }

    @Test
    fun marmotKmpReadsAndRestoresMdkBackupsAsMdkDoes() =
        runTest {
            val vectors = load("mdk-0.24.0-backups.json")
            val now = vectors["now"]!!.jsonPrimitive.long
            val cases = vectors["cases"]!!.jsonArray.map { it.jsonObject }
            assertEquals(2, cases.size)
            for (case in cases) {
                val name = case["name"]!!.jsonPrimitive.content
                assertSameReading(case["expected"]!!.jsonObject, BackupVectors.read(case, now), name)
            }
        }

    @Test
    fun theVectorsCoverLineageExpiryAndBothKeyVersions() {
        val cases = load("mdk-0.24.0-backups.json")["cases"]!!.jsonArray.map { it.jsonObject }
        val words = cases.map { RecoveryKeys.wordsOf(it["words"]!!.jsonPrimitive.content).size }
        assertEquals(listOf(24, 12), words)
        val restore = cases[0]["expected"]!!.jsonObject["restore"]!!.jsonArray
        // Through the ReInit: the predecessor's history goes into the successor the reader holds.
        assertTrue(restore.any { it.jsonObject["from_chat"] != it.jsonObject["into_chat"] && it.jsonObject["lineage"]!!.jsonArray.size == 1 })
        // The expired book-club blob and the chat the reader is not in are not imported.
        val indexes = cases[0]["expected"]!!.jsonObject["backups"]!!.jsonArray.map { BackupIndex.decode(it.jsonObject["index"]!!.jsonPrimitive.content)!! }
        assertTrue(indexes.any { it.lineage.isNotEmpty() } && indexes.any { it.lineage.isEmpty() })
        assertEquals(indexes.sumOf { it.numbered().size } - 2, restore.size)
    }

    @Test
    fun aRestoreLeavesTheSmallStateBlobUnread() =
        runTest {
            // MDK 0.24.0 keeps the optional small-state archive unused (`backup_restore.rs`), and its
            // restore test checks the reader's small state is what it was: so does marmot-kmp.
            val vectors = load("mdk-0.24.0-backups.json")
            val case = vectors["cases"]!!.jsonArray[0].jsonObject
            val smallStateBlobs =
                case["expected"]!!
                    .jsonObject["backups"]!!
                    .jsonArray
                    .mapNotNull { BackupIndex.decode(it.jsonObject["index"]!!.jsonPrimitive.content)?.smallState?.sha256 }
            assertEquals(2, smallStateBlobs.size)
            val blossom = BackupVectors.Blossom(BackupVectors.blobsOf(case))
            val relays = BackupVectors.Relays()
            val pointer = case["pointer_event"]!!.jsonObject
            relays.events[
                pointer["tags"]!!
                    .jsonArray[0]
                    .jsonArray[1]
                    .jsonPrimitive.content,
            ] = pointer["content"]!!.jsonPrimitive.content to 1L
            val members = case["reader_members"]!!.jsonArray.map { it.jsonPrimitive.content }.toSet()
            val host = BackupVectors.Host("09".repeat(32), members = members, items = listOf(SmallStateItem.Versioned(members.first(), "pin", "false", 9, "ab".repeat(16))))
            val outcome = MarmotBackups(host, blossom, relays).restore(RecoveryKeys.wordsOf(case["words"]!!.jsonPrimitive.content), vectors["now"]!!.jsonPrimitive.long)
            assertTrue(outcome is BackupRestoreOutcome.Restored)
            assertTrue(blossom.fetched.none { it in smallStateBlobs }, "the restore fetched a small-state blob")
            assertEquals(listOf(SmallStateItem.Versioned(members.first(), "pin", "false", 9, "ab".repeat(16))), host.smallStateItems())
        }

    @Test
    fun mdkReadsMarmotKmpBackupsAsMarmotKmpDoes() =
        runTest {
            val ours = load("ours-backup.json")
            val theirs = load("ours-read-by-mdk-0.24.0.json")
            val now = ours["now"]!!.jsonPrimitive.long
            assertEquals(now, theirs["now"]!!.jsonPrimitive.long)
            val cases = ours["cases"]!!.jsonArray.map { it.jsonObject }
            val read = theirs["cases"]!!.jsonArray.map { it.jsonObject }
            assertEquals(cases.map { it["name"] }, read.map { it["name"] })
            for ((case, mdk) in cases.zip(read)) {
                val name = case["name"]!!.jsonPrimitive.content
                assertEquals("true", mdk["address_matches"]!!.jsonPrimitive.content, "$name: MDK derives the pointer's d tag")
                // What we wrote reads back as we recorded it, and MDK reads the same.
                assertSameReading(case["expected"]!!.jsonObject, BackupVectors.read(case, now), "$name (marmot-kmp)")
                assertSameReading(case["expected"]!!.jsonObject, mdk["read"]!!.jsonObject, "$name (MDK)")
            }
        }
}
