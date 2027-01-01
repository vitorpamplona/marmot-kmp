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

import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip01Core.signers.eventTemplate
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** `account-sync.md` "Backup archives" and "Backup pointer": the codecs, what they refuse, and retention. */
class BackupArchiveTest {
    private val words = RecoveryKeys.wordsOf("abandon ".repeat(23) + "art")
    private val pair = assertNotNull(RecoveryKeys.derive(words))
    private val key = pair.publicKey
    private val server = "https://blossom.example"
    private val chat = "c0".repeat(16)

    private fun position(at: Long) = HistoryPosition(1, at, "ab".repeat(32))

    private fun locator(b: Int) = BlobLocator(b.toString(16).padStart(2, '0').repeat(32), 100, server)

    private fun events(n: Int): List<HistoryEvent> {
        val signer = NostrSignerInternal(KeyPair())
        return (0 until n).map { i ->
            HistoryEvent(RumorAssembler.assembleRumor<Event>(signer.pubKey, eventTemplate<Event>(kind = 9, description = "message $i", createdAt = 1_000L + i) {}), epoch = 1)
        }
    }

    @Test
    fun aHeadIsWrittenCompactAndOpensOnlyWithItsWords() {
        val index = BackupIndex(1_700_000_000, "11".repeat(32), locator(3), listOf(IndexChat(chat, listOf(IndexBlob(position(1), position(2), null, locator(4))))))
        val id = ByteArray(16) { 2 }
        val archiveKey = ByteArray(32) { 1 }
        val head = assertNotNull(BackupHead.seal(id, archiveKey, key, index))
        val bytes = head.encode().decodeToString()
        assertTrue(bytes.startsWith("""{"v":2,"id":"${"02".repeat(16)}","key":""""), bytes.take(80))
        val decoded = assertNotNull(BackupHead.decode(head.encode()))
        assertEquals(index, decoded.openIndex(key))
        assertContentEquals(archiveKey, decoded.openArchiveKey(pair))
        val other = assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords()))
        assertNull(decoded.openArchiveKey(other))
        assertNull(decoded.openIndex(other.publicKey))
        // An index taken from another backup leaves the archive key sealed.
        val moved = BackupHead(head.version, head.id, head.sealedKey, assertNotNull(BackupHead.seal(id, archiveKey, key, index.copy(writtenAt = 1))).encryptedIndex)
        assertNull(moved.openArchiveKey(pair))
        assertEquals(
            """{"v":1,"written_at":1700000000,"writer":"${"11".repeat(32)}","small_state":{"sha256":"${"03".repeat(32)}","size":100,"server":"$server"},"chats":[{"chat":"$chat","blobs":[{"from":{"epoch":1,"at":1,"id":"${"ab".repeat(32)}"},"to":{"epoch":1,"at":2,"id":"${"ab".repeat(32)}"},"sha256":"${"04".repeat(32)}","size":100,"server":"$server"}]}]}""",
            index.encode(),
        )
    }

    @Test
    fun aHeadOrIndexThatBreaksTheEncodingIsRefused() {
        val head = assertNotNull(BackupHead.seal(ByteArray(16), ByteArray(32), key, BackupIndex(1, "11".repeat(32), null, emptyList())))
        val text = head.encode().decodeToString()
        assertNull(BackupHead.decode(text.replace("\"v\":2", "\"v\":3").encodeToByteArray()))
        assertNull(BackupHead.decode(text.replace("}", ",\"x\":1}").encodeToByteArray()))
        assertNull(BackupHead.decode(text.replace("\"v\":2", "\"v\":2,\"v\":2").encodeToByteArray()))
        assertNotNull(BackupHead.decode(text.replace(",", " , ").encodeToByteArray()))
        val good = BackupIndex(1, "11".repeat(32), null, listOf(IndexChat(chat, listOf(IndexBlob(position(1), position(2), 5, locator(4)))))).encode()
        assertNotNull(BackupIndex.decode(good))
        assertNull(BackupIndex.decode(good.replace("\"v\":1", "\"v\":2")))
        assertNull(BackupIndex.decode(good.replace("\"expires\":5", "\"expires\":5.0")))
        assertNull(BackupIndex.decode(good.replace("\"size\":100", "\"size\":0")))
        assertNull(BackupIndex.decode(good.replace("\"at\":2", "\"at\":0")))
        assertNull(BackupIndex.decode(good.replace("\"chats\":[", "\"chats\":[{\"chat\":\"$chat\",\"blobs\":[]},")))
        assertNull(BackupIndex.decode(good.replace("https://", "ftp://")))
        assertNull(BackupIndex.decode(good.replace("\"writer\"", "\"extra\":1,\"writer\"")))
    }

    @Test
    fun aBlobOpensOnlyAsTheBlobItsIndexEntryNames() {
        val keys = BackupKeys(RecoveryKeyVersion.V2, ByteArray(32) { 7 })
        val built = HistoryBundles.splitBundles(chat, events(3), HistoryBundles.MAX_BYTES).single()
        val sealed = BackupArchives.sealBundle(keys, 1, built.plaintext)
        val blob = IndexBlob(built.from, built.to, IndexBlob.expiresOf(built.events), BlobLocator.of(sealed, server))
        val indexChat = IndexChat(chat, listOf(blob))
        assertEquals(3, BackupArchives.openBundle(keys, 1, indexChat, blob, sealed, 2_000)?.events?.size)
        assertNull(BackupArchives.openBundle(keys, 0, indexChat, blob, sealed, 2_000))
        assertNull(BackupArchives.openBundle(keys, 1, IndexChat("d0".repeat(16), listOf(blob)), blob, sealed, 2_000))
        assertNull(BackupArchives.openBundle(keys, 1, indexChat, blob.copy(from = position(0)), sealed, 2_000))
        assertNull(BackupArchives.openBundle(BackupKeys(RecoveryKeyVersion.V2, ByteArray(32) { 8 }), 1, indexChat, blob, sealed, 2_000))
        assertNull(blob.expires)
    }

    @Test
    fun theSmallStateBlobHoldsOnlyReadPinMuteAndArchive() {
        val keys = BackupKeys(RecoveryKeyVersion.V1, ByteArray(32) { 7 })
        val items = listOf(SmallStateItem.Read(chat, 1, 2, "ab".repeat(32)), SmallStateItem.Invite(chat, "cd".repeat(32), true, 1), SmallStateItem.Versioned(chat, "pin", "true", 3, "ef".repeat(16)))
        val sealed = assertNotNull(BackupArchives.sealSmallState(keys, items))
        val plain = assertNotNull(BackupArchives.openSmallState(keys, BlobLocator.of(sealed, server), sealed))
        assertEquals("""{"v":1,"items":[${items[0].toJson()},${items[2].toJson()}]}""", plain)
        assertNull(BackupArchives.sealSmallState(keys, listOf(items[1])))
    }

    @Test
    fun aPointerOpensToItselfAndRefusesWhatBreaksIt() {
        val entries = (0 until 16).map { PointerEntry(it.toString(16).padStart(32, '0'), 1_000L - it, locator(it)) }
        val pointer = BackupPointer.ordered(RecoveryKeyVersion.V2, entries.shuffled())
        assertEquals(entries, pointer.backups)
        val content = assertNotNull(pointer.seal(key, ByteArray(32) { 3 }))
        assertTrue(content.length <= BackupArchives.MAX_POINTER_CONTENT_BYTES)
        assertEquals(pointer, BackupPointer.open(content, key))
        assertNull(BackupPointer.open(content, assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords())).publicKey))
        assertNull(BackupPointer(RecoveryKeyVersion.V2, entries + entries.first().copy(id = "ff".repeat(16))).seal(key))
        val reversed = BackupPointer(RecoveryKeyVersion.V2, entries.reversed()).seal(key)!!
        assertNull(BackupPointer.open(reversed, key))
        val twice = BackupPointer(RecoveryKeyVersion.V2, listOf(entries[0], entries[0])).seal(key)!!
        assertNull(BackupPointer.open(twice, key))
        assertEquals("""{"v":2,"backups":[{"id":"${"0".repeat(32)}","written_at":1000,"head":{"sha256":"${"00".repeat(32)}","size":100,"server":"$server"}}]}""", BackupPointer(RecoveryKeyVersion.V2, entries.take(1)).encode())
    }

    @Test
    fun retentionKeepsTheNewestTwoAndEachLastHolderOfAStretch() {
        fun listed(
            id: Int,
            at: Long,
            from: Long?,
        ) = ListedBackup(
            PointerEntry(id.toString(16).padStart(32, '0'), at, locator(id)),
            from?.let { BackupIndex(at, "11".repeat(32), null, listOf(IndexChat(chat, listOf(IndexBlob(position(it), position(it + 1), null, locator(100 + id)))))) },
        )
        // 4 holds the earliest stretch; 3 holds nothing earlier than the newer ones; 5 was not read.
        val (kept, dropped) = BackupArchives.retain(listOf(listed(1, 50, 10), listed(2, 40, 10), listed(3, 30, 10), listed(4, 20, 1), listed(5, 10, null)), now = 100)
        assertEquals(listOf(1, 2, 4, 5), kept.map { it.entry.id.toInt(16) })
        assertEquals(listOf(3), dropped.map { it.entry.id.toInt(16) })
        assertEquals(listOf(locator(3), locator(103)), dropped.single().locators())
    }

    @Test
    fun theLedgerRoundTripsAndKeepsItsLayout() {
        val ledger =
            BackupLedger(
                keptRecoveryKey = ByteArray(32) { 5 },
                pending = BackupLedger.Pending(ByteArray(32) { 6 }, "07".repeat(16), 8, locator(9), listOf(locator(10))),
                condemned = listOf(BackupLedger.Condemned("0b".repeat(32), locator(12), 13, 14, 15)),
                writerSeen = BackupLedger.WriterSeen("10".repeat(32), "11".repeat(32), 18),
                lastPointerFetch = 19,
            )
        assertEquals(ledger, BackupLedger.decode(ledger.encode()))
        // Version 1, frozen: a later version adds fields, these bytes keep decoding.
        val frozenV1 =
            (
                "010120050505050505050505050505050505050505050505050505050505050505050501200606060606060606060606060606060606060606060606" +
                    "060606060606060606070707070707070707070707070707070000000000000008010909090909090909090909090909090909090909090909090909" +
                    "09090909090900000000000000641768747470733a2f2f626c6f73736f6d2e6578616d706c6540400a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a" +
                    "0a0a0a0a0a0a0a0a0a0a0a0a00000000000000641768747470733a2f2f626c6f73736f6d2e6578616d706c6540740b0b0b0b0b0b0b0b0b0b0b0b0b0b" +
                    "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c00000000000000641768" +
                    "747470733a2f2f626c6f73736f6d2e6578616d706c65000000000000000d000000000000000e0000000f011010101010101010101010101010101010" +
                    "101010101010101010101010101010111111111111111111111111111111111111111111111111111111111111111100000000000000120000000000" +
                    "000013"
            )
        assertEquals(ledger, BackupLedger.decode(frozenV1.hexToByteArray()))
        assertNull(
            BackupLedger
                .decode(frozenV1.hexToByteArray())
                .condemned
                .single()
                .backupId,
        )
        assertEquals(BackupLedger(), BackupLedger.decode(("01" + "00".repeat(12)).hexToByteArray()))
        // Version 2, frozen: each condemned blob names its backup.
        val named = ledger.copy(condemned = ledger.condemned.map { it.copy(backupId = "16".repeat(16)) })
        val frozenV2 =
            (
                "020120050505050505050505050505050505050505050505050505050505050505050501200606060606060606060606060606060606060606060606" +
                    "060606060606060606070707070707070707070707070707070000000000000008010909090909090909090909090909090909090909090909090909" +
                    "09090909090900000000000000641768747470733a2f2f626c6f73736f6d2e6578616d706c6540400a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a" +
                    "0a0a0a0a0a0a0a0a0a0a0a0a00000000000000641768747470733a2f2f626c6f73736f6d2e6578616d706c6540850b0b0b0b0b0b0b0b0b0b0b0b0b0b" +
                    "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c00000000000000641768" +
                    "747470733a2f2f626c6f73736f6d2e6578616d706c65000000000000000d000000000000000e0000000f011616161616161616161616161616161601" +
                    "101010101010101010101010101010101010101010101010101010101010101011111111111111111111111111111111111111111111111111111111" +
                    "1111111100000000000000120000000000000013"
            )
        assertEquals(frozenV2, named.encode().toHexKey())
        assertEquals(named, BackupLedger.decode(frozenV2.hexToByteArray()))
        assertEquals(ledger, BackupLedger.decode(ledger.encode()))
        assertEquals(BackupLedger(), BackupLedger.decode(BackupLedger().encode()))
        assertEquals("02" + "00".repeat(12), BackupLedger().encode().toHexKey())
    }

    @Test
    fun anIndexWithLineageIsV2AndItsLinksMustFormChains() {
        val old = "a1".repeat(16)
        val link = ReInitLink(old, chat, 4, 0x0020)
        val blobs = listOf(IndexChat(old, listOf(IndexBlob(position(1), position(2), null, locator(4)))), IndexChat(chat, listOf(IndexBlob(position(3), position(4), null, locator(5)))))
        val v2 = BackupIndex(1, "11".repeat(32), null, blobs, listOf(link)).encode()
        assertTrue(v2.startsWith("{\"v\":2,"))
        assertTrue(v2.endsWith(",\"lineage\":[{\"predecessor\":\"$old\",\"successor\":\"$chat\",\"old_epoch\":4,\"ciphersuite\":32}]}"))
        assertEquals(listOf(link), BackupIndex.decode(v2)?.lineage)
        // A v1 index carries no lineage, a v2 one always does.
        assertNull(BackupIndex.decode(v2.replace("\"v\":2", "\"v\":1")))
        val v1 = BackupIndex(1, "11".repeat(32), null, blobs).encode()
        assertTrue(v1.startsWith("{\"v\":1,") && "lineage" !in v1)
        assertNull(BackupIndex.decode(v1.replace("\"v\":1", "\"v\":2")))
        assertNull(BackupIndex.decode(v2.substringBefore(",\"lineage\"") + ",\"lineage\":[]}"))
        // No group replaced twice, none replacing two, no cycle, no link from a chat to itself.
        val other = "b2".repeat(16)
        assertTrue(ReInitLink.formChains(listOf(link, ReInitLink(chat, other, 7, 1))))
        assertTrue(!ReInitLink.formChains(listOf(link, ReInitLink(old, other, 4, 1))))
        assertTrue(!ReInitLink.formChains(listOf(link, ReInitLink(other, chat, 4, 1))))
        assertTrue(!ReInitLink.formChains(listOf(link, ReInitLink(chat, old, 9, 1))))
        assertTrue(!ReInitLink.formChains(listOf(ReInitLink(chat, chat, 1, 1))))
        assertNull(BackupIndex.decode(v2.replace("\"successor\":\"$chat\"", "\"successor\":\"$old\"")))
        assertNull(BackupIndex.decode(v2.replace("\"ciphersuite\":32", "\"ciphersuite\":65536")))
        assertNull(BackupIndex.decode(v2.replace("\"ciphersuite\":32", "\"ciphersuite\":32,\"x\":1")))
    }

    @Test
    fun aBackupNamesItsBlossomServerAsMdkChecksIt() {
        // MDK refuses a locator whose server is not in WHATWG form, and a pointer with one whole.
        assertEquals("https://blossom.example/", BackupArchives.normalizeServer("https://blossom.example"))
        assertEquals("https://blossom.example/", BackupArchives.normalizeServer("https://blossom.example/"))
        assertEquals("https://cdn.example/media", BackupArchives.normalizeServer("HTTPS://CDN.Example:443/media"))
        assertEquals("http://127.0.0.1:3000/", BackupArchives.normalizeServer("http://127.0.0.1:3000"))
        assertNull(BackupArchives.normalizeServer("ftp://blossom.example"))
        assertNull(BackupArchives.normalizeServer("https://user@blossom.example"))
        assertNull(BackupArchives.normalizeServer("https://blossom.example/?a=1"))
        assertEquals("https://blossom.example/" + "ab".repeat(32), BlobLocator("ab".repeat(32), 1, "https://blossom.example/").url())
    }
}
