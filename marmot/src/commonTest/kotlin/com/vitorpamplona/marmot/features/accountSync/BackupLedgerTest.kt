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

import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class BackupLedgerTest {
    private val head = BlobLocator("11".repeat(32), 42, "https://blossom.example/")
    private val blob = BlobLocator("22".repeat(32), 7, "https://cdn.example/")

    private fun ledger(backupId: HexKey?) =
        BackupLedger(
            keptRecoveryKey = ByteArray(33) { 3 },
            pending = BackupLedger.Pending(ByteArray(33) { 4 }, "55".repeat(16), 1_000, head, listOf(blob)),
            condemned = listOf(BackupLedger.Condemned("66".repeat(32), blob, 900, 4_500, 2, backupId)),
            writerSeen = BackupLedger.WriterSeen("77".repeat(32), "88".repeat(32), 800),
            lastPointerFetch = 1_234,
        )

    @Test
    fun aLedgerRoundTripsWithTheBackupEachCondemnedBlobBelongsTo() {
        val l = ledger("99".repeat(16))
        assertEquals(l, BackupLedger.decode(l.encode()))
        assertEquals(ledger(null), BackupLedger.decode(ledger(null).encode()))
        assertEquals(BackupLedger.VERSION, l.encode()[0].toInt())
    }

    @Test
    fun aLedgerOfAnUnknownVersionOrWithTrailingBytesDoesNotRead() {
        assertFailsWith<IllegalArgumentException> { BackupLedger.decode(byteArrayOf(9)) }
        assertFailsWith<IllegalArgumentException> { BackupLedger.decode(ledger(null).encode() + byteArrayOf(0)) }
    }

    private class BrokenStore : BackupLedgerStore {
        var saved: BackupLedger? = null

        override suspend fun load(): BackupLedger? = saved ?: BackupLedger.decode("ff00".hexToByteArray())

        override suspend fun save(ledger: BackupLedger) {
            saved = ledger
        }
    }

    /** A ledger that does not read is started over, not a reason to stop backing up for good. */
    @Test
    fun aCorruptLedgerStartsOver() =
        runTest {
            val store = BrokenStore()
            val backups = MarmotBackups(NoHost, NoBlobs, NoPointers, store)
            assertEquals(BackupWriteOutcome.Off, backups.writeIfDue(1))
            assertNull(backups.takeoverEntry(1))
            backups.keepRecoveryKey(null)
            assertEquals(BackupLedger(), store.saved)
        }

    private object NoHost : BackupHost {
        override suspend fun ownSlot(): HexKey = "01".repeat(32)

        override suspend fun roster() = null

        override suspend fun backupChats(now: Long): List<Pair<HexKey, List<HistoryEvent>>> = emptyList()

        override suspend fun smallStateItems(): List<SmallStateItem> = emptyList()

        override suspend fun belongsTo(chat: HexKey) = false

        override suspend fun importBundle(
            chat: HexKey,
            bundle: HistoryBundles.Parsed,
        ) = false
    }

    private object NoBlobs : BackupBlobs {
        override suspend fun upload(bytes: ByteArray): String? = null

        override suspend fun fetch(
            url: String,
            maxBytes: Long,
        ): ByteArray? = null

        override suspend fun delete(
            server: String,
            sha256: HexKey,
        ) = false
    }

    private object NoPointers : BackupPointerTransport {
        override suspend fun fetch(address: HexKey): PointerFetch = PointerFetch.Incomplete

        override suspend fun publish(
            address: HexKey,
            content: String,
            createdAt: Long,
        ) = false
    }
}
