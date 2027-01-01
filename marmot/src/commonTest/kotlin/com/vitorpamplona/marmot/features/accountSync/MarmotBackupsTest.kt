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
import com.vitorpamplona.marmot.appComponents.AccountEntryV1
import com.vitorpamplona.marmot.appComponents.DeviceEntryV1
import com.vitorpamplona.marmot.appComponents.DeviceRosterV1
import com.vitorpamplona.marmot.appComponents.DeviceStatusV1
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip01Core.signers.eventTemplate
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** `account-sync.md` "Writing backups" and "Restoring history from backups", end to end over in-memory Blossom and relays. */
class MarmotBackupsTest {
    private class FakeBlossom : BackupBlobs {
        val blobs = LinkedHashMap<String, ByteArray>()
        var failUploads = false
        val deleted = ArrayList<String>()
        val unreachable = HashSet<String>()
        val fetches = ArrayList<String>()

        override suspend fun upload(bytes: ByteArray): String? {
            if (failUploads) return null
            blobs["https://blossom.example/" + sha256(bytes).toHexKey()] = bytes
            return "https://blossom.example"
        }

        override suspend fun fetch(
            url: String,
            maxBytes: Long,
        ): ByteArray? {
            fetches.add(url)
            if (url.substringAfterLast('/') in unreachable) return null
            return blobs[url]?.takeIf { it.size <= maxBytes }
        }

        override suspend fun delete(
            server: String,
            sha256: HexKey,
        ): Boolean {
            deleted.add(sha256)
            blobs.remove("$server/$sha256")
            return true
        }
    }

    private class FakeRelays : BackupPointerTransport {
        val events = HashMap<String, Pair<String, Long>>()
        var incomplete = false
        var partial = false
        var reject = false
        var published = 0

        override suspend fun fetch(address: HexKey): PointerFetch = if (incomplete) PointerFetch.Incomplete else events[address].let { PointerFetch.Complete(it?.first, it?.second, everyRelay = !partial) }

        override suspend fun publish(
            address: HexKey,
            content: String,
            createdAt: Long,
        ): Boolean {
            if (reject) return false
            val held = events[address]
            assertTrue(held == null || createdAt > held.second, "a new pointer is dated after the one it replaces")
            events[address] = content to createdAt
            published++
            return true
        }
    }

    private class FakeHost(
        val slot: HexKey,
        var roster: DeviceRosterV1?,
        val chats: Map<HexKey, List<HistoryEvent>>,
        val member: Set<HexKey> = chats.keys,
        val smallState: Boolean = true,
    ) : BackupHost {
        val imported = HashMap<HexKey, MutableSet<HexKey>>()
        var streamed = false

        override suspend fun ownSlot() = slot

        override suspend fun roster() = roster

        override suspend fun backupChats(now: Long): List<Pair<HexKey, List<HistoryEvent>>> {
            if (streamed) error("a streaming host is read one chat at a time")
            return chats.toList()
        }

        override suspend fun forEachBackupChat(
            now: Long,
            each: suspend (chat: HexKey, history: List<HistoryEvent>) -> Boolean,
        ) {
            if (!streamed) return super.forEachBackupChat(now, each)
            for ((chat, history) in chats) if (!each(chat, history)) return
        }

        override suspend fun smallStateItems() = if (smallState && chats.isNotEmpty()) listOf<SmallStateItem>(SmallStateItem.Versioned(chats.keys.first(), "pin", "true", 1, "aa".repeat(16))) else emptyList()

        override suspend fun belongsTo(chat: HexKey) = chat in member

        override suspend fun importBundle(
            chat: HexKey,
            bundle: HistoryBundles.Parsed,
        ): Boolean {
            if (chat !in member) return false
            imported.getOrPut(chat) { HashSet() }.addAll(bundle.events.map { it.event.id })
            return true
        }
    }

    private val chatA = "a0".repeat(16)
    private val chatB = "b0".repeat(16)
    private val slotA = "01".repeat(32)
    private val slotB = "02".repeat(32)

    private fun history(n: Int): List<HistoryEvent> {
        val signer = NostrSignerInternal(KeyPair())
        return (0 until n).map { i -> HistoryEvent(RumorAssembler.assembleRumor<Event>(signer.pubKey, eventTemplate<Event>(kind = 9, description = "hello $i", createdAt = 1_000L + i) {}), epoch = 2) }
    }

    private fun roster(entry: AccountEntryV1) = DeviceRosterV1("33".repeat(32), listOf(DeviceEntryV1(slotA, linkedAt = 1), DeviceEntryV1(slotB, linkedAt = 2)), account = entry)

    @Test
    fun aBackupRestoresWithItsWordsIntoTheChatsTheDeviceBelongsTo() =
        runTest {
            val words = RecoveryKeys.generateWords()
            val key = assertNotNull(RecoveryKeys.derive(words)).publicKey
            val blossom = FakeBlossom()
            val relays = FakeRelays()
            val a = history(5)
            val b = history(3)
            val writerHost = FakeHost(slotA, roster(AccountEntryV1()), mapOf(chatA to a, chatB to b))
            val writer = MarmotBackups(writerHost, blossom, relays)
            assertIs<BackupWriteOutcome.Off>(writer.writeIfDue(10_000))

            // Turning backups on: the entry names this device as writer.
            val enabled = writer.entryEnabling(AccountEntryV1(), key)
            assertEquals(AccountEntryV1(slotA, key.encoded.toHexKey()), enabled)
            writerHost.roster = roster(enabled)

            val written = assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000))
            assertEquals(2, written.chats)
            // Two bundle blobs, the small state and the head.
            assertEquals(4, blossom.blobs.size)
            assertIs<BackupWriteOutcome.NotDue>(writer.writeIfDue(10_100))
            assertEquals(10_000, writer.state().lastBackupAt)

            // A sibling of the account that is in chat A only.
            val restorer = FakeHost(slotB, roster(enabled), mapOf(chatA to emptyList(), chatB to emptyList()), member = setOf(chatA))
            val restore = MarmotBackups(restorer, blossom, relays)
            val outcome = assertIs<BackupRestoreOutcome.Restored>(restore.restore(words, 10_200))
            assertEquals(1, outcome.backups)
            assertEquals(1, outcome.chatsRestored)
            assertEquals(1, outcome.chatsSkipped)
            assertTrue(outcome.complete)
            assertEquals<Set<HexKey>?>(a.map { it.event.id }.toSet(), restorer.imported[chatA])
            assertNull(restorer.imported[chatB])

            assertIs<BackupRestoreOutcome.NoBackup>(restore.restore(RecoveryKeys.generateWords(), 10_200))
            assertIs<BackupRestoreOutcome.InvalidWords>(restore.restore(listOf("abandon"), 10_200))
            relays.incomplete = true
            assertIs<BackupRestoreOutcome.PointerUnavailable>(restore.restore(words, 10_200))
            assertIs<BackupWriteOutcome.PointerUnavailable>(writer.writeIfDue(200_000))
        }

    @Test
    fun onlyTheWriterWritesAndRetentionDeletesWhatItDrops() =
        runTest {
            val words = RecoveryKeys.generateWords()
            val key = assertNotNull(RecoveryKeys.derive(words)).publicKey
            val blossom = FakeBlossom()
            val relays = FakeRelays()
            val entry = AccountEntryV1(slotA, key.encoded.toHexKey())
            val other = MarmotBackups(FakeHost(slotB, roster(entry), mapOf(chatA to history(2))), blossom, relays)
            assertIs<BackupWriteOutcome.NotWriter>(other.writeIfDue(1))

            val writer = MarmotBackups(FakeHost(slotA, roster(entry), mapOf(chatA to history(2))), blossom, relays)
            val day = BackupArchives.BACKUP_INTERVAL_SECS
            for (i in 0 until 4) assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000 + i * day))
            val pointer =
                assertNotNull(
                    BackupPointer.open(
                        relays.events.values
                            .single()
                            .first,
                        key,
                    ),
                )
            // Every backup holds the same stretch: the newest two are kept, the rest dropped.
            assertEquals(2, pointer.backups.size)
            // The dropped ones' blobs go an hour after they were condemned, on a pass that fetched in full.
            assertTrue(blossom.deleted.isNotEmpty())
            val listedHeads = pointer.backups.map { it.head.sha256 }.toSet()
            assertTrue(blossom.deleted.none { it in listedHeads })
        }

    @Test
    fun aBackupNoRelayAcceptedIsPublishedAgainWithoutUploading() =
        runTest {
            val key = assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords())).publicKey
            val blossom = FakeBlossom()
            val relays = FakeRelays()
            val ledger = InMemoryBackupLedgerStore()
            val host = FakeHost(slotA, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), mapOf(chatA to history(2)))
            relays.reject = true
            val first = assertIs<BackupWriteOutcome.Unpublished>(MarmotBackups(host, blossom, relays, ledger).writeIfDue(100))
            val uploaded = blossom.blobs.size
            relays.reject = false
            // A restart: a new instance over the same ledger.
            val again = assertIs<BackupWriteOutcome.Written>(MarmotBackups(host, blossom, relays, ledger).writeIfDue(200))
            assertEquals(first.id, again.id)
            assertEquals(uploaded, blossom.blobs.size)
            assertNull(ledger.load()?.pending)
        }

    @Test
    fun aFailedUploadAbandonsTheBackupAndCondemnsWhatItUploaded() =
        runTest {
            val key = assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords())).publicKey
            val blossom = FakeBlossom()
            blossom.failUploads = true
            val ledger = InMemoryBackupLedgerStore()
            val host = FakeHost(slotA, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), mapOf(chatA to history(2)))
            assertIs<BackupWriteOutcome.UploadFailed>(MarmotBackups(host, blossom, FakeRelays(), ledger).writeIfDue(100))
            assertNull(ledger.load()?.pending)
        }

    @Test
    fun aDeviceTakesOverAtOnceWhenTheWriterIsGoneOrLeaving() =
        runTest {
            val key = assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords())).publicKey
            val gone = AccountEntryV1("09".repeat(32), key.encoded.toHexKey())
            val host = FakeHost(slotB, roster(gone), mapOf(chatA to history(1)))
            val backups = MarmotBackups(host, FakeBlossom(), FakeRelays())
            assertEquals(gone to AccountEntryV1(slotB, gone.recoveryPublicKey), backups.takeoverEntry(1))

            val leaving = AccountEntryV1(slotA, key.encoded.toHexKey())
            host.roster = DeviceRosterV1("33".repeat(32), listOf(DeviceEntryV1(slotA, linkedAt = 1, status = DeviceStatusV1.LEAVING), DeviceEntryV1(slotB, linkedAt = 2)), account = leaving)
            assertNotNull(backups.takeoverEntry(1))

            // A present writer: only after 7 quiet days since this device first saw it.
            host.roster = roster(leaving)
            assertNull(backups.takeoverEntry(1_000))
            assertNull(backups.takeoverEntry(1_000 + BackupArchives.TAKEOVER_AFTER_SECS - 1))
            // The pointer is fetched at most daily, so the next look is a day after the last.
            assertNull(backups.takeoverEntry(1_000 + BackupArchives.TAKEOVER_AFTER_SECS))
            assertEquals(AccountEntryV1(slotB, leaving.recoveryPublicKey), backups.takeoverEntry(1_000 + BackupArchives.TAKEOVER_AFTER_SECS + BackupArchives.BACKUP_INTERVAL_SECS)?.second)
        }

    @Test
    fun aDeviceWithNoDeviceGroupKeepsTheKeyAndWritesUnderIt() =
        runTest {
            val words = RecoveryKeys.generateWords()
            val key = assertNotNull(RecoveryKeys.derive(words)).publicKey
            val blossom = FakeBlossom()
            val relays = FakeRelays()
            val host = FakeHost(slotA, null, mapOf(chatA to history(3)))
            val backups = MarmotBackups(host, blossom, relays)
            assertTrue(!backups.state().enabled)
            backups.keepRecoveryKey(key)
            assertTrue(backups.state().isWriter && backups.state().keptLocally)
            assertIs<BackupWriteOutcome.Written>(backups.writeIfDue(5))
            val restored = assertIs<BackupRestoreOutcome.Restored>(MarmotBackups(FakeHost(slotB, null, mapOf(chatA to emptyList())), blossom, relays).restore(words, 6))
            assertEquals(1, restored.chatsRestored)
        }

    private fun pointerOf(
        relays: FakeRelays,
        key: RecoveryPublicKey,
    ) = assertNotNull(
        BackupPointer.open(
            relays.events.values
                .single()
                .first,
            key,
        ),
    )

    /**
     * A backup the pointer still lists keeps every blob, though its head did not fetch on the pass
     * that deletes: the condemned blobs are spared by backup id, not by what this pass could read.
     */
    @Test
    fun aListedBackupKeepsItsBlobsWhenItsHeadDoesNotFetch() =
        runTest {
            val key = assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords())).publicKey
            val blossom = FakeBlossom()
            val relays = FakeRelays()
            val host = FakeHost(slotA, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), mapOf(chatA to history(2)))
            val writer = MarmotBackups(host, blossom, relays)
            val day = BackupArchives.BACKUP_INTERVAL_SECS
            assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000))
            val first =
                blossom.blobs.keys
                    .map { it.substringAfterLast('/') }
                    .toSet()
            assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000 + day))

            // Day 2: retention drops the first backup, but no relay takes the new pointer.
            relays.reject = true
            assertIs<BackupWriteOutcome.Unpublished>(writer.writeIfDue(10_000 + 2 * day))
            relays.reject = false

            // Two hours on, the first backup's head does not fetch, so it is kept in the new pointer.
            blossom.unreachable.add(
                pointerOf(relays, key)
                    .backups
                    .last()
                    .head.sha256,
            )
            assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000 + 2 * day + 7_200))
            val listed = pointerOf(relays, key).backups.map { it.head.sha256 }
            assertTrue(listed.any { it in first }, "the first backup is still listed")
            assertTrue(blossom.deleted.none { it in first }, "no blob of a listed backup is deleted")
        }

    /** A pointer only some relays served is not rewritten: the writer publishes, condemns and deletes nothing. */
    @Test
    fun aPartialRelayViewWritesNothing() =
        runTest {
            val key = assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords())).publicKey
            val blossom = FakeBlossom()
            val relays = FakeRelays()
            val host = FakeHost(slotA, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), mapOf(chatA to history(2)))
            val writer = MarmotBackups(host, blossom, relays)
            assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000))
            relays.partial = true
            val before = blossom.blobs.size
            assertIs<BackupWriteOutcome.PointerUnavailable>(writer.writeIfDue(10_000 + BackupArchives.BACKUP_INTERVAL_SECS))
            assertEquals(1, relays.published)
            assertEquals(before, blossom.blobs.size)
            // The writer does not take a partial view as a quiet one either.
            val sibling = MarmotBackups(FakeHost(slotB, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), mapOf(chatA to history(1))), blossom, relays)
            relays.partial = false
            assertNull(sibling.takeoverEntry(10_000))
            relays.events.clear()
            relays.partial = true
            assertNull(sibling.takeoverEntry(10_000 + BackupArchives.TAKEOVER_AFTER_SECS + BackupArchives.BACKUP_INTERVAL_SECS))
        }

    /** An account with no chat history and no small state still lists a backup each day, as MDK does, so no device finds the writer quiet. */
    @Test
    fun anAccountWithNothingToBackUpStillPublishesItsBackup() =
        runTest {
            val key = assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords())).publicKey
            val blossom = FakeBlossom()
            val relays = FakeRelays()
            val host = FakeHost(slotA, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), emptyMap())
            val writer = MarmotBackups(host, blossom, relays)
            val written = assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000))
            assertEquals(0, written.chats)
            assertEquals(1, pointerOf(relays, key).backups.size)
            assertEquals(10_000, writer.state().lastBackupAt)
            assertIs<BackupWriteOutcome.NotDue>(writer.writeIfDue(10_100))

            // The writer keeps listing one a day, so a sibling never finds it quiet.
            val sibling = MarmotBackups(FakeHost(slotB, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), emptyMap()), blossom, relays)
            assertNull(sibling.takeoverEntry(10_000))
            val later = 10_000 + BackupArchives.TAKEOVER_AFTER_SECS + BackupArchives.BACKUP_INTERVAL_SECS
            assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(later))
            assertNull(sibling.takeoverEntry(later))
        }

    /** A standing pointer dated more than five minutes ahead is not replaced (MDK `MAX_POINTER_FUTURE_SKEW_SECS`): nothing uploads. */
    @Test
    fun aPointerFarInTheFutureWritesNothing() =
        runTest {
            val key = assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords())).publicKey
            val blossom = FakeBlossom()
            val relays = FakeRelays()
            val host = FakeHost(slotA, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), mapOf(chatA to history(2)))
            val writer = MarmotBackups(host, blossom, relays)
            assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000))
            val address = relays.events.keys.single()
            val (content, _) = relays.events.getValue(address)
            relays.events[address] = content to 10_000 + BackupArchives.BACKUP_INTERVAL_SECS + 3_600
            val before = blossom.blobs.size
            assertIs<BackupWriteOutcome.PointerUnavailable>(writer.writeIfDue(10_000 + BackupArchives.BACKUP_INTERVAL_SECS))
            assertEquals(before, blossom.blobs.size)
            assertEquals(1, relays.published)

            // Within the bound it is postdated one second past the standing one.
            relays.events[address] = content to 10_000 + 2 * BackupArchives.BACKUP_INTERVAL_SECS + 200
            assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000 + 2 * BackupArchives.BACKUP_INTERVAL_SECS))
            assertEquals(10_000 + 2 * BackupArchives.BACKUP_INTERVAL_SECS + 201, relays.events.getValue(address).second)
        }

    /** A host that streams its chats is read one chat at a time, never through [BackupHost.backupChats]. */
    @Test
    fun theWriterReadsAStreamingHostOneChatAtATime() =
        runTest {
            val words = RecoveryKeys.generateWords()
            val key = assertNotNull(RecoveryKeys.derive(words)).publicKey
            val blossom = FakeBlossom()
            val relays = FakeRelays()
            val host = FakeHost(slotA, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), mapOf(chatA to history(3), chatB to history(2)))
            host.streamed = true
            val written = assertIs<BackupWriteOutcome.Written>(MarmotBackups(host, blossom, relays).writeIfDue(10_000))
            assertEquals(2, written.chats)
        }

    /** Backups by the same writer that hold the same stretch of a chat are fetched once on restore, from the newest. */
    @Test
    fun aRestoreFetchesAStretchNewerBackupsHoldOnlyOnce() =
        runTest {
            val words = RecoveryKeys.generateWords()
            val key = assertNotNull(RecoveryKeys.derive(words)).publicKey
            val blossom = FakeBlossom()
            val relays = FakeRelays()
            val a = history(4)
            val host = FakeHost(slotA, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), mapOf(chatA to a))
            val writer = MarmotBackups(host, blossom, relays)
            assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000))
            assertIs<BackupWriteOutcome.Written>(writer.writeIfDue(10_000 + BackupArchives.BACKUP_INTERVAL_SECS))
            assertEquals(2, pointerOf(relays, key).backups.size)
            blossom.fetches.clear()

            val restorer = FakeHost(slotB, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), mapOf(chatA to emptyList()))
            val outcome = assertIs<BackupRestoreOutcome.Restored>(MarmotBackups(restorer, blossom, relays).restore(words, 200_000))
            assertTrue(outcome.complete)
            assertEquals(1, outcome.blobsImported)
            // Two heads and one bundle.
            assertEquals(3, blossom.fetches.size)
            assertEquals<Set<HexKey>?>(a.map { it.event.id }.toSet(), restorer.imported[chatA])
        }

    /** A blob is on record in the ledger before it is sent to the server the app names, so a crash mid-upload leaves nothing unnamed. */
    @Test
    fun aBlobIsRecordedBeforeItUploads() =
        runTest {
            val key = assertNotNull(RecoveryKeys.derive(RecoveryKeys.generateWords())).publicKey
            val ledger = InMemoryBackupLedgerStore()
            val unrecorded = ArrayList<String>()
            val inner = FakeBlossom()
            val blossom =
                object : BackupBlobs by inner {
                    // What the server would store: the ledger must already name it.
                    override suspend fun upload(bytes: ByteArray): String? {
                        val sha = sha256(bytes).toHexKey()
                        if (ledger
                                .load()
                                ?.pending
                                ?.blobs
                                .orEmpty()
                                .none { it.sha256 == sha }
                        ) {
                            unrecorded.add(sha)
                        }
                        return inner.upload(bytes)
                    }

                    override suspend fun upload(
                        bytes: ByteArray,
                        before: suspend (server: String) -> Unit,
                    ): String? {
                        before("https://blossom.example")
                        return upload(bytes)
                    }
                }
            val host = FakeHost(slotA, roster(AccountEntryV1(slotA, key.encoded.toHexKey())), mapOf(chatA to history(2)))
            assertIs<BackupWriteOutcome.Written>(MarmotBackups(host, blossom, FakeRelays(), ledger).writeIfDue(100))
            assertEquals(emptyList(), unrecorded)
        }
}
