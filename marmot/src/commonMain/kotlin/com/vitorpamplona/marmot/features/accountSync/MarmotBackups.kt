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

import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.marmot.appComponents.AccountEntryV1
import com.vitorpamplona.marmot.appComponents.DeviceRosterV1
import com.vitorpamplona.marmot.appComponents.DeviceStatusV1
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.utils.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile

/** The Blossom side of backups: BUD-02 uploads and deletes authorized by the account (BUD-11), BUD-01 fetches. */
interface BackupBlobs {
    /** Uploads [bytes] to one Blossom server of the app's choosing; its base URL, or null when none took it. */
    suspend fun upload(bytes: ByteArray): String?

    /**
     * [upload], calling [before] with each server's base URL before it sends [bytes] there, so the
     * writer records the blob where it may land before it lands (MDK `record_backup_run_blob`): a
     * crash mid-upload then leaves a blob the next pass deletes, not one nothing names. The default
     * cannot say where it uploads, so the writer records the blob once it has.
     */
    suspend fun upload(
        bytes: ByteArray,
        before: suspend (server: String) -> Unit,
    ): String? = upload(bytes)

    /** The blob at [url], read up to [maxBytes]; null when it cannot be fetched now. */
    suspend fun fetch(
        url: String,
        maxBytes: Long,
    ): ByteArray?

    /** Deletes the blob [sha256] from [server] (BUD-02 `DELETE`); true when the server no longer holds it. */
    suspend fun delete(
        server: String,
        sha256: HexKey,
    ): Boolean
}

/** A fetch of the backup pointer (`transports/nostr.md` "Backup pointer"). */
sealed class PointerFetch {
    /** No relay finished the fetch: this is not an empty pointer. */
    object Incomplete : PointerFetch()

    /**
     * At least one relay answered in full; [content] and [createdAt] are the standing version's, null
     * for none. [everyRelay] is true only when every relay asked answered in full: a restore may read
     * a partial view, but the writer replaces the pointer, condemns and deletes only on a full one
     * (MDK `read_backup_pointer`), since one relay's stale copy could drop a backup another holds.
     */
    class Complete(
        val content: String?,
        val createdAt: Long?,
        val everyRelay: Boolean = true,
    ) : PointerFetch()
}

/** Carries the account's backup pointer: a kind 30078 event of the account with `d` = the address. */
interface BackupPointerTransport {
    suspend fun fetch(address: HexKey): PointerFetch

    /** Signs and publishes the pointer at [address]; true once a relay accepted it. */
    suspend fun publish(
        address: HexKey,
        content: String,
        createdAt: Long,
    ): Boolean
}

/** The device-group facts and chat history the backup writer and the restore read (`MarmotDeviceGroupManager` in a client). */
interface BackupHost {
    /** This device's slot. */
    suspend fun ownSlot(): HexKey

    /** The trusted roster, or null when this device trusts no device group. */
    suspend fun roster(): DeviceRosterV1?

    /** Every chat a backup holds, by MLS group id, with its history. */
    suspend fun backupChats(now: Long): List<Pair<HexKey, List<HistoryEvent>>>

    /**
     * [backupChats] one chat at a time, so a writer holds one chat's history at once: calls [each]
     * with every chat and its history in turn, and stops once [each] returns false. A host that can
     * load one chat's history alone overrides it; the default loads them all through [backupChats].
     */
    suspend fun forEachBackupChat(
        now: Long,
        each: suspend (chat: HexKey, history: List<HistoryEvent>) -> Boolean,
    ) {
        for ((chat, history) in backupChats(now)) if (!each(chat, history)) return
    }

    /** The `read`, `pin`, `mute` and `archive` items this device holds (invitation decisions are left out). */
    suspend fun smallStateItems(): List<SmallStateItem>

    /** Whether this device belongs to the chat [chat] (MLS group id hex) through its own leaf. */
    suspend fun belongsTo(chat: HexKey): Boolean

    /** Imports a restored bundle into [chat], checking membership again; true when it was imported. */
    suspend fun importBundle(
        chat: HexKey,
        bundle: HistoryBundles.Parsed,
    ): Boolean

    /**
     * The MLS `ReInit`s this device holds between chats (MDK's continuity edges), oldest group first
     * along each chain. A backup lists those between the chats it holds; a restore follows them, and
     * then the index's own for groups this device holds no link of, from an archived chat this device
     * does not belong to into the chat that replaced it. None by default.
     */
    suspend fun reInitLinks(): List<ReInitLink> = emptyList()

    /**
     * Imports a restored bundle of the chat [lineage] starts from into [chat], the chat it ends at
     * (oldest link first), checking membership again; true when it was imported. The host refuses
     * it unless the last link is the `ReInit` [chat]'s group was created by (its predecessor and that
     * group's last epoch), and links each predecessor it does not hold into [chat]'s conversation.
     * An empty [lineage] is [importBundle]; a host that cannot check a `ReInit` refuses the rest.
     */
    suspend fun importBundle(
        chat: HexKey,
        bundle: HistoryBundles.Parsed,
        lineage: List<ReInitLink>,
    ): Boolean = if (lineage.isEmpty()) importBundle(chat, bundle) else false
}

/** Where backups stand for this device, as the account entry of the selected roster (or the kept key) holds them now. */
data class BackupState(
    val recoveryKey: RecoveryPublicKey?,
    /** The writer's slot, when the roster names one. */
    val writer: HexKey?,
    val isWriter: Boolean,
    /** True when this device trusts no device group and keeps the key itself. */
    val keptLocally: Boolean,
    /** The newest backup this device saw listed, by `written_at`. */
    val lastBackupAt: Long?,
) {
    val enabled: Boolean get() = recoveryKey != null
}

/** What one write pass did. */
sealed class BackupWriteOutcome {
    object Off : BackupWriteOutcome()

    object NotWriter : BackupWriteOutcome()

    /**
     * The pointer fetch was incomplete (some relay asked did not answer in full), the fetched pointer
     * does not open, or it is dated so far ahead that its replacement would be more than
     * [BackupArchives.MAX_POINTER_FUTURE_SKEW_SECS] in the future: nothing written.
     */
    object PointerUnavailable : BackupWriteOutcome()

    object NotDue : BackupWriteOutcome()

    /** Not returned any more: a writer with nothing to back up writes an empty backup, as MDK does, so the pointer keeps advancing. */
    object NothingToBackUp : BackupWriteOutcome()

    /** A blob, the small state or the head did not upload, or was too long; the backup was abandoned. */
    object UploadFailed : BackupWriteOutcome()

    /** The pointer was built but no relay accepted it; the backup is published again next pass. */
    class Unpublished(
        val id: HexKey,
    ) : BackupWriteOutcome()

    class Written(
        val id: HexKey,
        val writtenAt: Long,
        val chats: Int,
        val blobs: Int,
    ) : BackupWriteOutcome()
}

/** What a restore did (`Restoring history from backups`). The words never leave it. */
sealed class BackupRestoreOutcome {
    object InvalidWords : BackupRestoreOutcome()

    /** No relay finished the pointer fetch: not "no backup". */
    object PointerUnavailable : BackupRestoreOutcome()

    /** A complete fetch found no pointer under these words, or one that does not open. */
    object NoBackup : BackupRestoreOutcome()

    class Restored(
        val backups: Int,
        val backupsRead: Int,
        /** Chats a backup held that this device belongs to, and took history. */
        val chatsRestored: Int,
        /** Chats a backup held that this device does not belong to: their history waits for the user to join them. */
        val chatsSkipped: Int,
        val blobsImported: Int,
        val blobsFailed: Int,
    ) : BackupRestoreOutcome() {
        val complete: Boolean get() = backupsRead == backups && blobsFailed == 0
    }
}

/**
 * Backups (`account-sync.md` "Backups"): the account's recovery key in the roster's account entry,
 * the backup writer's passes ([writeIfDue]: archives on Blossom, listed in the encrypted backup
 * pointer, retention and deletes), the takeover rule ([takeoverEntry]), and history-only restore
 * from the words ([restore]). Words, entropy, the private half and archive keys stay in memory for
 * the one call that needs them.
 */
class MarmotBackups(
    private val host: BackupHost,
    private val blobs: BackupBlobs,
    private val pointers: BackupPointerTransport,
    private val ledgerStore: BackupLedgerStore = InMemoryBackupLedgerStore(),
    /** How many bundles of one chat a backup takes at most, the newest. */
    private val maxBundlesPerChat: Int = 64,
) {
    private val lock = Mutex()

    @Volatile
    private var lastSeenBackupAt: Long? = null

    /** The ledger, or a fresh one when the stored one does not read: a corrupt ledger must not stop backups for good. */
    private suspend fun ledger(): BackupLedger =
        try {
            ledgerStore.load() ?: BackupLedger()
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            Log.w(TAG, "the backup ledger does not read; starting over", e)
            BackupLedger()
        }

    /** Where backups stand now. */
    suspend fun state(): BackupState {
        val roster = host.roster()
        val own = host.ownSlot()
        if (roster == null) {
            val kept = ledger().keptRecoveryKey?.let { RecoveryPublicKey.parse(it) }
            return BackupState(kept, if (kept != null) own else null, kept != null, true, lastSeenBackupAt)
        }
        val key = RecoveryPublicKey.parseHex(roster.account.recoveryPublicKey)
        val writer = roster.account.backupWriter
        return BackupState(key, writer, key != null && writer == own, false, lastSeenBackupAt)
    }

    /**
     * Step 3 of turning backups on or replacing the words: the account entry to commit, holding
     * [key]'s public half and naming this device as writer when the entry has no key (or names no
     * writer), else keeping the writer it names. For a device that trusts no device group, call
     * [keepRecoveryKey] instead.
     */
    suspend fun entryEnabling(
        current: AccountEntryV1,
        key: RecoveryPublicKey,
    ): AccountEntryV1 {
        val writer = if (current.recoveryPublicKey == null || current.backupWriter == null) host.ownSlot() else current.backupWriter
        return AccountEntryV1(writer, key.encoded.toHexKey())
    }

    /** The account entry that turns backups off: neither key nor writer. */
    fun entryDisabling(): AccountEntryV1 = AccountEntryV1()

    /** A device that trusts no device group keeps [key] (null turns backups off) in place of any it kept. */
    suspend fun keepRecoveryKey(key: RecoveryPublicKey?) =
        lock.withLock {
            ledgerStore.save(ledger().copy(keptRecoveryKey = key?.encoded))
        }

    /** Forgets the kept key once this device trusts a device group: the roster's account entry stands from then on. */
    suspend fun forgetKeptKeyIfTrusted() =
        lock.withLock {
            val l = ledger()
            if (l.keptRecoveryKey != null && host.roster() != null) ledgerStore.save(l.copy(keptRecoveryKey = null))
        }

    // ---- writing -----------------------------------------------------------------------------------

    /**
     * One pass of the backup writer (`Writing backups`, "Steps"): fetches the pointer, publishes a
     * backup still unaccepted or, when one is due (or [force]), writes a new one, keeps the older ones
     * retention keeps, condemns the blobs of the rest, and deletes what it condemned an hour ago or
     * more. Writes nothing while backups are off, this device is not the writer or the pointer fetch
     * is incomplete.
     */
    suspend fun writeIfDue(
        now: Long,
        force: Boolean = false,
    ): BackupWriteOutcome =
        lock.withLock {
            val state = state()
            val key = state.recoveryKey ?: return@withLock BackupWriteOutcome.Off
            if (!state.isWriter) return@withLock BackupWriteOutcome.NotWriter
            val address = BackupKeys.pointerAddress(key)
            val fetched = pointers.fetch(address) as? PointerFetch.Complete ?: return@withLock BackupWriteOutcome.PointerUnavailable
            // A pointer rebuilt from a partial view could drop a backup only the silent relay holds.
            if (!fetched.everyRelay) return@withLock BackupWriteOutcome.PointerUnavailable
            val pointer =
                if (fetched.content == null) {
                    BackupPointer(key.version, emptyList())
                } else {
                    BackupPointer.open(fetched.content, key) ?: return@withLock BackupWriteOutcome.PointerUnavailable
                }
            lastSeenBackupAt = pointer.backups.firstOrNull()?.writtenAt
            var listedCache: List<ListedBackup>? = null
            val listed: suspend () -> List<ListedBackup> = { listedCache ?: pointer.backups.map { ListedBackup(it, readIndex(it, key)) }.also { listedCache = it } }
            val listedIds = pointer.backups.mapTo(HashSet()) { it.id }
            var ledger = ledger()
            ledger = ledger.copy(lastPointerFetch = now)
            val keySha = sha256(key.encoded).toHexKey()

            // A condemned blob of a key no longer the account's is forgotten, not deleted.
            ledger = ledger.copy(condemned = ledger.condemned.filter { it.recoveryKeySha256 == keySha })

            var pending = ledger.pending
            if (pending != null && !pending.recoveryKey.contentEquals(key.encoded)) {
                ledger = ledger.copy(pending = null)
                pending = null
            }
            if (pending != null && pointer.backups.any { it.id == pending.id }) {
                // A relay accepted it though the acknowledgement was lost: it counts.
                ledger = ledger.copy(pending = null)
                pending = null
            }
            if (pending != null && (pending.head == null || now > pending.writtenAt + BackupArchives.ABANDON_AFTER_SECS)) {
                ledger = condemn(ledger, keySha, pending.id, pending.blobs + listOfNotNull(pending.head), now).copy(pending = null)
                pending = null
            }

            if (pending == null) {
                val newest = pointer.backups.firstOrNull()?.writtenAt
                if (!force && newest != null && now < newest + BackupArchives.BACKUP_INTERVAL_SECS) {
                    ledgerStore.save(deleteCondemned(ledger, listedIds, listed, now))
                    return@withLock BackupWriteOutcome.NotDue
                }
            }

            // The new pointer is dated after the standing one: refused when that is too far ahead (MDK `check_pointer_skew`).
            val createdAt = maxOf(now, (fetched.createdAt ?: 0) + 1)
            if (createdAt > now + BackupArchives.MAX_POINTER_FUTURE_SKEW_SECS) {
                Log.w(TAG) { "the backup pointer is dated ${createdAt - now}s ahead; not replacing it" }
                ledgerStore.save(deleteCondemned(ledger, listedIds, listed, now))
                return@withLock BackupWriteOutcome.PointerUnavailable
            }

            val outcome: BackupWriteOutcome
            if (pending == null) {
                val built = build(key, state.writer ?: host.ownSlot(), now, ledger) { ledger = it }
                if (built == null) {
                    ledgerStore.save(deleteCondemned(ledger, listedIds, listed, now))
                    return@withLock BackupWriteOutcome.UploadFailed
                }
                pending = built.pending
                ledger = ledger.copy(pending = pending)
                ledgerStore.save(ledger)
                outcome = BackupWriteOutcome.Written(pending.id, pending.writtenAt, built.index.chats.size, built.blobs.size)
            } else {
                outcome = BackupWriteOutcome.Written(pending.id, pending.writtenAt, 0, pending.blobs.size)
            }

            // Steps 3 and 4: the new pointer by retention, and the blobs of what it drops condemned.
            val head = checkNotNull(pending.head)
            val mine = PointerEntry(pending.id, pending.writtenAt, head)
            val others = listed().filter { it.entry.id != mine.id }
            val myIndex = readIndex(mine, key)
            val (kept, dropped) = BackupArchives.retain(others + ListedBackup(mine, myIndex), now)
            if (kept.none { it.entry.id == mine.id }) {
                // Retention never drops the newest; a clock far behind the listed ones could.
                Log.w(TAG) { "the new backup ${mine.id.take(8)} is older than what the pointer keeps; abandoned" }
                ledger = condemn(ledger, keySha, pending.id, pending.blobs + head, now).copy(pending = null)
                ledgerStore.save(deleteCondemned(ledger, listedIds, listed, now))
                return@withLock BackupWriteOutcome.UploadFailed
            }
            for (d in dropped) ledger = condemn(ledger, keySha, d.entry.id, d.locators(), now)

            // Step 5: still the writer under the same key?
            val again = state()
            if (again.recoveryKey != key || !again.isWriter) {
                ledger = condemn(ledger, keySha, pending.id, pending.blobs + head, now).copy(pending = null)
                ledgerStore.save(ledger)
                return@withLock BackupWriteOutcome.NotWriter
            }

            // Step 6: publish, later than the pointer it was built from.
            val content = BackupPointer.ordered(key.version, kept.map { it.entry }).seal(key)
            if (content == null) {
                ledgerStore.save(ledger)
                return@withLock BackupWriteOutcome.UploadFailed
            }
            val accepted =
                try {
                    pointers.publish(address, content, createdAt)
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    Log.w(TAG, "publishing the backup pointer failed", e)
                    false
                }
            if (!accepted) {
                // Nothing dropped counts until a relay accepts: the condemned stay condemned but the
                // delete pass skips anything a fetched pointer still lists.
                ledgerStore.save(ledger)
                return@withLock BackupWriteOutcome.Unpublished(pending.id)
            }
            lastSeenBackupAt = kept.first().entry.writtenAt
            ledger = ledger.copy(pending = null)
            ledgerStore.save(deleteCondemned(ledger, kept.mapTo(HashSet()) { it.entry.id }, { kept }, now))
            outcome
        }

    private class Built(
        val pending: BackupLedger.Pending,
        val index: BackupIndex,
        val blobs: List<BlobLocator>,
    )

    /**
     * Step 2: every bundle blob, the small-state blob, then the head, each recorded before it uploads
     * where [BackupBlobs] says where it sends it, else as it lands. Chats are read one at a time and
     * only their newest [maxBundlesPerChat] bundles are encoded, one at a time. A backup with no chat
     * and no small state is still written: its head lists nothing, and the pointer still advances.
     */
    private suspend fun build(
        key: RecoveryPublicKey,
        writer: HexKey,
        now: Long,
        start: BackupLedger,
        persist: (BackupLedger) -> Unit,
    ): Built? {
        val id = RandomInstance.bytes(BackupKeys.BACKUP_ID_BYTES)
        val idHex = id.toHexKey()
        val archiveKey = RandomInstance.bytes(BackupKeys.ARCHIVE_KEY_BYTES)
        val keys = BackupKeys(key.version, archiveKey)
        var ledger = start
        // Every place a blob may be: recorded before each upload when the app says where, so an abandoned backup deletes it.
        val recorded = ArrayList<BlobLocator>()
        val uploaded = ArrayList<BlobLocator>()
        val keySha = sha256(key.encoded).toHexKey()

        suspend fun record(locator: BlobLocator) {
            if (locator in recorded) return
            recorded.add(locator)
            ledger = ledger.copy(pending = BackupLedger.Pending(key.encoded, idHex, now, null, recorded.toList()))
            ledgerStore.save(ledger)
        }

        suspend fun upload(bytes: ByteArray): BlobLocator? {
            val server =
                try {
                    blobs.upload(bytes) { target -> BackupArchives.normalizeServer(target)?.let { record(BlobLocator.of(bytes, it)) } }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    Log.w(TAG, "a backup blob did not upload", e)
                    null
                }
            val locator = server?.let { BackupArchives.normalizeServer(it) }?.let { BlobLocator.of(bytes, it) }?.takeIf { it.isWellFormed() } ?: return null
            record(locator)
            uploaded.add(locator)
            return locator
        }

        try {
            val chats = ArrayList<IndexChat>()
            var n = 0
            var failed = false
            host.forEachBackupChat(now) { chat, events ->
                val stretches = HistoryBundles.splitStretches(chat, events, HistoryBundles.MAX_BYTES).takeLast(maxBundlesPerChat)
                if (stretches.isEmpty()) return@forEachBackupChat true
                val indexBlobs = ArrayList<IndexBlob>()
                for (b in stretches) {
                    val sealed = BackupArchives.sealBundle(keys, n++, b.plaintext())
                    val locator = upload(sealed)
                    if (locator == null) {
                        failed = true
                        return@forEachBackupChat false
                    }
                    indexBlobs.add(IndexBlob(b.from, b.to, IndexBlob.expiresOf(b.events), locator))
                }
                chats.add(IndexChat(chat, indexBlobs))
                true
            }
            if (failed) return abandoned(ledger, keySha, idHex, recorded, now, persist)
            val smallState =
                BackupArchives.sealSmallState(keys, host.smallStateItems())?.let { sealed ->
                    upload(sealed) ?: return abandoned(ledger, keySha, idHex, recorded, now, persist)
                }
            // `lineage`: the ReInits whose groups are both among the chats backed up (MDK `backup_lineage`).
            val held = chats.mapTo(HashSet()) { it.chat }
            val lineage =
                host
                    .reInitLinks()
                    .filter { it.predecessor in held && it.successor in held && it.isWellFormed() }
                    .takeIf { ReInitLink.formChains(it) }
                    .orEmpty()
            val index = BackupIndex(now, writer, smallState, chats, lineage)
            val head = BackupHead.seal(id, archiveKey, key, index) ?: return abandoned(ledger, keySha, idHex, recorded, now, persist)
            val headLocator = upload(head.encode())?.takeIf { it.size <= BackupArchives.MAX_HEAD_BYTES } ?: return abandoned(ledger, keySha, idHex, recorded, now, persist)
            val pending = BackupLedger.Pending(key.encoded, idHex, now, headLocator, recorded.filter { it != headLocator })
            persist(ledger)
            return Built(pending, index, uploaded.filter { it != headLocator })
        } finally {
            archiveKey.fill(0)
            keys.wipe()
        }
    }

    private suspend fun abandoned(
        ledger: BackupLedger,
        keySha: HexKey,
        backupId: HexKey,
        uploaded: List<BlobLocator>,
        now: Long,
        persist: (BackupLedger) -> Unit,
    ): Built? {
        val l = condemn(ledger, keySha, backupId, uploaded, now).copy(pending = null)
        ledgerStore.save(l)
        persist(l)
        return null
    }

    private suspend fun readIndex(
        entry: PointerEntry,
        key: RecoveryPublicKey,
    ): BackupIndex? {
        val bytes = fetchBlob(entry.head) ?: return null
        val head = BackupHead.decode(bytes)?.takeIf { it.version == key.version && it.idHex == entry.id } ?: return null
        return head.openIndex(key)
    }

    private suspend fun fetchBlob(locator: BlobLocator): ByteArray? =
        try {
            blobs.fetch(locator.url(), locator.size)?.takeIf { locator.names(it) }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            Log.w(TAG, "a backup blob did not fetch", e)
            null
        }

    /** Condemns [locators], the blobs of backup [backupId], to be deleted an hour from [now]. */
    private fun condemn(
        ledger: BackupLedger,
        keySha: HexKey,
        backupId: HexKey,
        locators: List<BlobLocator>,
        now: Long,
    ): BackupLedger {
        val held = ledger.condemned.map { it.blob }.toSet()
        val added = locators.distinct().filter { it !in held }.map { BackupLedger.Condemned(keySha, it, now, now + BackupArchives.DELETE_DELAY_SECS, 0, backupId) }
        return ledger.copy(condemned = ledger.condemned + added)
    }

    /**
     * `Deleting`: each condemned blob an hour old or more whose backup no pointer fetched in full (or
     * the one just accepted) lists by id, [listedIds], with a longer wait after each failure, given
     * up a week after condemning. A listed backup takes its blobs back whether or not its head read
     * on this pass (MDK `delete_condemned`). A blob a version 1 ledger condemned names no backup: it
     * is spared when a [listed] backup's index names it, and waits while a listed head does not read.
     */
    private suspend fun deleteCondemned(
        ledger: BackupLedger,
        listedIds: Set<HexKey>,
        listed: suspend () -> List<ListedBackup>,
        now: Long,
    ): BackupLedger {
        if (ledger.condemned.none { now >= it.nextTry }) return ledger
        val legacy = if (ledger.condemned.any { it.backupId == null && now >= it.nextTry }) listed() else emptyList()
        val legacyProtected = legacy.flatMap { it.locators() }.toSet()
        val legacyUnread = legacy.any { it.index == null }
        val pendingBlobs = (ledger.pending?.blobs.orEmpty() + listOfNotNull(ledger.pending?.head)).toSet()
        val left = ArrayList<BackupLedger.Condemned>()
        for (c in ledger.condemned) {
            when {
                // A blob of a listed backup (one another writer kept) is no longer condemned.
                c.backupId != null && c.backupId in listedIds -> {}

                c.backupId == null && c.blob in legacyProtected -> {}

                c.blob in pendingBlobs -> {}

                now > c.condemnedAt + BackupArchives.DELETE_GIVE_UP_SECS -> {}

                now < c.nextTry -> {
                    left.add(c)
                }

                c.backupId == null && legacyUnread -> {
                    left.add(c)
                }

                else -> {
                    val deleted =
                        try {
                            blobs.delete(c.blob.server, c.blob.sha256)
                        } catch (e: Exception) {
                            if (e is CancellationException) throw e
                            false
                        }
                    if (!deleted) left.add(c.copy(attempts = c.attempts + 1, nextTry = now + BackupArchives.DELETE_DELAY_SECS * (1L shl minOf(c.attempts + 1, 7))))
                }
            }
        }
        return ledger.copy(condemned = left)
    }

    // ---- takeover ---------------------------------------------------------------------------------

    /**
     * `Takeover`: the account entry this device commits to become the writer, or null. At once when
     * the entry names no writer, one the roster's devices do not hold, or one that is leaving; else,
     * after a complete pointer fetch at most daily, once 7 days passed since this device first saw the
     * entry name this writer for this key and since the newest backup listed. Commit it with
     * compare-and-set against the entry it read.
     */
    suspend fun takeoverEntry(now: Long): Pair<AccountEntryV1, AccountEntryV1>? =
        lock.withLock {
            val roster = host.roster() ?: return@withLock null
            val entry = roster.account
            val key = RecoveryPublicKey.parseHex(entry.recoveryPublicKey) ?: return@withLock null
            val own = host.ownSlot()
            val writer = entry.backupWriter
            if (writer == own) return@withLock null
            val next = AccountEntryV1(own, entry.recoveryPublicKey)
            val writerDevice = writer?.let { roster.device(it) }
            if (writer == null || writerDevice == null || writerDevice.status == DeviceStatusV1.LEAVING) return@withLock entry to next

            var ledger = ledger()
            val keySha = sha256(key.encoded).toHexKey()
            val seen = ledger.writerSeen
            if (seen == null || seen.writer != writer || seen.recoveryKeySha256 != keySha) {
                ledgerStore.save(ledger.copy(writerSeen = BackupLedger.WriterSeen(writer, keySha, now)))
                return@withLock null
            }
            if (now < ledger.lastPointerFetch + BackupArchives.BACKUP_INTERVAL_SECS) return@withLock null
            // Only a view of every relay can show the writer quiet: one relay's stale copy would not.
            val fetched = (pointers.fetch(BackupKeys.pointerAddress(key)) as? PointerFetch.Complete)?.takeIf { it.everyRelay } ?: return@withLock null
            ledger = ledger.copy(lastPointerFetch = now)
            ledgerStore.save(ledger)
            val newest =
                fetched.content
                    ?.let { BackupPointer.open(it, key) }
                    ?.backups
                    ?.firstOrNull()
                    ?.writtenAt
            lastSeenBackupAt = newest
            val quiet = now >= seen.firstSeen + BackupArchives.TAKEOVER_AFTER_SECS && (newest == null || now >= newest + BackupArchives.TAKEOVER_AFTER_SECS)
            if (quiet) entry to next else null
        }

    // ---- restoring --------------------------------------------------------------------------------

    /**
     * `Restoring history from backups`: derives the key [words] select (24 words v2, 12 words v1),
     * reads the pointer under it and imports, newest backup first and each one's blobs in index order,
     * the history of every chat this device belongs to through its own leaf, and of every chat an
     * MLS `ReInit` replaced with one it belongs to, through the `ReInit`s this device holds and then
     * the index's `lineage` (MDK `accept_restore_head`). A blob whose every event expired by [now] is
     * not fetched, nor is one whose whole stretch a newer backup by the same writer already imported
     * (daily backups repeat most of their history). Small state is not applied, as in MDK 0.24.0, whose restore leaves the optional
     * small-state blob unused: the archive's preferences are older than this device's, which the
     * account-sync small-state merge, not a restore, keeps. Nothing is marked read; the words and
     * every key they open are wiped before it returns. [progress] hears each blob as it is done.
     */
    suspend fun restore(
        words: List<String>,
        now: Long,
        progress: (done: Int, total: Int) -> Unit = { _, _ -> },
    ): BackupRestoreOutcome {
        val pair = RecoveryKeys.derive(words) ?: return BackupRestoreOutcome.InvalidWords
        try {
            val key = pair.publicKey
            val fetched = pointers.fetch(BackupKeys.pointerAddress(key)) as? PointerFetch.Complete ?: return BackupRestoreOutcome.PointerUnavailable
            val pointer = fetched.content?.let { BackupPointer.open(it, key) } ?: return BackupRestoreOutcome.NoBackup
            if (pointer.backups.isEmpty()) return BackupRestoreOutcome.NoBackup
            var read = 0
            var importedBlobs = 0
            var failed = 0
            val restored = HashSet<HexKey>()
            val skipped = HashSet<HexKey>()
            val opened = ArrayList<Pair<BackupIndex, BackupKeys>>()
            try {
                for (entry in pointer.backups) {
                    val bytes = fetchBlob(entry.head) ?: continue
                    val head = BackupHead.decode(bytes)?.takeIf { it.version == key.version && it.idHex == entry.id } ?: continue
                    val index = head.openIndex(key) ?: continue
                    val archiveKey = head.openArchiveKey(pair) ?: continue
                    opened.add(index to BackupKeys(key.version, archiveKey))
                    archiveKey.fill(0)
                    read++
                }
                val total = opened.sumOf { it.first.numbered().size }
                var done = 0
                val heldLinks = host.reInitLinks()
                // What newer backups of the same writer already imported, per chat: an older one's blob inside it is not fetched again.
                val imported = HashMap<Pair<HexKey, HexKey>, MutableList<ImportedStretch>>()
                for ((index, keys) in opened) {
                    // A group this device already linked restores through its own link, whatever the index says.
                    val links = heldLinks + index.lineage.filter { link -> heldLinks.none { it.predecessor == link.predecessor } }
                    val targets = HashMap<HexKey, Pair<HexKey, List<ReInitLink>>?>()
                    for (chat in index.chats) {
                        targets[chat.chat] =
                            if (host.belongsTo(chat.chat)) {
                                chat.chat to emptyList()
                            } else {
                                ReInitLink.pathToMember(links, chat.chat) { host.belongsTo(it) }
                            }
                    }
                    for ((n, chat, blob) in index.numbered()) {
                        done++
                        val target = targets[chat.chat]
                        if (target == null) {
                            skipped.add(chat.chat)
                            progress(done, total)
                            continue
                        }
                        if (blob.expires != null && blob.expires <= now) {
                            progress(done, total)
                            continue
                        }
                        val stretches = imported.getOrPut(index.writer to chat.chat) { ArrayList() }
                        if (ImportedStretch.covers(stretches, blob.from, blob.to)) {
                            restored.add(chat.chat)
                            progress(done, total)
                            continue
                        }
                        val (into, lineage) = target
                        val bytes = fetchBlob(blob.locator)
                        val bundle = bytes?.let { BackupArchives.openBundle(keys, n, chat, blob, it, now) }
                        if (bundle == null) {
                            failed++
                        } else if (host.importBundle(into, bundle, lineage)) {
                            importedBlobs++
                            restored.add(chat.chat)
                            stretches.add(ImportedStretch(bundle.from, bundle.to, bundle.events.firstOrNull()?.position == bundle.from))
                        } else if (!host.belongsTo(into)) {
                            skipped.add(chat.chat)
                        } else {
                            failed++
                        }
                        progress(done, total)
                    }
                }
            } finally {
                opened.forEach { it.second.wipe() }
            }
            return BackupRestoreOutcome.Restored(pointer.backups.size, read, restored.size, (skipped - restored).size, importedBlobs, failed)
        } finally {
            pair.wipe()
        }
    }

    /**
     * A stretch of a chat a restore imported from one backup. A bundle holds every event its writer
     * had after [from] up to [to], and [from] itself when [fromIncluded] (its first event is there).
     */
    private class ImportedStretch(
        val from: HistoryPosition,
        val to: HistoryPosition,
        val fromIncluded: Boolean,
    ) {
        companion object {
            /** Whether [held], joined where one starts at or before another's end, hold all of [from]..[to]. */
            fun covers(
                held: List<ImportedStretch>,
                from: HistoryPosition,
                to: HistoryPosition,
            ): Boolean {
                var start: ImportedStretch? = null
                var end: HistoryPosition? = null

                fun spans() = start.let { s -> s != null && (s.from < from || (s.from == from && s.fromIncluded)) && to <= end!! }
                for (h in held.sortedWith(compareBy<ImportedStretch> { it.from }.thenBy { !it.fromIncluded })) {
                    val e = end
                    if (e != null && h.from <= e) {
                        if (h.to > e) end = h.to
                    } else {
                        if (spans()) return true
                        start = h
                        end = h.to
                    }
                }
                return spans()
            }
        }
    }

    companion object {
        private const val TAG = "MarmotBackups"
    }
}
