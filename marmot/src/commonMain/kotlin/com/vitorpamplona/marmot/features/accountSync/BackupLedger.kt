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

import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey

/**
 * What a device keeps between backup passes (`account-sync.md` "Writing backups"). None of it is
 * secret in the spec's sense (no words, entropy, private half or archive key: a backup cut short
 * before its head is uploaded is abandoned), but it names the account's blobs and its recovery key,
 * so an app still keeps it encrypted at rest.
 *
 * Persisted format, version 2, Marmot binary profile (version 1, frozen, still reads: the same
 * layout with `CondemnedV1` entries, which name no backup):
 * ```
 * uint8 version = 2;
 * optional<opaque<V>> kept_recovery_key;      // a device that trusts no device group
 * optional<PendingV1> pending;                 // a backup no relay accepted yet
 * CondemnedV2 condemned<V>;
 * optional<WriterSeenV1> writer_seen;
 * uint64 last_pointer_fetch;
 * PendingV1   = opaque recovery_key<V>; opaque id[16]; uint64 written_at;
 *               optional<LocatorV1> head; LocatorV1 blobs<V>;
 * CondemnedV1 = opaque recovery_key_sha256[32]; LocatorV1 blob; uint64 condemned_at;
 *               uint64 next_try; uint32 attempts;
 * CondemnedV2 = CondemnedV1 fields; optional<opaque backup_id[16]> backup_id;
 * WriterSeenV1 = opaque writer[32]; opaque recovery_key_sha256[32]; uint64 first_seen;
 * LocatorV1   = opaque sha256[32]; uint64 size; opaque server<V>;
 * ```
 */
data class BackupLedger(
    /** The public half a device that trusts no device group keeps as the account's recovery key. */
    val keptRecoveryKey: ByteArray? = null,
    val pending: Pending? = null,
    val condemned: List<Condemned> = emptyList(),
    val writerSeen: WriterSeen? = null,
    val lastPointerFetch: Long = 0,
) {
    /** A backup written and uploaded whose pointer no relay accepted yet; [head] null while it uploads. */
    data class Pending(
        val recoveryKey: ByteArray,
        val id: HexKey,
        val writtenAt: Long,
        val head: BlobLocator?,
        /** Every blob uploaded for it, recorded as each upload lands, so an abandoned one is deleted. */
        val blobs: List<BlobLocator>,
    ) {
        override fun equals(other: Any?) = other is Pending && other.recoveryKey.contentEquals(recoveryKey) && other.id == id && other.writtenAt == writtenAt && other.head == head && other.blobs == blobs

        override fun hashCode() = id.hashCode()
    }

    /**
     * A blob to delete no sooner than [nextTry], given up a week after [condemnedAt]. A pointer that
     * lists [backupId] again takes it back (MDK `delete_condemned`), whether or not its head reads.
     */
    data class Condemned(
        val recoveryKeySha256: HexKey,
        val blob: BlobLocator,
        val condemnedAt: Long,
        val nextTry: Long,
        val attempts: Int,
        /** The backup the blob belongs to; null in a version 1 ledger, which did not record it. */
        val backupId: HexKey? = null,
    )

    /** When this device first saw the account entry name [writer] for the key hashing to [recoveryKeySha256]. */
    data class WriterSeen(
        val writer: HexKey,
        val recoveryKeySha256: HexKey,
        val firstSeen: Long,
    )

    override fun equals(other: Any?) =
        other is BackupLedger &&
            (other.keptRecoveryKey?.contentEquals(keptRecoveryKey ?: ByteArray(0)) ?: (keptRecoveryKey == null)) &&
            other.pending == pending &&
            other.condemned == condemned &&
            other.writerSeen == writerSeen &&
            other.lastPointerFetch == lastPointerFetch

    override fun hashCode() = condemned.hashCode()

    /** This ledger in the current layout, version [VERSION]. */
    fun encode(): ByteArray {
        val w = TlsWriter()
        w.putUint8(VERSION)
        optional(w, keptRecoveryKey) { putOpaqueVarInt(it) }
        optional(w, pending) { p ->
            putOpaqueVarInt(p.recoveryKey)
            putBytes(p.id.hexToByteArray())
            putUint64(p.writtenAt)
            optional(this, p.head) { writeLocator(this, it) }
            putOpaqueVarInt(TlsWriter().also { a -> p.blobs.forEach { writeLocator(a, it) } }.toByteArray())
        }
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    condemned.forEach {
                        a.putBytes(it.recoveryKeySha256.hexToByteArray())
                        writeLocator(a, it.blob)
                        a.putUint64(it.condemnedAt)
                        a.putUint64(it.nextTry)
                        a.putUint32(it.attempts.toLong())
                        optional(a, it.backupId) { id -> putBytes(id.hexToByteArray()) }
                    }
                }.toByteArray(),
        )
        optional(w, writerSeen) {
            putBytes(it.writer.hexToByteArray())
            putBytes(it.recoveryKeySha256.hexToByteArray())
            putUint64(it.firstSeen)
        }
        w.putUint64(lastPointerFetch)
        return w.toByteArray()
    }

    companion object {
        const val VERSION = 2

        /** The first layout: condemned blobs name no backup. */
        const val VERSION_1 = 1

        private fun <T> optional(
            w: TlsWriter,
            value: T?,
            write: TlsWriter.(T) -> Unit,
        ) {
            if (value == null) {
                w.putUint8(0)
            } else {
                w.putUint8(1)
                w.write(value)
            }
        }

        private fun <T> readOptional(
            r: TlsReader,
            read: TlsReader.() -> T,
        ): T? =
            when (r.readUint8()) {
                0 -> null
                1 -> r.read()
                else -> throw IllegalArgumentException("invalid presence byte")
            }

        private fun writeLocator(
            w: TlsWriter,
            l: BlobLocator,
        ) {
            w.putBytes(l.sha256.hexToByteArray())
            w.putUint64(l.size)
            w.putOpaqueVarInt(l.server.encodeToByteArray())
        }

        private fun readLocator(r: TlsReader) = BlobLocator(r.readBytes(32).toHexKey(), r.readUint64(), r.readOpaqueVarInt().decodeToString())

        fun decode(bytes: ByteArray): BackupLedger {
            val r = TlsReader(bytes)
            val version = r.readUint8()
            require(version == VERSION || version == VERSION_1) { "unknown backup ledger version" }
            val kept = readOptional(r) { readOpaqueVarInt() }
            val pending =
                readOptional(r) {
                    val key = readOpaqueVarInt()
                    val id = readBytes(16).toHexKey()
                    val at = readUint64()
                    val head = readOptional(this) { readLocator(this) }
                    val blobs = ArrayList<BlobLocator>()
                    TlsReader(readOpaqueVarInt()).let { a -> while (a.hasRemaining) blobs.add(readLocator(a)) }
                    Pending(key, id, at, head, blobs)
                }
            val condemned = ArrayList<Condemned>()
            TlsReader(r.readOpaqueVarInt()).let { a ->
                while (a.hasRemaining) {
                    val keySha = a.readBytes(32).toHexKey()
                    val blob = readLocator(a)
                    val condemnedAt = a.readUint64()
                    val nextTry = a.readUint64()
                    val attempts = a.readUint32().toInt()
                    val backupId = if (version == VERSION_1) null else readOptional(a) { readBytes(BackupKeys.BACKUP_ID_BYTES).toHexKey() }
                    condemned.add(Condemned(keySha, blob, condemnedAt, nextTry, attempts, backupId))
                }
            }
            val seen = readOptional(r) { WriterSeen(readBytes(32).toHexKey(), readBytes(32).toHexKey(), readUint64()) }
            val lastFetch = r.readUint64()
            require(!r.hasRemaining) { "trailing bytes in a backup ledger" }
            return BackupLedger(kept, pending, condemned, seen, lastFetch)
        }
    }
}

/** Where a device keeps its [BackupLedger]; an app's encrypts at rest. */
interface BackupLedgerStore {
    suspend fun load(): BackupLedger?

    suspend fun save(ledger: BackupLedger)
}

class InMemoryBackupLedgerStore(
    private var ledger: BackupLedger? = null,
) : BackupLedgerStore {
    override suspend fun load(): BackupLedger? = ledger

    override suspend fun save(ledger: BackupLedger) {
        this.ledger = ledger
    }
}
