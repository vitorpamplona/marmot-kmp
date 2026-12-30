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
package com.vitorpamplona.marmot.client

import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.utils.Log
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile

/**
 * A chat this device joined through another account's invitation, as its user is asked about it
 * (`features/account-sync.md` "Invitation decisions": "a pending invitation means a client-local
 * request for confirmation of an already natively joined copy, not an MLS membership state").
 *
 * The MLS join has already happened when this exists; [State.PENDING] only means the user has not
 * said yes yet. Accepting resolves that presentation ([MarmotManager.acceptInvitation]); declining
 * is leaving the chat, which records the account's decline first
 * ([com.vitorpamplona.marmot.features.deviceGroup.MarmotDeviceGroupManager.recordLeave]). A chat with
 * no record (founded here, joined before this record existed, or from this account's own Welcome)
 * is confirmed.
 */
data class MarmotInvitation(
    val nostrGroupId: HexKey,
    /**
     * The other account that invited this account: the Welcome's author, or for a sibling Welcome the
     * `inviter` the sibling forwarded (`device-group.md` "Receiving forwarded fields"). Null when
     * unknown.
     */
    val inviter: HexKey?,
    /** The Welcome rumor's id, null for a sibling Welcome (which arrives as a device-group message). */
    val welcomeId: HexKey?,
    /** When this device joined, Unix seconds. */
    val receivedAt: Long,
    val state: State,
    /**
     * Accepted by this account on another of its devices (a forwarded confirmation, or the account's
     * accept for this copy's invitation generation), not by the user here: shown once, then
     * [MarmotManager.acknowledgeInvitation] clears it.
     */
    val acceptedOnOtherDevice: Boolean = false,
) {
    enum class State(
        val code: Int,
    ) {
        PENDING(0),
        ACCEPTED(1),
        ;

        companion object {
            fun of(code: Int): State = entries.firstOrNull { it.code == code } ?: throw IllegalArgumentException("unknown invitation state $code")
        }
    }

    val isPending: Boolean get() = state == State.PENDING
}

/**
 * Every invitation record of one account on this device.
 *
 * Persisted format (API): [encode] / [decode], version 1:
 * `uint8 version; Entry entries<V>`, entries in group-id order, where
 * `Entry = opaque nostr_group_id<V>; OptionalBytes32 inviter; OptionalBytes32 welcome_id;
 * uint64 received_at; uint8 state; uint8 accepted_on_other_device` (`OptionalBytes32` is a presence
 * byte, 0 or 1, then 32 bytes when 1; `state` is 0 pending or 1 accepted).
 */
data class MarmotInvitationState(
    val invitations: Map<HexKey, MarmotInvitation> = emptyMap(),
) {
    fun encode(): ByteArray {
        val entries = TlsWriter()
        for (inv in invitations.values.sortedBy { it.nostrGroupId }) {
            entries.putOpaqueVarInt(inv.nostrGroupId.hexToByteArray())
            putOptional32(entries, inv.inviter)
            putOptional32(entries, inv.welcomeId)
            entries.putUint64(inv.receivedAt)
            entries.putUint8(inv.state.code)
            entries.putUint8(if (inv.acceptedOnOtherDevice) 1 else 0)
        }
        val w = TlsWriter()
        w.putUint8(VERSION)
        w.putOpaqueVarInt(entries.toByteArray())
        return w.toByteArray()
    }

    companion object {
        const val VERSION = 1

        fun decode(bytes: ByteArray): MarmotInvitationState {
            val r = TlsReader(bytes)
            require(r.readUint8() == VERSION) { "unknown invitation state version" }
            val er = TlsReader(r.readOpaqueVarInt())
            require(!r.hasRemaining) { "invitation state has trailing bytes" }
            val out = LinkedHashMap<HexKey, MarmotInvitation>()
            while (er.hasRemaining) {
                val id = er.readOpaqueVarInt().toHexKey()
                val inviter = readOptional32(er)
                val welcomeId = readOptional32(er)
                val receivedAt = er.readUint64()
                val state = MarmotInvitation.State.of(er.readUint8())
                val elsewhere =
                    when (er.readUint8()) {
                        0 -> false
                        1 -> true
                        else -> throw IllegalArgumentException("accepted_on_other_device must be 0 or 1")
                    }
                out[id] = MarmotInvitation(id, inviter, welcomeId, receivedAt, state, elsewhere)
            }
            return MarmotInvitationState(out)
        }

        private fun putOptional32(
            w: TlsWriter,
            hex: HexKey?,
        ) {
            if (hex == null) {
                w.putUint8(0)
            } else {
                val bytes = hex.hexToByteArray()
                require(bytes.size == 32) { "an optional 32-byte field holds 32 bytes" }
                w.putUint8(1)
                w.putBytes(bytes)
            }
        }

        private fun readOptional32(r: TlsReader): HexKey? =
            when (r.readUint8()) {
                0 -> null
                1 -> r.readBytes(32).toHexKey()
                else -> throw IllegalArgumentException("invalid presence byte")
            }
    }
}

/**
 * Where [MarmotManager] keeps its [MarmotInvitationState] ([MarmotManager.invitationStore]), as one
 * blob. It names who invited the account to which chats, so the app encrypts it at rest.
 */
interface MarmotInvitationStore {
    /** The saved blob, null when none was ever saved. Throws when the store cannot answer. */
    suspend fun load(): ByteArray?

    suspend fun save(bytes: ByteArray)
}

/** A [MarmotInvitationStore] in memory. */
class InMemoryMarmotInvitationStore : MarmotInvitationStore {
    @Volatile
    private var bytes: ByteArray? = null

    override suspend fun load(): ByteArray? = bytes?.copyOf()

    override suspend fun save(bytes: ByteArray) {
        this.bytes = bytes.copyOf()
    }
}

/**
 * The records behind [MarmotManager.invitations]: read from the store once, before the first
 * change, and written after each change. Until a read succeeded nothing is written, so a store that
 * failed once does not lose what it held.
 */
internal class MarmotInvitationBook(
    private val store: () -> MarmotInvitationStore?,
) {
    private val lock = Mutex()
    private var restored = false
    private val flow = MutableStateFlow<Map<HexKey, MarmotInvitation>>(emptyMap())

    val invitations: StateFlow<Map<HexKey, MarmotInvitation>> = flow.asStateFlow()

    suspend fun restore() = lock.withLock { restoreUnlocked() }

    suspend fun get(nostrGroupId: HexKey): MarmotInvitation? =
        lock.withLock {
            restoreUnlocked()
            flow.value[nostrGroupId]
        }

    /** Applies [change] to the record of [nostrGroupId] (null: none) and saves; returns the new record. */
    suspend fun update(
        nostrGroupId: HexKey,
        change: (MarmotInvitation?) -> MarmotInvitation?,
    ): MarmotInvitation? =
        lock.withLock {
            restoreUnlocked()
            val before = flow.value[nostrGroupId]
            val after = change(before)
            if (after != before) {
                flow.value = if (after == null) flow.value - nostrGroupId else flow.value + (nostrGroupId to after)
                persistUnlocked()
            }
            after
        }

    suspend fun clear() =
        lock.withLock {
            restoreUnlocked()
            if (flow.value.isNotEmpty()) {
                flow.value = emptyMap()
                persistUnlocked()
            }
        }

    private suspend fun restoreUnlocked() {
        if (restored) return
        val s = store() ?: return
        val bytes =
            try {
                s.load()
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                Log.w(TAG, "Could not read the invitations", e)
                return
            }
        val read =
            try {
                bytes?.let { MarmotInvitationState.decode(it).invitations }.orEmpty()
            } catch (e: Exception) {
                // A blob this version cannot read is left alone: a newer version may have written it.
                Log.w(TAG, "Could not decode the invitations", e)
                return
            }
        restored = true
        // Records made while the store could not be read win over the ones read back.
        val merged = read + flow.value
        flow.value = merged
        if (merged != read) persistUnlocked()
    }

    private suspend fun persistUnlocked() {
        val s = store() ?: return
        if (!restored) return
        try {
            s.save(MarmotInvitationState(flow.value).encode())
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w(TAG, "Could not save the invitations", e)
        }
    }

    private companion object {
        const val TAG = "MarmotInvitations"
    }
}
