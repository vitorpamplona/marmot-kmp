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
package com.vitorpamplona.marmot.features.deviceGroup

import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey

/**
 * What a device keeps, across restarts, about the devices that leave its device group
 * (`features/device-group.md` "Devices the roster no longer lists", "The removed device's slot"):
 *
 * - [keptKeys]: every slot and `tag_signature_key` a roster state it applied listed, in a device
 *   entry or a `removed` record, for [MarmotDeviceGroupManager.KEPT_KEY_SECS] after the last state
 *   that listed them, at most [MarmotDeviceGroupManager.MAX_KEPT_KEYS_PER_SLOT] per slot, so a
 *   leaf of a gone slot still reads as that slot after its `removed` record went, after a failed
 *   link, or after a branch that listed it was dropped. [KeptKey.heldAsRemoved] says a roster state
 *   held a `removed` record for the slot, after which the deciding device does not make a lone
 *   record again (MDK `held_as_removed`).
 * - [withdrawnSlots]: removals this device decided whose slot deletion a relay accepted, with when.
 *   Cleared when the roster lists the slot as a device again, so a dropped removal deletes again.
 *
 * Persisted format (API): [encode] / [decode], in the Marmot binary profile:
 *
 * ```text
 * uint8 version = 1;
 * KeptKeyV1 kept<V>;      KeptKeyV1 = opaque slot[32]; opaque key<V>; uint64 last_seen; uint8 held_as_removed
 * SlotTimeV1 withdrawn<V>; SlotTimeV1 = opaque slot[32]; uint64 at
 * ```
 *
 * Its keys are public, but which devices an account had is not: a store SHOULD encrypt it at rest.
 */
data class DeviceGroupLifecycle(
    val keptKeys: List<KeptKey> = emptyList(),
    val withdrawnSlots: List<DeviceGroupTrust.SlotTime> = emptyList(),
) {
    data class KeptKey(
        val slot: HexKey,
        val key: HexKey,
        val lastSeen: Long,
        val heldAsRemoved: Boolean,
    )

    fun encode(): ByteArray {
        val w = TlsWriter()
        w.putUint8(VERSION)
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    keptKeys.forEach {
                        a.putBytes(it.slot.hexToByteArray())
                        a.putOpaqueVarInt(it.key.hexToByteArray())
                        a.putUint64(it.lastSeen)
                        a.putUint8(if (it.heldAsRemoved) 1 else 0)
                    }
                }.toByteArray(),
        )
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    withdrawnSlots.forEach {
                        a.putBytes(it.slot.hexToByteArray())
                        a.putUint64(it.time)
                    }
                }.toByteArray(),
        )
        return w.toByteArray()
    }

    companion object {
        const val VERSION = 1

        fun decode(bytes: ByteArray): DeviceGroupLifecycle {
            val r = TlsReader(bytes)
            require(r.readUint8() == VERSION) { "unknown device-group lifecycle version" }
            val kr = TlsReader(r.readOpaqueVarInt())
            val kept = ArrayList<KeptKey>()
            while (kr.hasRemaining) {
                val slot = kr.readBytes(32).toHexKey()
                val key = kr.readOpaqueVarInt().toHexKey()
                val lastSeen = kr.readUint64()
                val held =
                    when (kr.readUint8()) {
                        0 -> false
                        1 -> true
                        else -> throw IllegalArgumentException("invalid flag")
                    }
                kept.add(KeptKey(slot, key, lastSeen, held))
            }
            val wr = TlsReader(r.readOpaqueVarInt())
            val withdrawn = ArrayList<DeviceGroupTrust.SlotTime>()
            while (wr.hasRemaining) withdrawn.add(DeviceGroupTrust.SlotTime(wr.readBytes(32).toHexKey(), wr.readUint64()))
            require(!r.hasRemaining) { "device-group lifecycle has trailing bytes" }
            return DeviceGroupLifecycle(kept, withdrawn)
        }
    }
}

/** Where a device keeps its [DeviceGroupLifecycle]. An app's implementation encrypts it at rest. */
interface DeviceGroupLifecycleStore {
    suspend fun load(): DeviceGroupLifecycle?

    suspend fun save(lifecycle: DeviceGroupLifecycle)
}

/** A [DeviceGroupLifecycleStore] in memory, for tests and headless runs. */
class InMemoryDeviceGroupLifecycleStore(
    private var lifecycle: DeviceGroupLifecycle? = null,
) : DeviceGroupLifecycleStore {
    override suspend fun load(): DeviceGroupLifecycle? = lifecycle

    override suspend fun save(lifecycle: DeviceGroupLifecycle) {
        this.lifecycle = lifecycle
    }
}

/**
 * The device group unlinked this device (`device-group.md` "On the removed device"): it acts for the
 * account no more, so `MarmotManager` refused to [what]. The device runs the account again only as a
 * new sign-in, after deleting its local state for it.
 */
class MarmotDeviceUnlinkedException(
    val what: String,
) : IllegalStateException("This device was unlinked from its account; it cannot $what")
