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
 * The sender claims of the trusted device group's recent epochs (`device-group.md` "Receiving": the
 * sending leaf is read "as it was in the epoch the message was sent in"), so an app event of an older
 * epoch whose secrets the device still holds reads its sender after a restart too. Each epoch maps the
 * leaf indices whose device tag read as a device to that device's slot.
 *
 * Persisted format (API): [encode] / [decode], in the Marmot binary profile:
 *
 * ```text
 * uint8 version = 1;
 * opaque nostr_group_id<V>;     // the device group the epochs are of
 * EpochV1 epochs<V>;            EpochV1 = uint64 epoch; ClaimV1 claims<V>
 *                               ClaimV1 = uint32 leaf_index; opaque slot[32]
 * ```
 *
 * Epochs are written oldest first, claims by leaf index. It names which leaf is which of the
 * account's devices: a store SHOULD encrypt it at rest like the other device-group records.
 */
data class DeviceGroupEpochClaims(
    val nostrGroupId: HexKey,
    val epochs: List<Epoch>,
) {
    data class Epoch(
        val epoch: Long,
        val claims: Map<Int, HexKey>,
    )

    fun encode(): ByteArray {
        val w = TlsWriter()
        w.putUint8(VERSION)
        w.putOpaqueVarInt(nostrGroupId.hexToByteArray())
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    epochs.forEach { e ->
                        a.putUint64(e.epoch)
                        a.putOpaqueVarInt(
                            TlsWriter()
                                .also { c ->
                                    e.claims.entries.sortedBy { it.key }.forEach {
                                        c.putUint32(it.key.toLong())
                                        c.putBytes(it.value.hexToByteArray())
                                    }
                                }.toByteArray(),
                        )
                    }
                }.toByteArray(),
        )
        return w.toByteArray()
    }

    companion object {
        const val VERSION = 1

        fun decode(bytes: ByteArray): DeviceGroupEpochClaims {
            val r = TlsReader(bytes)
            require(r.readUint8() == VERSION) { "unknown device-group epoch claims version" }
            val group = r.readOpaqueVarInt().toHexKey()
            val er = TlsReader(r.readOpaqueVarInt())
            val epochs = ArrayList<Epoch>()
            while (er.hasRemaining) {
                val epoch = er.readUint64()
                val cr = TlsReader(er.readOpaqueVarInt())
                val claims = LinkedHashMap<Int, HexKey>()
                while (cr.hasRemaining) {
                    val leaf = cr.readUint32()
                    require(leaf <= Int.MAX_VALUE) { "leaf index out of range" }
                    claims[leaf.toInt()] = cr.readBytes(32).toHexKey()
                }
                epochs.add(Epoch(epoch, claims))
            }
            require(!r.hasRemaining) { "device-group epoch claims have trailing bytes" }
            return DeviceGroupEpochClaims(group, epochs)
        }
    }
}

/** Where a device keeps its [DeviceGroupEpochClaims]. An app's implementation encrypts it at rest. */
interface DeviceGroupEpochClaimsStore {
    suspend fun load(): DeviceGroupEpochClaims?

    /** Saves [claims]; null forgets them (the device left, reset or moved its device group). */
    suspend fun save(claims: DeviceGroupEpochClaims?)
}

/** A [DeviceGroupEpochClaimsStore] in memory, for tests and headless runs. */
class InMemoryDeviceGroupEpochClaimsStore(
    private var claims: DeviceGroupEpochClaims? = null,
) : DeviceGroupEpochClaimsStore {
    override suspend fun load(): DeviceGroupEpochClaims? = claims

    override suspend fun save(claims: DeviceGroupEpochClaims?) {
        this.claims = claims
    }
}
