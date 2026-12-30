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
 * What a device keeps, across restarts, about adding its siblings to chats and being added to them
 * (`features/device-group.md` "Private sibling Add admission", "Adding the new device to chats",
 * "Post-link chat inventory", "Private KeyPackages", "Receiving a sibling Welcome"). Kept apart from
 * [DeviceGroupTrust] so the two records version independently.
 *
 * Persisted format (API): [encode] / [decode], version 1, in the Marmot binary profile; the layout is
 * written out in `plans/2026-11-21-device-groups.md` ("Chat membership record"). It holds sibling
 * Welcomes, so a store encrypts it at rest.
 */
data class DeviceGroupMembership(
    /** The links this device approved: the confirmed KeyPackageRef, and when this device found the link made. */
    val links: List<Link> = emptyList(),
    /** The post-link inventories this device sent (kind 477), one per new device. */
    val inventories: List<Inventory> = emptyList(),
    /** When this device last asked each sibling for private KeyPackages of a ciphersuite (kind 459). */
    val requestsSent: List<Request> = emptyList(),
    /** When each sibling last asked this device for a ciphersuite: the stock counts only what was handed over since. */
    val requestsAnswered: List<Request> = emptyList(),
    /** Siblings that left a chat through their own SelfRemove, by the chat's MLS group id. */
    val selfRemoved: List<SelfRemoved> = emptyList(),
    /** Sibling Welcomes into a chat this device still held a copy of, kept until that copy is gone. */
    val stashed: List<Stashed> = emptyList(),
) {
    data class Link(
        val slot: HexKey,
        /** The `KeyPackageRef` the pairing confirmed, which the inventory's `link` names even after a fresh announcement. */
        val keyPackageRef: HexKey,
        /** When the link was made, on its approval's clock; 0 until then. */
        val madeAt: Long,
    )

    data class Inventory(
        val slot: HexKey,
        /** The link the inventory reports for. */
        val link: HexKey,
        val revision: Long,
        /** SHA-256 of what the revision reports (tokens, total, closed), 32 bytes: a change is a new revision. */
        val digest: HexKey,
        val sentAt: Long,
        /** How long after [sentAt] the same revision goes out again: an hour, doubling to a day. */
        val interval: Long,
    )

    data class Request(
        val slot: HexKey,
        val ciphersuite: Int,
        val at: Long,
    )

    data class SelfRemoved(
        /** The chat's MLS group id. */
        val chat: HexKey,
        val slot: HexKey,
    )

    data class Stashed(
        val fromSlot: HexKey,
        /** The chat the Welcome joins, as the copy this device still held named it. */
        val nostrGroupId: HexKey,
        val keyPackageRef: HexKey,
        /** The private KeyPackage's `not_after`: the Welcome goes then. */
        val notAfter: Long,
        /** The kind 461 content, exactly as it arrived. */
        val content: String,
    )

    fun encode(): ByteArray {
        val w = TlsWriter()
        w.putUint8(VERSION)
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    links.forEach {
                        a.putBytes(it.slot.hexToByteArray())
                        a.putOpaqueVarInt(it.keyPackageRef.hexToByteArray())
                        a.putUint64(it.madeAt)
                    }
                }.toByteArray(),
        )
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    inventories.forEach {
                        a.putBytes(it.slot.hexToByteArray())
                        a.putOpaqueVarInt(it.link.hexToByteArray())
                        a.putUint64(it.revision)
                        a.putBytes(it.digest.hexToByteArray())
                        a.putUint64(it.sentAt)
                        a.putUint64(it.interval)
                    }
                }.toByteArray(),
        )
        putRequests(w, requestsSent)
        putRequests(w, requestsAnswered)
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    selfRemoved.forEach {
                        a.putOpaqueVarInt(it.chat.hexToByteArray())
                        a.putBytes(it.slot.hexToByteArray())
                    }
                }.toByteArray(),
        )
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    stashed.forEach {
                        a.putBytes(it.fromSlot.hexToByteArray())
                        a.putOpaqueVarInt(it.nostrGroupId.hexToByteArray())
                        a.putOpaqueVarInt(it.keyPackageRef.hexToByteArray())
                        a.putUint64(it.notAfter)
                        a.putOpaqueVarInt(it.content.encodeToByteArray())
                    }
                }.toByteArray(),
        )
        return w.toByteArray()
    }

    companion object {
        const val VERSION = 1

        private fun putRequests(
            w: TlsWriter,
            list: List<Request>,
        ) {
            w.putOpaqueVarInt(
                TlsWriter()
                    .also { a ->
                        list.forEach {
                            a.putBytes(it.slot.hexToByteArray())
                            a.putUint16(it.ciphersuite)
                            a.putUint64(it.at)
                        }
                    }.toByteArray(),
            )
        }

        private fun readRequests(r: TlsReader): List<Request> {
            val a = TlsReader(r.readOpaqueVarInt())
            val out = ArrayList<Request>()
            while (a.hasRemaining) out.add(Request(a.readBytes(32).toHexKey(), a.readUint16(), a.readUint64()))
            return out
        }

        fun decode(bytes: ByteArray): DeviceGroupMembership {
            val r = TlsReader(bytes)
            require(r.readUint8() == VERSION) { "unknown device-group membership version" }
            val lr = TlsReader(r.readOpaqueVarInt())
            val links = ArrayList<Link>()
            while (lr.hasRemaining) links.add(Link(lr.readBytes(32).toHexKey(), lr.readOpaqueVarInt().toHexKey(), lr.readUint64()))
            val ir = TlsReader(r.readOpaqueVarInt())
            val inventories = ArrayList<Inventory>()
            while (ir.hasRemaining) inventories.add(Inventory(ir.readBytes(32).toHexKey(), ir.readOpaqueVarInt().toHexKey(), ir.readUint64(), ir.readBytes(32).toHexKey(), ir.readUint64(), ir.readUint64()))
            val sent = readRequests(r)
            val answered = readRequests(r)
            val sr = TlsReader(r.readOpaqueVarInt())
            val selfRemoved = ArrayList<SelfRemoved>()
            while (sr.hasRemaining) selfRemoved.add(SelfRemoved(sr.readOpaqueVarInt().toHexKey(), sr.readBytes(32).toHexKey()))
            val st = TlsReader(r.readOpaqueVarInt())
            val stashed = ArrayList<Stashed>()
            while (st.hasRemaining) stashed.add(Stashed(st.readBytes(32).toHexKey(), st.readOpaqueVarInt().toHexKey(), st.readOpaqueVarInt().toHexKey(), st.readUint64(), st.readOpaqueVarInt().decodeToString(throwOnInvalidSequence = true)))
            require(!r.hasRemaining) { "device-group membership has trailing bytes" }
            return DeviceGroupMembership(links, inventories, sent, answered, selfRemoved, stashed)
        }
    }
}

/** Where a device keeps its [DeviceGroupMembership]. An app's implementation encrypts it at rest. */
interface DeviceGroupMembershipStore {
    suspend fun load(): DeviceGroupMembership?

    suspend fun save(membership: DeviceGroupMembership)
}

/** A [DeviceGroupMembershipStore] in memory, for tests and headless runs. */
class InMemoryDeviceGroupMembershipStore(
    private var membership: DeviceGroupMembership? = null,
) : DeviceGroupMembershipStore {
    override suspend fun load(): DeviceGroupMembership? = membership

    override suspend fun save(membership: DeviceGroupMembership) {
        this.membership = membership
    }
}
