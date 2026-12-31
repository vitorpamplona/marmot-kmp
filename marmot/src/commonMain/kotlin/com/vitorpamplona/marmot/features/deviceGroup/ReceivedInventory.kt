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
 * The post-link chat inventory (kind 477, `device-group.md` "Post-link chat inventory") this new
 * device received from its approver, kept across restarts so "N chats still on their way" and
 * "N chats stayed on your other devices" survive one.
 *
 * Persisted format (API), version 1: `uint8 version; uint64 revision; uint64 total; uint64 closed;
 * uint64 expires_at; opaque tokens<V> { opaque token<V> }*`. Frozen in `DeviceGroupSignInsTest`.
 */
data class ReceivedInventory(
    val revision: Long,
    val total: Long,
    val closed: Long,
    val expiresAt: Long,
    val tokens: Set<HexKey>,
) {
    fun encode(): ByteArray {
        val w = TlsWriter()
        w.putUint8(VERSION)
        w.putUint64(revision)
        w.putUint64(total)
        w.putUint64(closed)
        w.putUint64(expiresAt)
        w.putOpaqueVarInt(TlsWriter().also { a -> tokens.sorted().forEach { a.putOpaqueVarInt(it.hexToByteArray()) } }.toByteArray())
        return w.toByteArray()
    }

    companion object {
        const val VERSION = 1

        fun decode(bytes: ByteArray): ReceivedInventory {
            val r = TlsReader(bytes)
            require(r.readUint8() == VERSION) { "unknown inventory version" }
            val revision = r.readUint64()
            val total = r.readUint64()
            val closed = r.readUint64()
            val expiresAt = r.readUint64()
            val tr = TlsReader(r.readOpaqueVarInt())
            val tokens = LinkedHashSet<HexKey>()
            while (tr.hasRemaining) tokens.add(tr.readOpaqueVarInt().toHexKey())
            require(!r.hasRemaining) { "inventory has trailing bytes" }
            return ReceivedInventory(revision, total, closed, expiresAt, tokens)
        }
    }
}

/** Where a new device keeps the [ReceivedInventory] it was sent; null clears it. Encrypt at rest. */
interface ReceivedInventoryStore {
    suspend fun load(): ReceivedInventory?

    suspend fun save(inventory: ReceivedInventory?)
}
