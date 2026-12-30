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

import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails

/** [DeviceGroupMembership]'s bytes are a persisted format: version 1's layout is frozen here. */
class DeviceGroupMembershipRecordTest {
    private val now = 1_800_000_000L

    private val full =
        DeviceGroupMembership(
            links = listOf(DeviceGroupMembership.Link("01".repeat(32), "02".repeat(32), now)),
            inventories = listOf(DeviceGroupMembership.Inventory("01".repeat(32), "02".repeat(32), 3, "03".repeat(32), now, 7200)),
            requestsSent = listOf(DeviceGroupMembership.Request("01".repeat(32), 1, now)),
            requestsAnswered = listOf(DeviceGroupMembership.Request("04".repeat(32), 3, now + 1)),
            selfRemoved = listOf(DeviceGroupMembership.SelfRemoved("05".repeat(16), "04".repeat(32))),
            stashed = listOf(DeviceGroupMembership.Stashed("04".repeat(32), "06".repeat(32), "07".repeat(32), now + 86400, "AQ==")),
        )

    @Test
    fun anEmptyRecordIsAVersionByteAndSixEmptyLists() {
        assertEquals("01" + "00".repeat(6), DeviceGroupMembership().encode().toHexKey())
        assertEquals(DeviceGroupMembership(), DeviceGroupMembership.decode(DeviceGroupMembership().encode()))
    }

    @Test
    fun version1sLayoutIsFrozen() {
        // Version, then each list as opaque<V>: links (slot, opaque ref, u64 made_at); inventories
        // (slot, opaque link, u64 revision, 32-byte digest, u64 sent_at, u64 interval); requests sent and
        // answered (slot, u16 suite, u64 at); departures (opaque chat id, slot); held Welcomes (from
        // slot, opaque chat, opaque ref, u64 not_after, opaque content).
        val frozen =
            "0140490101010101010101010101010101010101010101010101010101010101010101200202020202020202020202020202020202020202020202020202020202020202000000006b49d200" +
                "4079010101010101010101010101010101010101010101010101010101010101010120020202020202020202020202020202020202020202020202020202020202020200000000000000030303030303030303030303030303030303030303030303030303030303030303000000006b49d2000000000000001c20" +
                "2a01010101010101010101010101010101010101010101010101010101010101010001000000006b49d200" +
                "2a04040404040404040404040404040404040404040404040404040404040404040003000000006b49d201" +
                "3110050505050505050505050505050505050404040404040404040404040404040404040404040404040404040404040404" +
                "406f0404040404040404040404040404040404040404040404040404040404040404200606060606060606060606060606060606060606060606060606060606060606200707070707070707070707070707070707070707070707070707070707070707000000006b4b23800441513d3d"
        assertEquals(frozen, full.encode().toHexKey())
        assertEquals(full, DeviceGroupMembership.decode(full.encode()))
    }

    @Test
    fun anotherVersionOrTrailingBytesDoNotDecode() {
        assertFails { DeviceGroupMembership.decode(full.encode() + byteArrayOf(0)) }
        assertFails { DeviceGroupMembership.decode(full.encode().also { it[0] = 2 }) }
    }
}
