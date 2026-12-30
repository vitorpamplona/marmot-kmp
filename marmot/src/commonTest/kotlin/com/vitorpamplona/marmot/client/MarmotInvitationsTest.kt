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

import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class MarmotInvitationsTest {
    private val pending = MarmotInvitation("0102", "11".repeat(32), null, 1_800_000_000L, MarmotInvitation.State.PENDING)
    private val accepted = MarmotInvitation("ab".repeat(32), null, "22".repeat(32), 1_800_000_100L, MarmotInvitation.State.ACCEPTED, acceptedOnOtherDevice = true)

    @Test
    fun version1BytesAreFrozen() {
        // Persisted format: a device that saved these bytes must read them back in every later version.
        val v1 = "012f020102" + "01" + "11".repeat(32) + "00" + "000000006b49d200" + "00" + "00"
        assertEquals(v1, MarmotInvitationState(mapOf(pending.nostrGroupId to pending)).encode().toHexKey())
        assertEquals(mapOf(pending.nostrGroupId to pending), MarmotInvitationState.decode(v1.hexToByteArray()).invitations)
    }

    @Test
    fun roundTripsEveryField() {
        val state = MarmotInvitationState(mapOf(pending.nostrGroupId to pending, accepted.nostrGroupId to accepted))
        assertEquals(state, MarmotInvitationState.decode(state.encode()))
    }

    @Test
    fun refusesAnUnknownVersionOrTrailingBytes() {
        assertFailsWith<IllegalArgumentException> { MarmotInvitationState.decode("0200".hexToByteArray()) }
        assertFailsWith<IllegalArgumentException> { MarmotInvitationState.decode("010000".hexToByteArray()) }
    }

    @Test
    fun theBookKeepsWhatAFailedReadWouldHaveLost() =
        runTest {
            val store = InMemoryMarmotInvitationStore()
            store.save(MarmotInvitationState(mapOf(accepted.nostrGroupId to accepted)).encode())
            var failing = true
            val flaky =
                object : MarmotInvitationStore {
                    override suspend fun load(): ByteArray? = if (failing) throw IllegalStateException("locked") else store.load()

                    override suspend fun save(bytes: ByteArray) = store.save(bytes)
                }
            val book = MarmotInvitationBook { flaky }
            // Written while the store cannot be read: kept in memory, the saved one left alone.
            book.update(pending.nostrGroupId) { pending }
            assertEquals(setOf(accepted.nostrGroupId), MarmotInvitationState.decode(store.load()!!).invitations.keys)
            failing = false
            book.restore()
            assertEquals(setOf(pending.nostrGroupId, accepted.nostrGroupId), book.invitations.value.keys)
            assertEquals(book.invitations.value, MarmotInvitationState.decode(store.load()!!).invitations)
            book.update(pending.nostrGroupId) { null }
            assertTrue(pending.nostrGroupId !in MarmotInvitationState.decode(store.load()!!).invitations)
        }
}
