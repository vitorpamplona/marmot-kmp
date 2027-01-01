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

import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.NormalizedRelayUrl
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NostrBackupPointerTransportTest {
    private val account = "a1".repeat(32)
    private val address = "b2".repeat(32)

    private fun pointer(vararg tags: Array<String>) = Event("c3".repeat(32), account, 1L, 30078, arrayOf(*tags), "x", "d4".repeat(64))

    /** A signer may add tags of its own (Amethyst adds `client`): the pointer is the one `d` tag naming the address. */
    @Test
    fun aPointerIsTheOneDTagNamingTheAddressWhateverElseItCarries() {
        assertTrue(NostrBackupPointerTransport.isPointer(pointer(arrayOf("d", address)), account, address))
        assertTrue(NostrBackupPointerTransport.isPointer(pointer(arrayOf("d", address), arrayOf("client", "Amethyst")), account, address))
        assertFalse(NostrBackupPointerTransport.isPointer(pointer(arrayOf("d", address), arrayOf("d", address)), account, address))
        assertFalse(NostrBackupPointerTransport.isPointer(pointer(arrayOf("d", "e5".repeat(32))), account, address))
        assertFalse(NostrBackupPointerTransport.isPointer(pointer(arrayOf("client", "Amethyst")), account, address))
        assertFalse(NostrBackupPointerTransport.isPointer(pointer(arrayOf("d", address)), "f6".repeat(32), address))
    }

    /** The writer's view is complete only when every relay asked ended its stored events: one relay's EOSE is not enough. */
    @Test
    fun everyRelayMustEndItsStoredEventsForAFullView() {
        val a = NormalizedRelayUrl("wss://a.example/")
        val b = NormalizedRelayUrl("wss://b.example/")
        assertTrue(NostrBackupPointerTransport.everyRelayServed(setOf(a, b), mapOf(a to "eose", b to "eose")))
        assertFalse(NostrBackupPointerTransport.everyRelayServed(setOf(a, b), mapOf(a to "eose")))
        assertFalse(NostrBackupPointerTransport.everyRelayServed(setOf(a, b), mapOf(a to "eose", b to "closed:error")))
        assertFalse(NostrBackupPointerTransport.everyRelayServed(emptySet(), emptyMap()))
    }
}
