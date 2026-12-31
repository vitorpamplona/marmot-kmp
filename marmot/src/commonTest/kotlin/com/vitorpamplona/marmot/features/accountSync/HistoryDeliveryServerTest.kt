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

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The Blossom servers a history delivery names, against MDK 0.24.0 (`history_delivery.rs`
 * `blossom_server_is_valid`, `a_delivery_names_one_to_four_distinct_normalized_server_urls`): a server
 * is named in its WHATWG serialization, so `https://blossom.example` goes out as
 * `https://blossom.example/`; MDK refuses a delivery that names the other form.
 */
class HistoryDeliveryServerTest {
    private val slot = "aa".repeat(32)

    @Test
    fun aServerIsNamedInItsNormalizedForm() {
        assertEquals("https://blossom.example/", HistoryDelivery.normalizeServer("https://blossom.example"))
        assertEquals("https://blossom.example/", HistoryDelivery.normalizeServer(" https://Blossom.example:443 "))
        assertEquals("http://127.0.0.1:3000/", HistoryDelivery.normalizeServer("http://127.0.0.1:3000"))
        assertEquals("https://blossom.example/media/", HistoryDelivery.normalizeServer("https://blossom.example/media/"))
        for (refused in listOf("", "https://blossom.example/?q=1", "https://blossom.example/#f", "https://user:pass@blossom.example/", "wss://blossom.example/", "file:///blossom")) {
            assertNull(HistoryDelivery.normalizeServer(refused), refused)
        }
        assertEquals(
            listOf("https://a.example/", "https://b.example/"),
            HistoryDelivery.serversToName(listOf("https://a.example", "https://a.example/", "ftp://x.example/", "https://b.example/")),
        )
    }

    @Test
    fun aDeliveryNamesOnlyNormalizedServers() {
        for (accepted in listOf("https://blossom.example/", "https://blossom.example/media/", "https://b.example:8443/", "http://127.0.0.1:3000/")) {
            assertTrue(HistoryDelivery.isServerUrl(accepted), accepted)
        }
        for (refused in listOf("https://blossom.example", "https://Blossom.example/", " https://blossom.example/", "https://blossom.example/?q=1", "")) {
            assertFalse(HistoryDelivery.isServerUrl(refused), refused)
        }
    }

    @Test
    fun aDeliveryNamingTheOtherFormStillReads() {
        val content = """{"v":1,"from":"$slot","to":"$slot","chat":"0102","sealed":"AAAA","blossom":["https://blossom.example"]}"""
        val delivery = assertNotNull(HistoryDelivery.parse(content))
        assertEquals(listOf("https://blossom.example/"), delivery.blossom)
        assertTrue(delivery.content().endsWith(""""blossom":["https://blossom.example/"]}"""))
    }
}
