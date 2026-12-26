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
package com.vitorpamplona.marmot.foundation.appEvents

import com.vitorpamplona.quartz.nip01Core.core.Event
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** The sticker message MDK builds (`sticker_intent_builds_sonar_kind_nine_tag`) and what is not one. */
class MarmotStickersTest {
    private val author = "ab".repeat(32)
    private val hash = "11".repeat(32)

    private fun message(
        vararg tags: Array<String>,
        kind: Int = MarmotAppEvent.KIND_CHAT,
        content: String = "",
    ) = Event("1".repeat(64), "c".repeat(64), 100, kind, arrayOf(*tags), content, "")

    @Test
    fun readsMdksStickerMessage() {
        val ref = assertNotNull(MarmotStickers.referenceOf(message(arrayOf("sticker", "30031:$author:cats", "wave", hash))))
        assertEquals(author, ref.packAuthor)
        assertEquals("cats", ref.packIdentifier)
        assertEquals("wave", ref.shortcode)
        assertEquals(hash, ref.sha256)
        assertEquals("30031:$author:cats", ref.packCoordinate)
    }

    @Test
    fun normalizesHexCaseAndIgnoresExtraFields() {
        val ref = assertNotNull(MarmotStickers.referenceOf(message(arrayOf("sticker", "30031:${author.uppercase()}:cats", "wave", hash.uppercase(), "extra"))))
        assertEquals(author, ref.packAuthor)
        assertEquals(hash, ref.sha256)
    }

    @Test
    fun rejectsWhatMdkRejects() {
        val good = arrayOf("sticker", "30031:$author:cats", "wave", hash)
        assertNull(MarmotStickers.referenceOf(message(good, good)), "two sticker tags are ambiguous")
        assertNull(MarmotStickers.referenceOf(message(arrayOf("sticker", "other"))))
        assertNull(MarmotStickers.referenceOf(message(arrayOf("sticker", "30030:$author:cats", "wave", hash))), "an emoji set is not a pack")
        assertNull(MarmotStickers.referenceOf(message(arrayOf("sticker", "30031:$author:c ats", "wave", hash))))
        assertNull(MarmotStickers.referenceOf(message(arrayOf("sticker", "30031:$author:cats", "wa-ve", hash))))
        assertNull(MarmotStickers.referenceOf(message(arrayOf("sticker", "30031:$author:cats", "wave", "11"))))
        assertNull(MarmotStickers.referenceOf(message(good, kind = MarmotAppEvent.KIND_EDIT)), "only a chat message")
        assertNull(MarmotStickers.referenceOf(message(arrayOf("imeta", "url x"))))
    }

    @Test
    fun aTextMessageWithAStickerTagIsText() {
        val good = arrayOf("sticker", "30031:$author:cats", "wave", hash)
        assertNull(MarmotStickers.referenceOf(message(good, content = "hello")), "a sticker message has empty content")
        assertNull(MarmotStickers.referenceOf(message(good, content = " ")))
    }
}
