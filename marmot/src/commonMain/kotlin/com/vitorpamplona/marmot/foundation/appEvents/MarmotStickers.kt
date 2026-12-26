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

import androidx.compose.runtime.Immutable
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey

/**
 * Stickers as White Noise sends them inside a Marmot group (MDK's `AppMessageIntent::Sticker`,
 * `crates/marmot-app/src/stickers.rs`, on the Unlicense `sonar-stickers` 0.1 crate): a kind-9 chat
 * message whose content is empty and whose tags carry exactly one
 * `["sticker", "30031:<pack author>:<pack d>", "<shortcode>", "<sha256 of the image>"]`.
 *
 * The image is not in the message. It lives in the pack, a public addressable kind-30031 event
 * (format `sonar-sticker-pack-v1`) whose own `sticker` tags give each shortcode a Blossom URL and
 * the same SHA-256, which a client checks the downloaded bytes against. A message naming a pack
 * the reader cannot fetch still reads as a sticker, by its shortcode.
 */
object MarmotStickers {
    const val TAG_STICKER = "sticker"

    /** The kind of a Sonar sticker pack. */
    const val KIND_PACK = 30031

    /** One sticker a message names. */
    @Immutable
    data class Reference(
        /** The pack's author, lowercase hex. */
        val packAuthor: HexKey,
        /** The pack's `d` tag. */
        val packIdentifier: String,
        val shortcode: String,
        /** SHA-256 of the image's plaintext bytes, lowercase hex. */
        val sha256: HexKey,
    ) {
        /** `30031:<author>:<d>`, the pack's address. */
        val packCoordinate: String get() = "$KIND_PACK:$packAuthor:$packIdentifier"
    }

    /**
     * The sticker [event] sends, or null when it is not a sticker message: not kind 9, content
     * that is not empty (a text message that happens to carry a `sticker` tag is still text), no
     * `sticker` tag, more than one (MDK rejects that as ambiguous), or a tag that breaks the
     * shape (pack address, a 1..64 `[A-Za-z0-9_]` shortcode, a 64-hex SHA-256; extra fields
     * after those three are ignored, as sonar-stickers does).
     */
    fun referenceOf(event: Event): Reference? {
        if (event.kind != MarmotAppEvent.KIND_CHAT || event.content.isNotEmpty()) return null
        var found: Array<String>? = null
        for (tag in event.tags) {
            if (tag.isEmpty() || tag[0] != TAG_STICKER) continue
            if (found != null) return null
            found = tag
        }
        val tag = found ?: return null
        if (tag.size < 4) return null
        val (author, identifier) = parsePackCoordinate(tag[1]) ?: return null
        val shortcode = tag[2]
        if (!isValidShortcode(shortcode)) return null
        val sha256 = tag[3].takeIf(::isHex64)?.lowercase() ?: return null
        return Reference(author, identifier, shortcode, sha256)
    }

    /** True when [event] sends a sticker ([referenceOf]). */
    fun isSticker(event: Event): Boolean = referenceOf(event) != null

    /** `30031:<64 hex>:<1..80 of [A-Za-z0-9._-]>` as (author lowercase, identifier), or null. */
    fun parsePackCoordinate(value: String): Pair<HexKey, String>? {
        val parts = value.split(':', limit = 3)
        if (parts.size != 3 || parts[0] != KIND_PACK.toString()) return null
        if (!isHex64(parts[1])) return null
        val identifier = parts[2]
        if (identifier.isEmpty() || identifier.length > 80) return null
        if (!identifier.all { it.isAsciiLetterOrDigit() || it == '.' || it == '_' || it == '-' }) return null
        return parts[1].lowercase() to identifier
    }

    private fun isValidShortcode(value: String): Boolean = value.isNotEmpty() && value.length <= 64 && value.all { it.isAsciiLetterOrDigit() || it == '_' }

    private fun isHex64(value: String): Boolean = value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    private fun Char.isAsciiLetterOrDigit(): Boolean = this in '0'..'9' || this in 'a'..'z' || this in 'A'..'Z'
}
