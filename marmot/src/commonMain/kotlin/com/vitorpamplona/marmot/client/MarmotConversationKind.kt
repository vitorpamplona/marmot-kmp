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

/**
 * Whether a group reads as a one-to-one chat or a group, as MDK classifies it for White Noise
 * (`conversation_kind` in `crates/storage-sqlite/src/app/chat_list.rs`). Nothing on the wire marks
 * a direct chat: White Noise's "new chat" is an ordinary two-member group with no name, and any
 * group in that state is one. Naming it, or adding a third account, makes it a group; two
 * clients that disagree show the same conversation as a chat on one side and a group on the other.
 */
enum class MarmotConversationKind {
    /** No name and exactly two member accounts: shown as a chat with the other person. */
    DIRECT,

    /** A named group, or one with any other number of member accounts. */
    GROUP,

    /** The member count is not known yet. */
    UNKNOWN,
    ;

    companion object {
        /**
         * The kind of a group named [name] with [memberAccounts] distinct member accounts (a person
         * with several devices counts once), or null when the count is unknown.
         */
        fun of(
            name: String?,
            memberAccounts: Int?,
        ): MarmotConversationKind {
            if (!name.isNullOrBlank()) return GROUP
            return when (memberAccounts) {
                null -> UNKNOWN
                2 -> DIRECT
                else -> GROUP
            }
        }
    }
}
