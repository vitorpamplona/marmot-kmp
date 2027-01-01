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
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.fastForEach
import com.vitorpamplona.quartz.nip01Core.crypto.verify
import com.vitorpamplona.quartz.nip01Core.relay.client.INostrClient
import com.vitorpamplona.quartz.nip01Core.relay.client.accessories.DONE_REASON_EOSE
import com.vitorpamplona.quartz.nip01Core.relay.client.accessories.fetchAllWithHooks
import com.vitorpamplona.quartz.nip01Core.relay.client.accessories.publishAndConfirm
import com.vitorpamplona.quartz.nip01Core.relay.filters.Filter
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.NormalizedRelayUrl
import com.vitorpamplona.quartz.nip01Core.signers.NostrSigner
import com.vitorpamplona.quartz.nip78AppData.AppSpecificDataEvent

/**
 * The backup pointer over Nostr (`transports/nostr.md` "Backup pointer"): a NIP-78 kind 30078 event
 * of the account with exactly one tag, `d` = the address, and the encrypted pointer as content, on
 * the account's NIP-65 write relays. A fetch is complete once one relay ended its stored events, and
 * [PointerFetch.Complete.everyRelay] once each relay asked did (what the writer needs, MDK
 * `read_backup_pointer`); of the versions received the largest `created_at` stands, then the lowest id.
 */
class NostrBackupPointerTransport(
    private val client: INostrClient,
    private val signer: NostrSigner,
    /** The account's NIP-65 write relays. */
    private val relays: suspend () -> Set<NormalizedRelayUrl>,
    private val idleTimeoutMs: Long = 10_000L,
) : BackupPointerTransport {
    override suspend fun fetch(address: HexKey): PointerFetch {
        val targets = relays()
        if (targets.isEmpty()) return PointerFetch.Incomplete
        val filter = Filter(authors = listOf(signer.pubKey), kinds = listOf(AppSpecificDataEvent.KIND), tags = mapOf("d" to listOf(address)))
        val found = ArrayList<Event>()
        val result =
            client.fetchAllWithHooks(filters = targets.associateWith { listOf(filter) }, idleTimeoutMs = idleTimeoutMs) { _, event ->
                if (isPointer(event, signer.pubKey, address) && event.verify()) found.add(event)
                true
            }
        if (!result.anyRelayServed) return PointerFetch.Incomplete
        val everyRelay = everyRelayServed(targets, result.doneReasons)
        val standing = standing(found) ?: return PointerFetch.Complete(null, null, everyRelay)
        return PointerFetch.Complete(standing.content, standing.createdAt, everyRelay)
    }

    override suspend fun publish(
        address: HexKey,
        content: String,
        createdAt: Long,
    ): Boolean {
        val targets = relays()
        if (targets.isEmpty()) return false
        val event = signer.sign(template(address, content, createdAt))
        return client.publishAndConfirm(event, targets, untilFirstAccept = true)
    }

    companion object {
        fun template(
            address: HexKey,
            content: String,
            createdAt: Long,
        ) = AppSpecificDataEvent.build(address, content, createdAt)

        /**
         * The account's kind 30078 with exactly one `d` tag, naming [address]. Other tags are ignored: a
         * signer may add its own (Amethyst's adds `client`).
         */
        fun isPointer(
            event: Event,
            account: HexKey,
            address: HexKey,
        ): Boolean {
            if (event.kind != AppSpecificDataEvent.KIND || event.pubKey != account) return false
            var dTag: Array<String>? = null
            event.tags.fastForEach { tag ->
                if (tag.isNotEmpty() && tag[0] == "d") {
                    if (dTag != null) return false
                    dTag = tag
                }
            }
            return dTag.let { it != null && it.size >= 2 && it[1] == address }
        }

        /** Whether each relay of [targets] ended its stored events (EOSE), not merely one of them. */
        fun everyRelayServed(
            targets: Set<NormalizedRelayUrl>,
            doneReasons: Map<NormalizedRelayUrl, String>,
        ): Boolean = targets.isNotEmpty() && targets.all { doneReasons[it] == DONE_REASON_EOSE }

        /** NIP-01's order for replaceable events: the largest `created_at`, then the lowest id. */
        fun standing(events: List<Event>): Event? = events.minWithOrNull(compareByDescending<Event> { it.createdAt }.thenBy { it.id })
    }
}
