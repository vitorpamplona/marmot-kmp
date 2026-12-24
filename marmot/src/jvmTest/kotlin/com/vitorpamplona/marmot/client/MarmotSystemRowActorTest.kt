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

import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.foundation.appEvents.MarmotAppEvent
import com.vitorpamplona.marmot.foundation.appEvents.MarmotSystemEvent
import com.vitorpamplona.marmot.foundation.appEvents.MarmotSystemType
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * A system row a member derives from someone else's Commit names that committer, so "Alice added
 * Carol" and "Alice renamed the group" read that way at every member, not "Carol joined" or "The
 * group was renamed". The row itself stays this client's derivation, authored by its own account.
 */
class MarmotSystemRowActorTest {
    private val nostrGroupId = "1".repeat(64)

    private class Fixture {
        val signer = NostrSignerInternal(KeyPair())
        val manager = MarmotManager(signer, SnapshotStateStore(), SnapshotMessageStore(), SnapshotBundleStore(), publisher = ACCEPTING_RELAY)

        suspend fun rows(groupId: String): List<Pair<Event, MarmotSystemEvent>> =
            manager
                .loadStoredMessages(groupId)
                .mapNotNull { Event.fromJsonOrNull(it) }
                .filter { it.kind == MarmotAppEvent.KIND_SYSTEM }
                .mapNotNull { e -> MarmotSystemEvent.fromAppEvent(MarmotAppEvent.fromEvent(e))?.let { e to it } }
    }

    @Test
    fun `rows derived from another member's commits name that member as the actor`() =
        runBlocking {
            val alice = Fixture()
            val bob = Fixture()
            val carol = Fixture()
            alice.manager.createCurrentProfileGroup(
                nostrGroupId = nostrGroupId,
                relays = listOf("wss://relay.invalid"),
                profile = GroupProfileV1("before", "old description"),
            )
            val (_, bobWelcome) = alice.manager.addMember(nostrGroupId, bob.manager.generateKeyPackageEvent(relays = emptyList()), emptyList())
            bob.manager.ingest(bobWelcome!!.giftWrapEvent)
            // Bob's first look establishes his baseline.
            bob.manager.syncGroupSystemRows(nostrGroupId)

            val (addCarol, _) = alice.manager.addMember(nostrGroupId, carol.manager.generateKeyPackageEvent(relays = emptyList()), emptyList())
            assertIs<MarmotIngestResult.Commit>(bob.manager.ingest(addCarol!!.signedEvent))
            assertIs<MarmotIngestResult.Commit>(bob.manager.ingest(alice.manager.setGroupProfile(nostrGroupId, "after", "old description").signedEvent))
            assertIs<MarmotIngestResult.Commit>(bob.manager.ingest(alice.manager.setGroupProfile(nostrGroupId, "after", "new description").signedEvent))
            assertIs<MarmotIngestResult.Commit>(bob.manager.ingest(alice.manager.setMessageRetention(nostrGroupId, 3600uL).signedEvent))

            val rows = bob.rows(nostrGroupId)
            assertEquals(
                listOf(
                    MarmotSystemType.MEMBER_ADDED,
                    MarmotSystemType.GROUP_RENAMED,
                    MarmotSystemType.GROUP_DESCRIPTION_CHANGED,
                    MarmotSystemType.DISAPPEARING_TIMER_CHANGED,
                ),
                rows.map { it.second.systemType },
            )
            assertTrue(rows.all { it.second.actor == alice.signer.pubKey }, "every row names Alice: ${rows.map { it.second.actor }}")
            assertTrue(rows.all { it.first.pubKey == bob.signer.pubKey }, "the rows are Bob's own derivation, so his timeline shows them")
            assertEquals(carol.signer.pubKey, rows[0].second.subject)
            assertEquals(3600L, rows[3].second.newRetentionSeconds)
            assertEquals(0L, rows[3].second.oldRetentionSeconds)
        }

    @Test
    fun `the creator sees a row for the first member it adds`() =
        runBlocking {
            val alice = Fixture()
            val bob = Fixture()
            val carol = Fixture()
            alice.manager.createCurrentProfileGroup(
                nostrGroupId = nostrGroupId,
                relays = listOf("wss://relay.invalid"),
                profile = GroupProfileV1("named from the start", ""),
            )
            alice.manager.addMember(nostrGroupId, bob.manager.generateKeyPackageEvent(relays = emptyList()), emptyList())
            alice.manager.addMember(nostrGroupId, carol.manager.generateKeyPackageEvent(relays = emptyList()), emptyList())

            val rows = alice.rows(nostrGroupId).map { it.second }
            // The founding Add is a real change: Bob was not in the one-member group Alice made.
            // The name was there from the start, so there is no rename row.
            assertEquals(
                listOf(MarmotSystemType.MEMBER_ADDED to bob.signer.pubKey, MarmotSystemType.MEMBER_ADDED to carol.signer.pubKey),
                rows.map { it.systemType to it.subject },
            )
            assertTrue(rows.all { it.actor == alice.signer.pubKey })
        }

    @Test
    fun `a legacy group's creator sees a row for the first member it adds`() =
        runBlocking {
            val alice = Fixture()
            val bob = Fixture()
            alice.manager.createGroup(nostrGroupId)
            alice.manager.addMember(nostrGroupId, bob.manager.generateKeyPackageEvent(relays = emptyList()), emptyList())

            val rows = alice.rows(nostrGroupId).map { it.second }
            assertEquals(listOf(MarmotSystemType.MEMBER_ADDED to bob.signer.pubKey), rows.map { it.systemType to it.subject })
        }
}
