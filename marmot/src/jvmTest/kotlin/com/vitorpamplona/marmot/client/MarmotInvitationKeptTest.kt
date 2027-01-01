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
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * A chat this device already held keeps its invitation answer when it is reset out of sync and an
 * admin adds the device back: the new Welcome is no new invitation to ask about.
 */
class MarmotInvitationKeptTest {
    private val nostrGroupId = "6".repeat(64)
    private val relays = listOf("wss://relay.invalid")

    private class Member {
        val signer = NostrSignerInternal(KeyPair())
        val manager = MarmotManager(signer, SnapshotStateStore(), SnapshotMessageStore(), SnapshotBundleStore(), publisher = ACCEPTING_RELAY)
        val pubKey get() = signer.pubKey
    }

    private suspend fun invite(
        admin: Member,
        member: Member,
    ) {
        val keyPackage = member.manager.generateKeyPackageEvent(relays = emptyList())
        val selected = KeyPackageUtils.selectAllForInvite(listOf(keyPackage), member.pubKey)
        val (_, welcomes) = admin.manager.addMembers(nostrGroupId, selected, emptyList())
        assertIs<MarmotIngestResult.JoinedGroup>(member.manager.ingest(welcomes.single().giftWrapEvent))
    }

    private suspend fun removeAndReAdd(
        admin: Member,
        member: Member,
    ) {
        val leaf = assertNotNull(admin.manager.leafIndexOf(nostrGroupId, member.pubKey))
        admin.manager.removeMember(nostrGroupId, leaf)
        invite(admin, member)
    }

    @Test
    fun anAcceptedChatResetAndAddedBackStaysAccepted() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            alice.manager.createCurrentProfileGroup(nostrGroupId, relays, GroupProfileV1("kept", ""))
            invite(alice, bob)
            assertTrue(assertNotNull(bob.manager.invitation(nostrGroupId)).isPending)
            bob.manager.acceptInvitation(nostrGroupId)

            bob.manager.resetOutOfSyncGroup(nostrGroupId)
            removeAndReAdd(alice, bob)
            assertEquals(MarmotInvitation.State.ACCEPTED, assertNotNull(bob.manager.invitation(nostrGroupId)).state)
        }

    @Test
    fun aChatFoundedHereResetAndAddedBackIsNoInvitation() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            bob.manager.createCurrentProfileGroup(nostrGroupId, relays, GroupProfileV1("mine", ""), additionalAdmins = listOf(alice.pubKey.hexToByteArray()))
            invite(bob, alice)

            bob.manager.resetOutOfSyncGroup(nostrGroupId)
            // The founder is an admin, so its stale leaf stays; the re-add is a new leaf for this device.
            invite(alice, bob)
            assertFalse(bob.manager.invitation(nostrGroupId)?.isPending ?: false, "the founder is not asked about its own chat")
        }
}
