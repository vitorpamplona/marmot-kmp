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

import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * A Welcome delivery naming a KeyPackage of this account that this device never held is meant for
 * another of its devices, perhaps a new sign-in: MDK 0.24.0 nudges its sign-in check on it (`sync.rs`
 * `ingest_delivery`, `joined_welcome_names_another_key_package`, mdk#2628). The manager reports each
 * such delivery once through [MarmotManager.onWelcomeNotAddressedToThisDevice].
 */
@OptIn(ExperimentalEncodingApi::class)
class MarmotWelcomeNotAddressedTest {
    private val relays = listOf("wss://relay.invalid")

    private class Device(
        keys: KeyPair,
    ) {
        val signer = NostrSignerInternal(keys)
        val manager = MarmotManager(signer, SnapshotStateStore(), SnapshotMessageStore(), SnapshotBundleStore(), publisher = ACCEPTING_RELAY)
        var notAddressed = 0

        init {
            manager.onWelcomeNotAddressedToThisDevice = { notAddressed++ }
        }

        suspend fun invite(): MarmotManager.MemberInvite {
            val kp = manager.generateKeyPackageEvent(relays = emptyList())
            return MarmotManager.MemberInvite(signer.pubKey, Base64.decode(kp.content), kp.id)
        }
    }

    @Test
    fun aWelcomeForAnotherDeviceOfTheAccountIsReportedOnce() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val phone = Device(keys)
            val laptop = Device(keys)
            val person = Device(KeyPair())
            val chat = "f1".repeat(32)
            person.manager.createCurrentProfileGroup(chat, relays, null)
            // The person invites the laptop only: the phone receives the account's gift wrap too.
            val welcome =
                person.manager
                    .addMemberInvites(chat, listOf(laptop.invite()), emptyList())
                    .second
                    .single()
            phone.manager.ingest(welcome.giftWrapEvent)
            assertEquals(1, phone.notAddressed, "a Welcome naming the laptop's KeyPackage")
            phone.manager.ingest(welcome.giftWrapEvent)
            assertEquals(1, phone.notAddressed, "a delivery is reported once")
            assertIs<MarmotIngestResult.JoinedGroup>(laptop.manager.ingest(welcome.giftWrapEvent))
            assertEquals(0, laptop.notAddressed, "the device it is for joins")
        }

    @Test
    fun anotherDevicesDeliveryIntoAChatThisOneHoldsIsReported() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val phone = Device(keys)
            val laptop = Device(keys)
            val person = Device(KeyPair())
            val chat = "f2".repeat(32)
            person.manager.createCurrentProfileGroup(chat, relays, null)
            val welcomes = person.manager.addMemberInvites(chat, listOf(phone.invite(), laptop.invite()), emptyList()).second
            // The phone's own delivery first (invites go out in order): it joins.
            assertIs<MarmotIngestResult.JoinedGroup>(phone.manager.ingest(welcomes[0].giftWrapEvent))
            assertEquals(0, phone.notAddressed)
            // Then the laptop's, into the chat the phone already holds: it names a KeyPackage the phone never held.
            phone.manager.ingest(welcomes[1].giftWrapEvent)
            assertEquals(1, phone.notAddressed)
        }
}
