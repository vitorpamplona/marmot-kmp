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
@file:Suppress("DEPRECATION")

package com.vitorpamplona.marmot.features.deviceGroup

import com.vitorpamplona.marmot.OutboundGroupEvent
import com.vitorpamplona.marmot.appComponents.AccountDevicesV1
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.DeviceTagV1
import com.vitorpamplona.marmot.client.ACCEPTING_RELAY
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.features.devicePairing.ConfirmedLink
import com.vitorpamplona.marmot.features.devicePairing.ExistingDevicePairing
import com.vitorpamplona.marmot.features.devicePairing.NewDevicePairing
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.mls.messages.KeyPackageBundle
import com.vitorpamplona.mls.tree.LeafNodeSource
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Chat membership after a link, against MDK 0.24.0 (`linked_device_chats.rs`, `sibling_chat_gaps.rs`,
 * `private_key_packages.rs`, `account_devices_activation.rs`). The harness is DeviceGroupChatsTest's:
 * devices A and B of one account link; A creates a chat with a third account C and B joins it through
 * a sibling Welcome built from one of its private KeyPackages, and reads C's message; C invites the
 * account and both devices join; C removes the account and both leave; A removes B from the device
 * group and B stops receiving it. Plus gap filling, the link deadline, sign-out, slot announcements,
 * the post-link inventory and sign-in classification.
 */
@OptIn(ExperimentalEncodingApi::class)
class DeviceGroupMembershipTest {
    private val now = 1_800_000_000L
    private val relays = listOf("wss://relay.invalid")

    private inner class Device(
        keys: KeyPair,
        deviceGroups: Boolean = true,
    ) {
        val signer = NostrSignerInternal(keys)
        val published = ArrayList<Event>()
        val manager =
            MarmotManager(
                signer,
                SnapshotStateStore(),
                SnapshotMessageStore(),
                SnapshotBundleStore(),
                publisher = { event, _ -> published.add(event).let { true } },
                deviceGroupConfig = if (deviceGroups) MarmotDeviceGroupConfig(InMemoryDeviceGroupTrustStore(), InMemoryPrivateKeyPackageStore(), relays) else null,
            )
        val groups get() = manager.deviceGroups!!

        suspend fun slot(): String = manager.keyPackageRotationManager.getOrCreateSlotDTag(KeyPackageUtils.PRIMARY_SLOT)

        suspend fun ingest(events: List<OutboundGroupEvent>) = events.map { manager.ingest(it.signedEvent) }
    }

    private class Linked(
        val link: ConfirmedLink,
        val keyPackage: KeyPackageEvent,
        val bundle: KeyPackageBundle,
    )

    private suspend fun pair(
        a: Device,
        b: Device,
    ): Linked {
        val kp = b.manager.generateKeyPackageEvent(relays = emptyList())
        val kpBytes = Base64.decode(kp.content)
        val kpRef = KeyPackageUtils.decodeKeyPackage(kpBytes).reference().toHexKey()
        val bundle = assertNotNull(b.manager.keyPackageRotationManager.findBundleByRef(KeyPackageUtils.decodeKeyPackage(kpBytes).reference()))
        val account = b.signer.pubKey
        val newDevice = NewDevicePairing.start(account, kp.id, kpRef, now)
        val existing = ExistingDevicePairing(account, a.slot())
        existing.receive(newDevice.requestMessage, now, now)
        val answer = existing.answer(newDevice.sessionId, ExistingDevicePairing.PublishedKeyPackage(kp.id, kpRef), now)
        val reveal = assertIs<NewDevicePairing.Event.Reveal>(newDevice.receive(answer, now)).reveal
        existing.receive(reveal, now, now)
        val (groupId, key) = a.groups.confirmTarget()
        newDevice.receive(existing.confirmLink(newDevice.sessionId, groupId, key, now), now)
        val linked = assertIs<NewDevicePairing.Confirmation.Linked>(newDevice.confirmMatch(now))
        b.groups.recordLink(linked.link, now)
        assertIs<ExistingDevicePairing.Event.Linked>(existing.receive(linked.confirm, now, now))
        return Linked(linked.link, kp, bundle)
    }

    /** A and B of one account, linked and with B's first Commit applied on both. */
    private suspend fun linkedPair(): Triple<Device, Device, String> {
        val keys = KeyPair()
        val a = Device(keys)
        val b = Device(keys)
        a.groups.start()
        b.groups.start()
        val linked = pair(a, b)
        val founding = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), b.slot(), "B", now)
        val welcome = assertNotNull(a.groups.applyStaged(founding).welcome)
        // The device group's Welcome travels as a kind 444 to the account itself; B joins it as its link's.
        assertIs<MarmotIngestResult.JoinedGroup>(b.manager.ingest(welcome.giftWrapEvent))
        a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)
        return Triple(a, b, founding.nostrGroupId)
    }

    private suspend fun invite(
        to: Device,
        of: Device,
    ): MarmotManager.MemberInvite {
        val kp = of.manager.generateKeyPackageEvent(relays = emptyList())
        return MarmotManager.MemberInvite(of.signer.pubKey, Base64.decode(kp.content), kp.id)
    }

    private fun texts(
        device: Device,
        chat: String,
    ) = runBlocking {
        device.manager
            .loadStoredMessages(chat)
            .mapNotNull { Event.fromJsonOrNull(it) }
            .filter { it.kind == 9 }
            .map { it.content }
    }

    /** A and B linked, with a chat of A's and C's that B is not in yet, and B's KeyPackages at A. */
    private suspend fun chatsOfA(count: Int): Triple<Device, Device, List<String>> {
        val (a, b, _) = linkedPair()
        val chats =
            (0 until count).map { i ->
                val chat = "%02x".format(0x40 + i).repeat(32)
                a.manager.createCurrentProfileGroup(chat, relays, null)
                a.manager.addMemberInvites(chat, listOf(invite(a, Device(KeyPair(), deviceGroups = false))), emptyList())
                chat
            }
        a.ingest(b.groups.topUpSiblings(now))
        // A's invitation decisions reach B before the Adds (mdk#3556).
        a.groups.ackOutbox(a.groups.broadcastDue(now, start = true).map { it.signedEvent.id })
        return Triple(a, b, chats)
    }

    @Test
    fun theApproverAddsOneChatAPassPacedSecondsApart() =
        runBlocking<Unit> {
            val (a, b, chats) = chatsOfA(3)
            val first = a.groups.pacedAddNewDeviceToChats(b.slot(), now)
            assertEquals(1, first.size, "one Add a pass")
            assertTrue(a.groups.pacedAddNewDeviceToChats(b.slot(), now).isEmpty(), "the next waits its cooldown")
            assertTrue(a.groups.pacedAddNewDeviceToChats(b.slot(), now + MarmotDeviceGroupManager.LINKED_ADD_COOLDOWN_MIN_SECS - 1).isEmpty())
            val second = a.groups.pacedAddNewDeviceToChats(b.slot(), now + MarmotDeviceGroupManager.LINKED_ADD_COOLDOWN_MAX_SECS)
            assertEquals(1, second.size)
            assertNotEquals(
                first
                    .single()
                    .result.event!!
                    .nostrGroupId,
                second
                    .single()
                    .result.event!!
                    .nostrGroupId,
            )
            // The order a front end passes (its chat list) is the order of the Adds.
            val third = a.groups.pacedAddNewDeviceToChats(b.slot(), now + 2 * MarmotDeviceGroupManager.LINKED_ADD_COOLDOWN_MAX_SECS, chats.reversed())
            assertEquals(1, third.size)
            assertEquals(
                chats.toSet(),
                setOf(first, second, third)
                    .map {
                        it
                            .single()
                            .result.event!!
                            .nostrGroupId
                    }.toSet(),
            )
        }

    @Test
    fun noAddsOnceTheLinksWeekIsOver() =
        runBlocking<Unit> {
            val (a, b, _) = chatsOfA(1)
            assertTrue(a.groups.pacedAddNewDeviceToChats(b.slot(), now + MarmotDeviceGroupManager.LINK_CHAT_ADD_SECS).isEmpty())
            assertEquals(1, a.groups.pacedAddNewDeviceToChats(b.slot(), now + MarmotDeviceGroupManager.LINK_CHAT_ADD_SECS - 1).size)
        }

    @Test
    fun aChatTheSiblingLeftItselfGetsNoAutomaticAdd() =
        runBlocking<Unit> {
            val (a, b, chats) = chatsOfA(1)
            val chat = chats.single()
            // B's own leaf, tagged as B: what a SelfRemove of B's in this chat would carry.
            val leaf = KeyPackageUtils.decodeKeyPackage(Base64.decode(b.manager.generateKeyPackageEvent(relays = emptyList()).content)).leafNode
            assertEquals(DeviceTagV1.Claim.Device(b.slot()), DeviceTagV1.read(leaf, a.groups.roster()!!))
            a.groups.onSelfRemoved(chat, listOf(leaf))
            assertTrue(a.groups.pacedAddNewDeviceToChats(b.slot(), now).isEmpty())
            assertNull(a.groups.addSiblingToChat(chat, b.slot(), now))
            assertTrue(
                a.groups
                    .fillMissingChats(now)
                    .adds
                    .isEmpty(),
            )
            // This device's own leaf is never recorded as a sibling's departure.
            val own = KeyPackageUtils.decodeKeyPackage(Base64.decode(a.manager.generateKeyPackageEvent(relays = emptyList()).content)).leafNode
            a.groups.onSelfRemoved(chat, listOf(own))
            assertEquals(
                listOf(b.slot()),
                a.groups
                    .membership()
                    .selfRemoved
                    .map { it.slot },
            )
        }

    @Test
    fun keyPackageRequestsGoOutHourlyWhileStockIsMissing() =
        runBlocking<Unit> {
            val (a, b, _) = linkedPair()
            // A holds nothing of B's: one request now, none again within the hour, one after it.
            assertEquals(1, a.groups.keyPackageRequestsDue(now).size)
            assertTrue(a.groups.keyPackageRequestsDue(now + 10).isEmpty())
            assertTrue(a.groups.keyPackageRequestsDue(now + PrivateKeyPackageRequest.RETRY_SECS - 1).isEmpty())
            assertEquals(1, a.groups.keyPackageRequestsDue(now + PrivateKeyPackageRequest.RETRY_SECS).size)
            // Once B answers, nothing is due.
            a.ingest(b.groups.topUpSiblings(now))
            assertTrue(a.groups.keyPackageRequestsDue(now + 3 * PrivateKeyPackageRequest.RETRY_SECS).isEmpty())
        }

    @Test
    fun theInventoryNamesTheConfirmedLinkNotALaterAnnouncement() =
        runBlocking<Unit> {
            val (a, b, chats) = chatsOfA(1)
            // B announces another KeyPackage after the link; the inventory still names the link's.
            val announce = b.groups.stageAnnouncement("cd".repeat(32))
            a.manager.ingest(assertNotNull(b.groups.applyStaged(announce).event).signedEvent)
            assertEquals(
                "cd".repeat(32),
                a.groups
                    .roster()!!
                    .device(b.slot())!!
                    .announcedKeyPackage,
            )
            val pages = a.groups.inventoriesDue(now)
            assertTrue(pages.isNotEmpty())
            b.ingest(pages)
            assertEquals(chats.size.toLong(), b.groups.remainingExpectedChats())
            // Unchanged, it goes again after an hour, then after two.
            assertTrue(a.groups.inventoriesDue(now + 10).isEmpty())
            assertTrue(a.groups.inventoriesDue(now + MarmotDeviceGroupManager.INVENTORY_REPEAT_SECS).isNotEmpty())
            assertTrue(a.groups.inventoriesDue(now + 2 * MarmotDeviceGroupManager.INVENTORY_REPEAT_SECS).isEmpty())
            assertTrue(a.groups.inventoriesDue(now + 3 * MarmotDeviceGroupManager.INVENTORY_REPEAT_SECS).isNotEmpty())
            val sent =
                a.groups
                    .membership()
                    .inventories
                    .single()
            assertEquals(1, sent.revision)
            assertEquals(
                a.groups
                    .membership()
                    .links
                    .single()
                    .keyPackageRef,
                sent.link,
            )
        }

    @Test
    fun aSignInFromARejectedOrListedSlotCannotLink() =
        runBlocking<Unit> {
            val (a, b, _) = linkedPair()
            val suite = MlsCiphersuite.DEFAULT
            val stranger = "99".repeat(32)
            assertNull(a.groups.linkRefusal(suite, null, stranger))
            assertEquals(MarmotDeviceGroupManager.LinkRefusal.CANNOT_LINK, a.groups.linkRefusal(suite, null, a.slot()))
            assertEquals(MarmotDeviceGroupManager.LinkRefusal.CANNOT_LINK, a.groups.linkRefusal(suite, null, b.slot()))
            a.groups.applyStaged(assertNotNull(a.groups.rejectSignIn(stranger, now)))
            assertEquals(MarmotDeviceGroupManager.LinkRefusal.CANNOT_LINK, a.groups.linkRefusal(suite, null, stranger))
        }

    @Test
    fun retagsAreSpreadOverFifteenMinutes() =
        runBlocking<Unit> {
            val keys = KeyPair()
            val a = Device(keys)
            val b = Device(keys)
            a.groups.start()
            b.groups.start()
            val chats = listOf("a1", "a2").map { it.repeat(32) }
            for (chat in chats) {
                a.manager.createCurrentProfileGroup(chat, relays, null)
                a.manager.addMemberInvites(chat, listOf(invite(a, Device(KeyPair(), deviceGroups = false))), emptyList())
            }
            val linked = pair(a, b)
            val founding = a.groups.approve(linked.link, Base64.decode(linked.keyPackage.content), b.slot(), "B", now)
            b.manager.ingest(assertNotNull(a.groups.applyStaged(founding).welcome).giftWrapEvent)
            a.manager.ingest(assertNotNull(b.groups.applyStaged(b.groups.stageFirstCommit()).event).signedEvent)

            // Each chat is retagged on its own, by fifteen minutes from when it was first seen.
            var retagged = a.groups.retagOwnLeaves(now).size
            assertTrue(retagged <= 1)
            retagged += a.groups.retagOwnLeaves(now + MarmotDeviceGroupManager.MIGRATION_DELAY_MAX_SECS).size
            retagged += a.groups.retagOwnLeaves(now + MarmotDeviceGroupManager.MIGRATION_DELAY_MAX_SECS).size
            assertEquals(2, retagged)
            for (chat in chats) assertEquals(listOf<DeviceTagV1.Claim>(DeviceTagV1.Claim.Device(a.slot())), a.groups.claims(chat))
            assertTrue(a.groups.retagOwnLeaves(now + 2 * MarmotDeviceGroupManager.MIGRATION_DELAY_MAX_SECS).isEmpty())
        }

    @Test
    fun anAdminTurnsAccountDevicesOnAfterARandomDelay() =
        runBlocking<Unit> {
            val (a, _, _) = linkedPair()
            val c = Device(KeyPair())
            c.groups.start()
            // An old client in the founding blocks the requirement; once it is gone it can go on.
            val old = MarmotManager(NostrSignerInternal(KeyPair()), SnapshotStateStore(), SnapshotMessageStore(), SnapshotBundleStore(), publisher = ACCEPTING_RELAY, supportedComponents = CurrentProfileGroupFactory.SUPPORTED_COMPONENTS - AccountDevicesV1.COMPONENT_ID)
            val oldKp = old.generateKeyPackageEvent(relays = emptyList())
            val chat = "a7".repeat(32)
            a.manager.createCurrentProfileGroup(chat, relays, null)
            val welcomes = a.manager.addMemberInvites(chat, listOf(invite(a, c), MarmotManager.MemberInvite(old.signer.pubKey, Base64.decode(oldKp.content), oldKp.id)), emptyList()).second
            c.manager.ingest(welcomes.first { it.recipientPubKey == c.signer.pubKey }.giftWrapEvent)
            assertFalse(a.manager.requiresAccountDevices(chat), "an old client keeps the requirement off")
            assertNull(a.groups.accountDevicesActivationsDue(now + MarmotDeviceGroupManager.MIGRATION_DELAY_MAX_SECS), "blocked while the old client is in")
            c.manager.ingest(a.manager.removeAccount(chat, old.signer.pubKey).signedEvent)
            assertNull(a.manager.accountDevicesActivationBlocker(chat))
            assertNull(c.groups.accountDevicesActivationsDue(now + MarmotDeviceGroupManager.MIGRATION_DELAY_MAX_SECS), "not an admin")
            val start = now + 2 * MarmotDeviceGroupManager.MIGRATION_DELAY_MAX_SECS
            val commit = a.groups.accountDevicesActivationsDue(start) ?: a.groups.accountDevicesActivationsDue(start + MarmotDeviceGroupManager.MIGRATION_DELAY_MAX_SECS)
            assertNotNull(commit)
            assertTrue(a.manager.requiresAccountDevices(chat))
            assertNull(a.groups.accountDevicesActivationsDue(start + 2 * MarmotDeviceGroupManager.MIGRATION_DELAY_MAX_SECS))
        }

    @Test
    fun aRequestResetsWhatTheIssuerCountsAsHandedOver() =
        runBlocking<Unit> {
            val (a, b, _) = linkedPair()
            // An ingest answers on the real clock: the stock here is handed over just before it.
            val start = TimeUtils.now() - 100
            a.ingest(b.groups.topUpSiblings(start))
            assertTrue(b.groups.topUpSiblings(start + 1).isEmpty(), "A holds the stock target")
            // A asks for two: B answers, then counts only those two as A's stock and tops up the rest.
            b.ingest(listOf(a.groups.requestKeyPackages(b.slot(), want = 2, now = start + 10)))
            assertEquals(
                listOf(MlsCiphersuite.DEFAULT.id),
                b.groups
                    .membership()
                    .requestsAnswered
                    .map { it.ciphersuite },
            )
            assertTrue(b.groups.topUpSiblings(TimeUtils.now() + 20).isNotEmpty())
        }

    // ---- unused Add leaves (mdk#3042, MDK `sibling_chat_gaps.rs` `decide_repair`) ----------------------

    /** [of]'s heartbeat at [at], read by [to] at [at] (the read caps a heartbeat's time at the reading clock). */
    private suspend fun heartbeat(
        to: Device,
        of: Device,
        at: Long,
    ) {
        val deviceGroup = assertNotNull(to.groups.trust().trustedNostrGroupId)
        val group = assertNotNull(to.manager.groupManager.getGroup(deviceGroup))
        val roster = assertNotNull(to.groups.roster())
        val view = group.view()
        val leaf = (0 until view.leafCount).first { i -> view.leafNode(i)?.let { DeviceTagV1.read(it, roster) } == DeviceTagV1.Claim.Device(of.slot()) }
        val event = Event("00".repeat(32), of.signer.pubKey, at, MarmotDeviceGroupKinds.HEARTBEAT, emptyArray(), DeviceHeartbeat.CONTENT, "")
        to.groups.onAppEvent(deviceGroup, event.toJson(), leaf, group.epoch, now = at)
    }

    /** The leaves of [account] in [chat] as [device] holds it, with their `not_after` while still the leaf an Add installed. */
    private fun leaves(
        device: Device,
        chat: String,
        account: String,
    ): List<Pair<Int, Long?>> {
        val view = assertNotNull(device.manager.groupManager.getGroup(chat)).view()
        return (0 until view.leafCount).mapNotNull { i ->
            val leaf = view.leafNode(i) ?: return@mapNotNull null
            if (view.memberIdentityHex(i) != account) return@mapNotNull null
            i to leaf.lifetime?.notAfter?.takeIf { leaf.leafNodeSource == LeafNodeSource.KEY_PACKAGE }
        }
    }

    /** Two passes of A's gap filling at [at]: a claim, then whatever the claim lets A do. */
    private suspend fun fillTwice(
        a: Device,
        at: Long,
    ): List<OutboundGroupEvent> = a.groups.fillMissingChats(at).removals + a.groups.fillMissingChats(at + 1).removals

    @Test
    fun anAddLeafNeverOpenedIsRetiredOnceItsSiblingWasActiveAnHourAfterItsKeyPackageExpired() =
        runBlocking<Unit> {
            val (a, b, _) = linkedPair()
            val c = Device(KeyPair())
            val t0 = TimeUtils.now()
            a.ingest(b.groups.topUpSiblings(t0))
            val chat = "e1".repeat(32)
            // B is in the founding Add through its private KeyPackage, but never opens its sibling Welcome.
            val created = a.groups.createChat(chat, relays, null, listOf(invite(a, c)), t0)
            assertTrue(created.missing.isEmpty())
            c.manager.ingest(
                created.result.welcomes
                    .single()
                    .giftWrapEvent,
            )
            assertTrue(a.manager.requiresAccountDevices(chat))
            val bLeaf =
                leaves(a, chat, b.signer.pubKey).single {
                    it.first !=
                        a.manager.groupManager
                            .getGroup(chat)!!
                            .leafIndex
                }
            val until = assertNotNull(bLeaf.second, "B's leaf is still the one its Add installed")
            val person = leaves(a, chat, c.signer.pubKey).single()
            assertNotNull(person.second, "the invitee's leaf is fresh too")

            // A just-added sibling, active, keeps its leaf while its KeyPackage lives.
            heartbeat(a, b, until - 10)
            assertTrue(fillTwice(a, until - 5).isEmpty(), "a just-added sibling survives")
            // Its first heartbeat after the expiry starts the hour; within it, nothing goes.
            heartbeat(a, b, until + 10)
            assertTrue(fillTwice(a, until + 20).isEmpty())
            heartbeat(a, b, until + 10 + MarmotDeviceGroupManager.UNUSED_ADD_ACTIVITY_SECS - 1)
            assertTrue(fillTwice(a, until + 20 + MarmotDeviceGroupManager.UNUSED_ADD_ACTIVITY_SECS).isEmpty(), "not yet an hour of activity")
            // An hour of activity after the expiry: one same-account Remove of B's leaf, under A's claim.
            heartbeat(a, b, until + 10 + MarmotDeviceGroupManager.UNUSED_ADD_ACTIVITY_SECS)
            val removal = fillTwice(a, until + 30 + MarmotDeviceGroupManager.UNUSED_ADD_ACTIVITY_SECS).single()
            c.manager.ingest(removal.signedEvent)
            assertEquals(1, leaves(a, chat, b.signer.pubKey).size, "only A's own leaf of the account is left")
            assertEquals(listOf(person), leaves(a, chat, c.signer.pubKey), "the person's fresh leaf is never a sibling's")
            assertEquals(listOf(person), leaves(c, chat, c.signer.pubKey))
        }

    @Test
    fun theLeafAJoinInstalledIsRotatedOnlyOnceTheChatCaughtUpAndWentQuiet() =
        runBlocking<Unit> {
            val (a, b, _) = linkedPair()
            val c = Device(KeyPair())
            val t0 = TimeUtils.now()
            val chat = "e3".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, null)
            val welcomes = c.manager.addMemberInvites(chat, listOf(invite(c, a), invite(c, b)), emptyList()).second
            for (w in welcomes) {
                a.manager.ingest(w.giftWrapEvent)
                b.manager.ingest(w.giftWrapEvent)
            }
            assertTrue(b.manager.groupManager.isMember(chat))

            // MDK's PostJoin starts in CatchUp: no rotation while the chat's history may still be arriving.
            assertTrue(b.manager.refreshStaleLeaves(t0).isEmpty())
            assertTrue(b.manager.refreshStaleLeaves(t0 + MarmotManager.POST_JOIN_ROTATION_WINDOW_SECS).isEmpty(), "not caught up yet")
            b.manager.onGroupCaughtUp(chat, t0)

            // A Commit still arriving after the Welcome's epoch restarts the quiet period.
            val update = c.manager.selfUpdate(chat, emptyList())
            a.manager.ingest(update.signedEvent)
            b.manager.ingest(update.signedEvent)
            val input = TimeUtils.now()
            assertTrue(b.manager.refreshStaleLeaves(input + MarmotManager.POST_JOIN_QUIET_SECS - 1).isEmpty(), "not quiet yet")
            val ready = input + MarmotManager.POST_JOIN_GRACE_SECS + MarmotManager.POST_JOIN_QUIET_SECS
            val rotated = b.manager.refreshStaleLeaves(ready) + b.manager.refreshStaleLeaves(ready + MarmotManager.POST_JOIN_ROTATION_WINDOW_SECS)
            assertEquals(listOf(chat), rotated)
            // Committed from the current epoch: the others apply it.
            c.manager.ingest(b.published.last())
            assertEquals(c.manager.groupEpoch(chat), b.manager.groupEpoch(chat))
        }

    @Test
    fun aDeviceRotatesTheLeafItJoinedWithSoItsSiblingsKeepIt() =
        runBlocking<Unit> {
            val (a, b, _) = linkedPair()
            val c = Device(KeyPair())
            val t0 = TimeUtils.now()
            // A person invites the account: both devices join from its published KeyPackages.
            val chat = "e2".repeat(32)
            c.manager.createCurrentProfileGroup(chat, relays, null)
            val welcomes = c.manager.addMemberInvites(chat, listOf(invite(c, a), invite(c, b)), emptyList()).second
            for (w in welcomes) {
                a.manager.ingest(w.giftWrapEvent)
                b.manager.ingest(w.giftWrapEvent)
            }
            assertTrue(a.manager.groupManager.isMember(chat) && b.manager.groupManager.isMember(chat))
            assertTrue(a.manager.requiresAccountDevices(chat))
            val until =
                assertNotNull(
                    leaves(a, chat, b.signer.pubKey).firstNotNullOfOrNull { (i, notAfter) ->
                        notAfter.takeIf {
                            i !=
                                a.manager.groupManager
                                    .getGroup(chat)!!
                                    .leafIndex
                        }
                    },
                )

            // B's leaf is still its invite leaf: once the chat caught up and went quiet, it rotates it
            // within MDK's post-join jitter.
            b.manager.onGroupCaughtUp(chat, t0)
            val ready = t0 + MarmotManager.POST_JOIN_GRACE_SECS + MarmotManager.POST_JOIN_QUIET_SECS
            val rotated = b.manager.refreshStaleLeaves(ready) + b.manager.refreshStaleLeaves(ready + MarmotManager.POST_JOIN_ROTATION_WINDOW_SECS)
            assertEquals(listOf(chat), rotated)
            val commit = b.published.last()
            a.manager.ingest(commit)
            c.manager.ingest(commit)
            assertTrue(
                leaves(a, chat, b.signer.pubKey).all {
                    it.second == null || it.first ==
                        a.manager.groupManager
                            .getGroup(chat)!!
                            .leafIndex
                },
                "B's leaf is used",
            )
            assertTrue(b.manager.refreshStaleLeaves(ready + 3 * MarmotManager.POST_JOIN_ROTATION_WINDOW_SECS).isEmpty(), "once")

            heartbeat(a, b, until + 10)
            heartbeat(a, b, until + 10 + 2 * MarmotDeviceGroupManager.UNUSED_ADD_ACTIVITY_SECS)
            assertTrue(fillTwice(a, until + 20 + 2 * MarmotDeviceGroupManager.UNUSED_ADD_ACTIVITY_SECS).isEmpty(), "a sibling that rotated keeps its leaf")
        }
}
