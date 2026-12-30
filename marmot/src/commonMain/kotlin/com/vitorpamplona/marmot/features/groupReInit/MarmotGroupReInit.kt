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
package com.vitorpamplona.marmot.features.groupReInit

import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.marmot.MarmotInboundProcessor
import com.vitorpamplona.marmot.WelcomeDelivery
import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.DeviceRosterRules
import com.vitorpamplona.marmot.appComponents.GroupReInitV1
import com.vitorpamplona.marmot.appComponents.NostrRoutingV1
import com.vitorpamplona.marmot.appComponents.NostrWelcomeWrapKeyV1
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.features.deviceGroup.MarmotDeviceUnlinkedException
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeReference
import com.vitorpamplona.marmot.features.ratchetTreeReference.WelcomeInspection
import com.vitorpamplona.marmot.foundation.appEvents.MarmotSystemEvent
import com.vitorpamplona.marmot.foundation.appEvents.MarmotSystemType
import com.vitorpamplona.marmot.groups.MarmotCapabilities
import com.vitorpamplona.marmot.groups.MarmotGroupPolicy
import com.vitorpamplona.marmot.groups.currentNostrGroupId
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.marmot.mip02Welcome.MarmotPqWelcomeV1
import com.vitorpamplona.marmot.mip02Welcome.WelcomeGiftWrap
import com.vitorpamplona.marmot.protocolCore.GroupLifecycleState
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.crypto.SignatureKeyPair
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.messages.KeyPackageBundleCodec
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.quartz.marmot.mip02Welcome.WelcomeEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
import com.vitorpamplona.quartz.nip59Giftwrap.wraps.GiftWrapEvent
import com.vitorpamplona.quartz.utils.Log
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile
import kotlin.io.encoding.Base64

/**
 * Which groups an active admin upgrades on its own (MDK 0.24.0's `ReInitAutoUpgradeTiers`):
 * [directMessages] for chats of one or two accounts (notes-to-self included), [multiMemberGroups]
 * for more. Both on by default, as MDK's `all()`.
 */
data class ReInitAutoUpgradeTiers(
    val directMessages: Boolean = true,
    val multiMemberGroups: Boolean = true,
) {
    fun covers(accounts: Int): Boolean = if (accounts <= 2) directMessages else multiMemberGroups

    companion object {
        val ALL = ReInitAutoUpgradeTiers(directMessages = true, multiMemberGroups = true)
        val NONE = ReInitAutoUpgradeTiers(directMessages = false, multiMemberGroups = false)
    }
}

/**
 * Group reinitialization, `marmot.group.reinit.v1` (`0x8010`): `protocol-core/reinit.md` and
 * `features/group-reinit.md`, as MDK 0.24.0 runs them.
 *
 * Every member: answers an active admin's kind 462 KeyPackage request with a kind 463 offer (an
 * unpublished single-use KeyPackage of the target suite whose leaf carries a `0x8010` proof signed
 * by its current leaf), and joins the successor from the Epoch-1 ReInit Welcome once the ReInit
 * commit has frozen the group, checking the successor's tree against the predecessor's leaves.
 *
 * An active admin: asks for offers ([requestUpgrade]), commits the pathless ReInit once every other
 * leaf offered ([commitUpgrade], Phase 1), then creates the successor and seals one Welcome per leaf
 * ([completeUpgrade], Phase 2). [advance] drives all of it, the auto-upgrade tiers included.
 *
 * Simplifications against MDK, all fail-closed: the ReInit commit does not force a `Recovering`
 * pass (Phase 2 waits for a `Stable` predecessor instead), the predecessor's resumption PSK lives
 * until the group state is deleted (no abandonment deadline), and the creator always sends the
 * tree inline (a member still follows a Welcome that names its tree by reference).
 */
class MarmotGroupReInit internal constructor(
    private val m: MarmotManager,
) {
    /** Where the offers, open upgrades and lineage live; set before [restore]. The app encrypts it at rest. */
    @Volatile
    var store: MarmotReInitStore = InMemoryMarmotReInitStore()

    /** Which groups this device, as an active admin, upgrades on its own in [advance]. */
    @Volatile
    var autoUpgrade: ReInitAutoUpgradeTiers = ReInitAutoUpgradeTiers.ALL

    /** Called with each Welcome Phase 2 seals, besides keeping it for [pendingWelcomes]. */
    @Volatile
    var onWelcomes: (suspend (List<WelcomeDelivery>) -> Unit)? = null

    private val mutex = Mutex()
    private var loaded: ReInitStoreState? = null

    /** ReInit Welcomes that arrived before their predecessor's ReInit commit, keyed by that group. */
    private val deferred = mutableMapOf<HexKey, MutableList<suspend () -> MarmotIngestResult>>()

    private val lineageFlow = MutableStateFlow<Map<HexKey, HexKey>>(emptyMap())

    /**
     * Every predecessor-to-successor link this device recorded, as it changes: a front end follows
     * it to show one conversation across a ReInit, whichever path adopted the successor (this
     * device's own upgrade, a Welcome, a Welcome that waited for its commit). Filled by [restore].
     */
    val lineageState: StateFlow<Map<HexKey, HexKey>> = lineageFlow.asStateFlow()

    private suspend fun state(): ReInitStoreState =
        loaded ?: ReInitStoreState.decode(store.load()).also {
            loaded = it
            lineageFlow.value = it.lineage.toMap()
        }

    private suspend fun save(next: ReInitStoreState) {
        store.save(next.encode())
        loaded = next
        lineageFlow.value = next.lineage.toMap()
    }

    /** Reads [store] again, after the app swapped it in. */
    suspend fun restore() =
        mutex.withLock {
            loaded = null
            state()
            Unit
        }

    /** Whether this client runs ReInit at all: it advertises `0x8010`. */
    val isSupported: Boolean get() = GroupReInitV1.COMPONENT_ID in m.advertisedComponents

    /** The successor [nostrGroupId] was reinitialized into, once this device holds it. */
    suspend fun successorOf(nostrGroupId: HexKey): HexKey? = mutex.withLock { state().lineage[nostrGroupId] }

    /** The predecessor [nostrGroupId] was reinitialized from, if this device followed it. */
    suspend fun predecessorOf(nostrGroupId: HexKey): HexKey? =
        mutex.withLock {
            state()
                .lineage.entries
                .firstOrNull { it.value == nostrGroupId }
                ?.key
        }

    /** Every predecessor-to-successor link this device recorded. */
    suspend fun lineage(): Map<HexKey, HexKey> = mutex.withLock { state().lineage.toMap() }

    /** The open upgrade this device started in [nostrGroupId], if any. */
    suspend fun upgradeIn(nostrGroupId: HexKey): ReInitAdminUpgrade? = mutex.withLock { state().upgrades.firstOrNull { it.nostrGroupId == nostrGroupId } }

    // --- Readiness and initiation (admin) ---------------------------------------------------

    /**
     * Why [nostrGroupId] cannot be upgraded to [targetSuite] by this device now, or null when it can:
     * the checks of `features/group-reinit.md` "Initiation and readiness".
     */
    fun upgradeBlocker(
        nostrGroupId: HexKey,
        targetSuite: Int = MlsCiphersuite.PQ.id,
    ): String? {
        if (!isSupported) return "this client does not advertise 0x8010"
        if (targetSuite !in m.supportedCiphersuites) return "ciphersuite $targetSuite is not turned on"
        val group = m.groupManager.getGroup(nostrGroupId) ?: return "not a member"
        if (group.reInitPending != null) return "already reinitialized"
        val view = group.view()
        if (DeviceRosterRules.isRequired(view.extensions) || DeviceRosterRules.rosterOf(view.extensions) != null) return "a device group never reinitializes"
        if (!GroupReInitRules.isAllowedUpgrade(view.cipherSuite, targetSuite)) return "not an allowed upgrade"
        if (!MarmotGroupPolicy.isLocalAdmin(view)) return "only an active admin upgrades a group"
        val unready = GroupReInitRules.unreadyLeaves(view, targetSuite)
        if (unready.isNotEmpty()) return "leaves $unready do not support the upgrade yet"
        return null
    }

    /**
     * Phase 0 (`features/group-reinit.md` "In-group KeyPackage collection"): send a kind 462 asking
     * every member for an offer of [targetSuite]. Returns the request id.
     */
    suspend fun requestUpgrade(
        nostrGroupId: HexKey,
        targetSuite: Int = MlsCiphersuite.PQ.id,
        now: Long = TimeUtils.now(),
    ): String {
        if (m.isUnlinkedDevice()) throw MarmotDeviceUnlinkedException("upgrade a group")
        upgradeBlocker(nostrGroupId, targetSuite)?.let { throw IllegalStateException("Cannot upgrade $nostrGroupId: $it") }
        val requestId = RandomInstance.bytes(32).toHexKey()
        mutex.withLock {
            val s = state()
            val kept = s.upgrades.filterNot { it.nostrGroupId == nostrGroupId }
            save(s.copy(upgrades = kept + ReInitAdminUpgrade(nostrGroupId, requestId, targetSuite, now, emptyList())))
        }
        sendAppEvent(nostrGroupId, MarmotReInitKinds.KEY_PACKAGE_REQUEST, ReInitKeyPackageRequestV1(targetSuite, requestId).encode(), now)
        return requestId
    }

    /** The leaves of [nostrGroupId] an upgrade still waits on: every other non-blank leaf without an offer. */
    suspend fun missingOffers(nostrGroupId: HexKey): List<Int> {
        val group = m.groupManager.getGroup(nostrGroupId) ?: return emptyList()
        val upgrade = upgradeIn(nostrGroupId) ?: return emptyList()
        val offered = upgrade.offers.map { it.senderLeafIndex }.toSet()
        return group.members().map { it.first }.filter { it != group.leafIndex && it !in offered }
    }

    /**
     * Phase 1 (`protocol-core/reinit.md`): once every other leaf offered, commit the sole pathless
     * ReInit naming a fresh creator key of the target suite, a fresh group id and a rotated
     * `nostr_group_id`. Returns whether a relay took it.
     */
    suspend fun commitUpgrade(nostrGroupId: HexKey): Boolean {
        if (m.isUnlinkedDevice()) throw MarmotDeviceUnlinkedException("upgrade a group")
        val upgrade = upgradeIn(nostrGroupId) ?: throw IllegalStateException("No upgrade was requested in $nostrGroupId")
        check(upgrade.phase == ReInitAdminUpgrade.PHASE_COLLECTING) { "The ReInit of $nostrGroupId was already committed" }
        upgradeBlocker(nostrGroupId, upgrade.targetCiphersuite)?.let { throw IllegalStateException("Cannot upgrade $nostrGroupId: $it") }
        val missing = missingOffers(nostrGroupId)
        check(missing.isEmpty()) { "Leaves $missing have not offered a KeyPackage yet" }

        val suite = MlsCiphersuite.fromId(upgrade.targetCiphersuite) ?: throw IllegalStateException("unknown ciphersuite")
        val creator = CurrentProfileGroupFactory.newLeafIdentity(m.signer, suite, successorComponents(), m.pqKeyPairOrNull()) { key -> m.deviceGroups?.ownTagComponents(key).orEmpty() }
        val newGroupId = RandomInstance.bytes(32)
        val newNostrGroupId = RandomInstance.bytes(NostrRoutingV1.GROUP_ID_SIZE)
        val committed =
            upgrade.copy(
                creatorPrivateKey = creator.keyPair.privateKey,
                creatorPublicKey = creator.keyPair.publicKey,
                creatorLeafExtensions = encodeExtensions(creator.leafExtensions),
                newGroupId = newGroupId,
                newNostrGroupId = newNostrGroupId.toHexKey(),
                phase = ReInitAdminUpgrade.PHASE_COMMITTED,
            )
        // Durable before the publish: a crash after a relay took the commit must still find the key.
        mutex.withLock { replaceUpgrade(committed) }
        val publication =
            try {
                m.publishReInitCommit(nostrGroupId) {
                    m.groupManager.stageOwn(nostrGroupId) { clone ->
                        val extensions = GroupReInitRules.buildReInitExtensions(clone.view().extensions, clone.groupId, clone.epoch, creator.keyPair.publicKey, newNostrGroupId)
                        clone.proposeReInit(newGroupId, GroupReInitRules.MLS_10, MlsCipherSuite.forId(suite.id), extensions)
                        clone.commit(pathWhenOptional = false)
                    }
                }
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                mutex.withLock { replaceUpgrade(upgrade) }
                throw e
            }
        if (!publication.confirmed) {
            mutex.withLock { replaceUpgrade(upgrade) }
        } else {
            recordReInitializedRow(nostrGroupId, m.signer.pubKey)
        }
        return publication.confirmed
    }

    /**
     * Phase 2: in a predecessor whose ReInit committed and settled, create the successor with the
     * offered KeyPackages, adopt it, record the lineage, and seal one Welcome per leaf (kind 442
     * `delivery_kind = 2` for an offer carrying `0x8014`, else kind 444 with an `i` tag). Returns the
     * successor's nostr group id, or null while the predecessor is not ready. An offer that lapsed
     * abandons the upgrade (fail closed).
     */
    suspend fun completeUpgrade(
        nostrGroupId: HexKey,
        now: Long = TimeUtils.now(),
    ): HexKey? {
        val upgrade = upgradeIn(nostrGroupId) ?: return null
        if (upgrade.phase != ReInitAdminUpgrade.PHASE_COMMITTED) return null
        val group = m.groupManager.getGroup(nostrGroupId) ?: return null
        val reinit = group.reInitPending ?: return null
        if (m.lifecycle(nostrGroupId) != GroupLifecycleState.STABLE) return null
        // Our ReInit is not the one that settled (another admin's won): ours is void.
        if (!reinit.groupId.contentEquals(upgrade.newGroupId)) {
            mutex.withLock { save(state().let { s -> s.copy(upgrades = s.upgrades.filterNot { it.nostrGroupId == nostrGroupId }) }) }
            return null
        }
        val view = group.view()
        val targetRequired = GroupReInitRules.requiredComponents(reinit.extensions)
        val keyPackages =
            try {
                upgrade.offers.map { offer ->
                    GroupReInitRules.validateOffer(
                        view,
                        group.epoch,
                        ReInitKeyPackageOfferV1(upgrade.targetCiphersuite, offer.senderLeafIndex.toLong(), 0, offer.keyPackage),
                        offer.senderLeafIndex,
                        offer.senderPubKey,
                        now,
                        requireMinRemainingLifetime = false,
                        targetRequiredComponents = targetRequired,
                    ) to offer
                }
            } catch (e: IllegalStateException) {
                Log.w(TAG, "Phase 2 of $nostrGroupId abandoned: an offer no longer validates", e)
                mutex.withLock { save(state().let { s -> s.copy(upgrades = s.upgrades.filterNot { it.nostrGroupId == nostrGroupId }) }) }
                return null
            }
        val leafExtensions = decodeExtensions(upgrade.creatorLeafExtensions)
        val suite = MlsCiphersuite.fromId(upgrade.targetCiphersuite) ?: return null
        val successor =
            group.reinit(
                keyPackages.map { it.first.toTlsBytes() },
                includeRatchetTreeInWelcome = true,
                creator =
                    MlsGroup.SuccessorCreator(
                        SignatureKeyPair(upgrade.creatorPrivateKey, upgrade.creatorPublicKey),
                        leafExtensions,
                        MarmotCapabilities.currentProfileLeaf(MlsCiphersuite.preferenceOrder(m.supportedCiphersuites + suite.id)),
                    ),
            )
        val newNostrId = successor.group.currentNostrGroupId() ?: throw IllegalStateException("The successor carries no routing")
        m.adoptSuccessorGroup(newNostrId, successor.group, predecessor = nostrGroupId)
        val welcomeBytes = successor.commit.welcomeBytes ?: throw IllegalStateException("The successor's creation produced no Welcome")
        val relays = m.groupRelays(newNostrId)
        val byRef = WelcomeInspection.splitPerRecipient(welcomeBytes).associate { (ref, bytes) -> ref.toHexKey() to bytes }
        val deliveries =
            keyPackages.mapNotNull { (kp, offer) ->
                val ref = kp.reference()
                val single = byRef[ref.toHexKey()] ?: return@mapNotNull null
                when (val presence = NostrWelcomeWrapKeyV1.presenceIn(kp)) {
                    is NostrWelcomeWrapKeyV1.Presence.Present -> {
                        WelcomeDelivery(
                            WelcomeGiftWrap.wrapPqForRecipient(single, presence.key, ref, offer.senderPubKey, deliveryKind = MarmotPqWelcomeV1.DELIVERY_REINIT),
                            offer.senderPubKey,
                            MarmotPqWelcomeV1.KIND,
                        )
                    }

                    else -> {
                        WelcomeDelivery(WelcomeGiftWrap.wrapReInitForRecipient(Base64.encode(single), ref, relays, offer.senderPubKey, m.signer), offer.senderPubKey)
                    }
                }
            }
        mutex.withLock {
            val s = state()
            save(
                s.copy(
                    upgrades = s.upgrades.filterNot { it.nostrGroupId == nostrGroupId },
                    pendingWelcomes = s.pendingWelcomes + deliveries.map { ReInitPendingWelcome(it.giftWrapEvent.id, it.recipientPubKey, it.giftWrapEvent.toJson(), it.welcomeKind) },
                    lineage = s.lineage + (nostrGroupId to newNostrId),
                ),
            )
        }
        onWelcomes?.let { deliver -> if (deliveries.isNotEmpty()) deliver(deliveries) }
        Log.d(TAG) { "Reinitialized ${nostrGroupId.take(8)}… into ${newNostrId.take(8)}…, ${deliveries.size} Welcome(s)" }
        return newNostrId
    }

    /** The successor Welcomes Phase 2 sealed and the app has not yet reported delivered. */
    suspend fun pendingWelcomes(): List<WelcomeDelivery> =
        mutex.withLock {
            state().pendingWelcomes.mapNotNull { p ->
                (Event.fromJsonOrNull(p.giftWrapJson) as? GiftWrapEvent)?.let { WelcomeDelivery(it, p.recipientPubKey, p.welcomeKind) }
            }
        }

    /** The app delivered the Welcome whose gift wrap id is [giftWrapId]. */
    suspend fun welcomeDelivered(giftWrapId: HexKey) =
        mutex.withLock {
            val s = state()
            save(s.copy(pendingWelcomes = s.pendingWelcomes.filterNot { it.id == giftWrapId }))
        }

    /**
     * Drives every upgrade forward, as the app's timer: starts one where this device is an active
     * admin and [autoUpgrade] covers the group, commits Phase 1 once every offer is in, and runs
     * Phase 2 once it settled. Returns the groups it acted on.
     */
    suspend fun advance(now: Long = TimeUtils.now()): List<HexKey> {
        // An unlinked device acts for the account no more (`device-group.md` "On the removed device").
        if (!isSupported || m.isUnlinkedDevice()) return emptyList()
        val acted = mutableListOf<HexKey>()
        for (groupId in m.groupManager.activeGroupIds()) {
            try {
                val upgrade = upgradeIn(groupId)
                when {
                    upgrade == null -> {
                        if (autoUpgradeWanted(groupId)) {
                            requestUpgrade(groupId, MlsCiphersuite.PQ.id, now)
                            acted += groupId
                        }
                    }

                    upgrade.phase == ReInitAdminUpgrade.PHASE_COLLECTING -> {
                        if (missingOffers(groupId).isEmpty() && commitUpgrade(groupId)) acted += groupId
                    }

                    else -> {
                        if (completeUpgrade(groupId, now) != null) acted += groupId
                    }
                }
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                Log.w(TAG, "ReInit of ${groupId.take(8)}… did not advance", e)
            }
        }
        return acted
    }

    private suspend fun autoUpgradeWanted(nostrGroupId: HexKey): Boolean {
        if (upgradeBlocker(nostrGroupId) != null) return false
        val group = m.groupManager.getGroup(nostrGroupId) ?: return false
        if (successorOf(nostrGroupId) != null) return false
        val accounts =
            group
                .members()
                .mapNotNull { m.groupManager.memberIdentityHex(nostrGroupId, it.first) }
                .toSet()
                .size
        return autoUpgrade.covers(accounts) && m.lifecycle(nostrGroupId) == GroupLifecycleState.STABLE
    }

    // --- Inbound app events -------------------------------------------------------------------

    /**
     * A kind 462 or 463 decrypted in [nostrGroupId] from leaf [senderLeafIndex]. A member answers a
     * request with an offer; the admin that asked records an offer. Never stored as a message.
     */
    internal suspend fun onAppEvent(
        nostrGroupId: HexKey,
        inner: Event,
        senderLeafIndex: Int,
        now: Long = TimeUtils.now(),
    ) {
        if (!isSupported || m.isUnlinkedDevice()) return
        val group = m.groupManager.getGroup(nostrGroupId) ?: return
        if (group.reInitPending != null) return
        val view = group.view()
        try {
            when (inner.kind) {
                MarmotReInitKinds.KEY_PACKAGE_REQUEST -> answerRequest(nostrGroupId, group, GroupReInitRules.validateRequest(view, senderLeafIndex, inner.pubKey, inner.content), now)
                MarmotReInitKinds.KEY_PACKAGE_OFFER -> recordOffer(nostrGroupId, group, ReInitKeyPackageOfferV1.decode(inner.content), senderLeafIndex, inner.pubKey, now)
            }
        } catch (e: IllegalStateException) {
            Log.w(TAG, "Refused a kind ${inner.kind} in ${nostrGroupId.take(8)}…: ${e.message}")
        } catch (e: IllegalArgumentException) {
            Log.w(TAG, "Refused a kind ${inner.kind} in ${nostrGroupId.take(8)}…: ${e.message}")
        }
    }

    private suspend fun answerRequest(
        nostrGroupId: HexKey,
        group: MlsGroup,
        request: ReInitKeyPackageRequestV1,
        now: Long,
    ) {
        if (request.targetCiphersuite !in m.supportedCiphersuites) return
        val suite = MlsCiphersuite.fromId(request.targetCiphersuite) ?: return
        val ownLeaf = group.members().firstOrNull { it.first == group.leafIndex }?.second ?: return
        val offer =
            mutex.withLock {
                val s = state()
                val mine = s.offers.filter { it.oldNostrGroupId == nostrGroupId && it.oldLeafIndex == group.leafIndex && it.oldLeafSignatureKey.contentEquals(ownLeaf.signatureKey) && it.targetCiphersuite == suite.id }
                if (mine.any { request.requestId in it.answeredRequestIds }) return
                val retained = mine.firstOrNull { it.notAfter >= now + GroupReInitV1.MIN_OFFER_REMAINING_LIFETIME_SECS }
                val chosen = retained ?: mintOffer(nostrGroupId, group, ownLeaf.signatureKey, suite)
                val answered = (chosen.answeredRequestIds + request.requestId).takeLast(MAX_ANSWERED_REQUEST_IDS)
                val updated = ReInitOwnOffer(chosen.oldNostrGroupId, chosen.oldLeafIndex, chosen.oldLeafSignatureKey, chosen.targetCiphersuite, chosen.bundle, chosen.wrapPrivateKey, chosen.notAfter, answered)
                save(s.copy(offers = s.offers.filterNot { it.bundle.contentEquals(chosen.bundle) } + updated))
                updated
            }
        val keyPackage = KeyPackageBundleCodec.decode(offer.bundle).keyPackage
        val content = ReInitKeyPackageOfferV1(suite.id, group.leafIndex.toLong(), group.epoch, KeyPackageUtils.frameKeyPackage(keyPackage)).encode()
        sendAppEvent(nostrGroupId, MarmotReInitKinds.KEY_PACKAGE_OFFER, content, now)
    }

    /** A fresh single-use, non-last-resort KeyPackage of [suite] whose leaf proves [oldLeafKey]'s consent. */
    private suspend fun mintOffer(
        nostrGroupId: HexKey,
        group: MlsGroup,
        oldLeafKey: ByteArray,
        suite: MlsCiphersuite,
    ): ReInitOwnOffer {
        val components = (successorComponents() + GroupReInitRules.requiredComponents(group.view().extensions)).distinct()
        val wrapKey = if (AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1 in m.advertisedComponents) XWing.generateKeyPair() else null
        val bundle =
            CurrentProfileGroupFactory.createKeyPackage(m.signer, false, suite, components, false, wrapKey, m.supportedCiphersuites, m.pqKeyPairOrNull()) { key ->
                listOf(GroupReInitRules.leafProofComponent(GroupReInitV1.signLeafProof(group, key))) + m.deviceGroups?.ownTagComponents(key).orEmpty()
            }
        val notAfter =
            bundle.keyPackage.leafNode.lifetime
                ?.notAfter ?: 0
        return ReInitOwnOffer(nostrGroupId, group.leafIndex, oldLeafKey, suite.id, KeyPackageBundleCodec.encode(bundle), wrapKey?.privateKey ?: ByteArray(0), notAfter, emptyList())
    }

    private suspend fun recordOffer(
        nostrGroupId: HexKey,
        group: MlsGroup,
        offer: ReInitKeyPackageOfferV1,
        senderLeafIndex: Int,
        senderPubKey: HexKey,
        now: Long,
    ) {
        val upgrade = upgradeIn(nostrGroupId) ?: return
        if (upgrade.phase != ReInitAdminUpgrade.PHASE_COLLECTING || offer.targetCiphersuite != upgrade.targetCiphersuite) return
        val kp = GroupReInitRules.validateOffer(group.view(), group.epoch, offer, senderLeafIndex, senderPubKey, now, requireMinRemainingLifetime = true)
        val received = ReInitReceivedOffer(senderLeafIndex, senderPubKey, offer.keyPackage, kp.leafNode.lifetime?.notAfter ?: 0)
        mutex.withLock {
            val s = state()
            val current = s.upgrades.firstOrNull { it.nostrGroupId == nostrGroupId && it.requestId == upgrade.requestId } ?: return
            val next = current.copy(offers = current.offers.filterNot { it.senderLeafIndex == senderLeafIndex } + received)
            save(s.copy(upgrades = s.upgrades.map { if (it === current) next else it }))
        }
    }

    // --- ReInit Welcomes ------------------------------------------------------------------------

    /**
     * A kind 444 whose `i` tag names one of this device's offers: the ReInit Welcome path. Null when
     * it names none (an ordinary Welcome).
     */
    internal suspend fun tryJoin(welcome: WelcomeEvent): MarmotIngestResult? {
        val ref = WelcomeGiftWrap.reInitKeyPackageRef(welcome) ?: return null
        val offer =
            mutex.withLock {
                state().offers.firstOrNull {
                    KeyPackageBundleCodec
                        .decode(it.bundle)
                        .keyPackage
                        .reference()
                        .toHexKey() == ref
                }
            } ?: return MarmotIngestResult.Failure("No matching KeyPackageBundle: no ReInit offer has KeyPackageRef $ref")
        val bytes =
            try {
                Base64.decode(welcome.welcomeBase64())
            } catch (e: IllegalArgumentException) {
                return MarmotIngestResult.Failure("malformed ReInit Welcome: ${e.message}")
            }
        val reference =
            try {
                if (RatchetTreeReference.isPresentIn(welcome.tags)) RatchetTreeReference.fromTags(welcome.tags) else null
            } catch (e: IllegalArgumentException) {
                return MarmotIngestResult.Failure("malformed ReInit Welcome ratchet_tree: ${e.message}")
            }
        return join(offer, bytes, reference)
    }

    /** A kind 442 that one of this device's offers' wrap keys opens (`delivery_kind = 2`); null when none does. */
    internal suspend fun tryJoinPq(rumor: Event): MarmotIngestResult? {
        val offers = mutex.withLock { state().offers.filter { it.wrapPrivateKey.isNotEmpty() } }
        if (offers.isEmpty()) return null
        val envelope =
            try {
                MarmotPqWelcomeV1.parse(Base64.decode(rumor.content))
            } catch (e: IllegalArgumentException) {
                return null
            }
        val recipient = m.signer.pubKey.hexToByteArray()
        for (offer in offers) {
            val kp = KeyPackageBundleCodec.decode(offer.bundle).keyPackage
            val pk = (NostrWelcomeWrapKeyV1.presenceIn(kp) as? NostrWelcomeWrapKeyV1.Presence.Present)?.key?.publicKey ?: continue
            val plain = MarmotPqWelcomeV1.tryOpen(envelope, recipient, MarmotPqWelcomeV1.Candidate(offer.wrapPrivateKey.copyOf(), pk, kp.reference(), MarmotPqWelcomeV1.DELIVERY_REINIT)) ?: continue
            val payload =
                try {
                    MarmotPqWelcomeV1.decodePlain(plain)
                } catch (e: IllegalArgumentException) {
                    return MarmotIngestResult.Failure("malformed ReInit kind 442 payload: ${e.message}")
                } finally {
                    plain.fill(0)
                }
            return join(offer, payload.mlsWelcome, payload.ratchetTree)
        }
        return null
    }

    /**
     * `protocol-core/reinit.md` "Receiver validation of ReInit Welcomes": the predecessor must be
     * reinitialized into the group the Welcome names, the successor's tree must be the bijection of
     * the predecessor's, and the GroupInfo signer the named creator. Auto-accepted: the consent is
     * the predecessor's. A Welcome ahead of its ReInit commit is deferred until that commit applies.
     */
    private suspend fun join(
        offer: ReInitOwnOffer,
        welcomeBytes: ByteArray,
        reference: RatchetTreeReference?,
    ): MarmotIngestResult {
        if (m.isUnlinkedDevice()) return MarmotIngestResult.Failure(MarmotManager.UNLINKED_WELCOME)
        val old = m.groupManager.getGroup(offer.oldNostrGroupId) ?: return MarmotIngestResult.Failure("reinit_predecessor_mismatch: the predecessor ${offer.oldNostrGroupId.take(8)}… is unknown here")
        val reinit = old.reInitPending
        // `protocol-core/reinit.md` step 1: held while the predecessor has no ReInit yet or a pass
        // on it has not settled, so a ReInit on a losing branch never founds a successor here.
        if (reinit == null || m.lifecycle(offer.oldNostrGroupId) != GroupLifecycleState.STABLE) {
            mutex.withLock { deferred.getOrPut(offer.oldNostrGroupId) { mutableListOf() }.add { join(offer, welcomeBytes, reference) } }
            return MarmotIngestResult.Ignored(DEFERRED)
        }
        val origin = GroupReInitV1.originIn(reinit.extensions) ?: return MarmotIngestResult.Failure("reinit_predecessor_mismatch: the ReInit names no origin")
        val bundle = KeyPackageBundleCodec.decode(offer.bundle)
        if (bundle.keyPackage.cipherSuite != reinit.cipherSuite) return MarmotIngestResult.Failure("reinit_predecessor_mismatch: the offer is not of the ReInit's suite")
        // `features/ratchet-tree-reference.md`: the tree inline or by reference, never both.
        val ratchetTree =
            when (val tree = m.inboundProcessor.referencedRatchetTree(reference, welcomeBytes, bundle)) {
                is MarmotInboundProcessor.ReferencedTree.Inline -> null
                is MarmotInboundProcessor.ReferencedTree.Fetched -> tree.bytes
                is MarmotInboundProcessor.ReferencedTree.Refused -> return MarmotIngestResult.Failure(tree.reason)
            }
        val staged =
            try {
                MlsGroup.stageSuccessorWelcome(welcomeBytes, bundle, old, MarmotGroupPolicy, ratchetTree)
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                return MarmotIngestResult.Failure("reinit_predecessor_mismatch: ${e.message}", e)
            }
        try {
            check(staged.epoch == 1L) { "invalid_encoding: a ReInit Welcome is at epoch 1" }
            check(staged.groupId.contentEquals(reinit.groupId)) { "reinit_predecessor_mismatch: the Welcome is for another group" }
            val joinedOrigin = GroupReInitV1.originIn(staged.extensions) ?: throw IllegalStateException("reinit_predecessor_mismatch: the successor carries no origin")
            check(joinedOrigin == origin) { "reinit_predecessor_mismatch: the successor's origin differs from the ReInit's" }
            GroupReInitRules.verifySuccessorTree(
                oldGroupId = old.groupId,
                oldSuite = old.cipherSuite.id,
                oldLeaves = GroupReInitRules.oldLeavesOf(old.view()),
                creatorSignatureKey = origin.primaryCreatorSignatureKey,
                welcomeSender = staged.welcomer,
                newLeaves = staged.members().map { it.second },
            )
        } catch (e: IllegalStateException) {
            return MarmotIngestResult.Failure(e.message ?: "reinit Welcome refused", e)
        }
        val joined = staged.join()
        val newNostrId = joined.currentNostrGroupId() ?: return MarmotIngestResult.Failure("the successor carries no routing")
        if (m.groupManager.isMember(newNostrId)) return MarmotIngestResult.AlreadyInGroup(newNostrId)
        m.adoptSuccessorGroup(newNostrId, joined, predecessor = offer.oldNostrGroupId)
        mutex.withLock {
            val s = state()
            s.offers.filter { it.oldNostrGroupId == offer.oldNostrGroupId }.forEach { it.wrapPrivateKey.fill(0) }
            save(s.copy(offers = s.offers.filterNot { it.oldNostrGroupId == offer.oldNostrGroupId }, lineage = s.lineage + (offer.oldNostrGroupId to newNostrId)))
        }
        Log.d(TAG) { "Followed the ReInit of ${offer.oldNostrGroupId.take(8)}… into ${newNostrId.take(8)}…" }
        return MarmotIngestResult.JoinedGroup(newNostrId, needsKeyPackageRotation = false)
    }

    /** After a commit in [nostrGroupId]: a deferred ReInit Welcome may now apply. */
    internal suspend fun onCommitApplied(
        nostrGroupId: HexKey,
        committer: HexKey? = null,
    ) {
        // A frozen group applies no later commit, so the one that froze it lands here once.
        if (m.groupManager.getGroup(nostrGroupId)?.reInitPending != null && committer != null) recordReInitializedRow(nostrGroupId, committer)
        if (m.groupManager.getGroup(nostrGroupId)?.reInitPending == null || m.lifecycle(nostrGroupId) != GroupLifecycleState.STABLE) return
        val waiting = mutex.withLock { deferred.remove(nostrGroupId) } ?: return
        for (retry in waiting) {
            val result = retry()
            Log.d(TAG) { "Deferred ReInit Welcome for ${nostrGroupId.take(8)}…: $result" }
        }
    }

    // --- Helpers --------------------------------------------------------------------------------

    /**
     * The kind 1210 `group_reinitialized` row MDK writes in the predecessor when its ReInit commit
     * applies, attributed to [actor] (the committer) and naming the successor's group id and suite.
     */
    private suspend fun recordReInitializedRow(
        nostrGroupId: HexKey,
        actor: HexKey,
    ) {
        val reinit = m.groupManager.getGroup(nostrGroupId)?.reInitPending ?: return
        val row = MarmotSystemEvent(MarmotSystemType.GROUP_REINITIALIZED, actor = actor, newGroupId = reinit.groupId.toHexKey(), newCiphersuite = reinit.cipherSuite)
        m.recordSystemRow(nostrGroupId, row)
    }

    /** What a successor leaf advertises: this client's components with `0x8010`. */
    private fun successorComponents(): List<Int> = (m.advertisedComponents + GroupReInitV1.COMPONENT_ID).distinct()

    private suspend fun sendAppEvent(
        nostrGroupId: HexKey,
        kind: Int,
        content: String,
        now: Long,
    ) {
        val rumor: Event = RumorAssembler.assembleRumor(m.signer.pubKey, now, kind, emptyArray(), content)
        val outbound = m.buildGroupMessage(nostrGroupId, rumor)
        val relays = m.groupRelays(nostrGroupId).toSet()
        val ok =
            try {
                m.publisher.publish(outbound.signedEvent, relays)
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                Log.w(TAG, "could not publish a kind $kind in ${nostrGroupId.take(8)}…", e)
                false
            }
        if (!ok) Log.w(TAG) { "no relay took the kind $kind in ${nostrGroupId.take(8)}…" }
    }

    private suspend fun replaceUpgrade(upgrade: ReInitAdminUpgrade) {
        val s = state()
        save(s.copy(upgrades = s.upgrades.filterNot { it.nostrGroupId == upgrade.nostrGroupId } + upgrade))
    }

    private fun encodeExtensions(extensions: List<Extension>): ByteArray {
        val w = TlsWriter()
        w.putUint32(extensions.size.toLong())
        extensions.forEach { it.encodeTls(w) }
        return w.toByteArray()
    }

    private fun decodeExtensions(bytes: ByteArray): List<Extension> {
        val r = TlsReader(bytes)
        return List(r.readUint32().toInt()) { Extension.decodeTls(r) }
    }

    companion object {
        private const val TAG = "MarmotGroupReInit"

        /** MDK's `MAX_ANSWERED_REINIT_REQUEST_IDS`. */
        const val MAX_ANSWERED_REQUEST_IDS = 64

        /** The [MarmotIngestResult.Ignored] reason of a ReInit Welcome held for its commit. */
        const val DEFERRED = "reinit welcome deferred until its ReInit commit applies"
    }
}
