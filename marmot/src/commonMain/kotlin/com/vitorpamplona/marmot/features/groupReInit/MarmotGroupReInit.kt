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
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.marmot.MarmotInboundProcessor
import com.vitorpamplona.marmot.OutboundGroupEvent
import com.vitorpamplona.marmot.WelcomeDelivery
import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.DeviceRosterRules
import com.vitorpamplona.marmot.appComponents.GroupReInitV1
import com.vitorpamplona.marmot.appComponents.NostrRoutingV1
import com.vitorpamplona.marmot.appComponents.NostrWelcomeWrapKeyV1
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.features.deviceGroup.DeviceGroupOutbox
import com.vitorpamplona.marmot.features.deviceGroup.MarmotDeviceUnlinkedException
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeReference
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeSendPolicy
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
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.crypto.SignatureKeyPair
import com.vitorpamplona.mls.group.GroupView
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.group.MlsGroupState
import com.vitorpamplona.mls.messages.KeyPackageBundleCodec
import com.vitorpamplona.mls.messages.MlsKeyPackage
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
import kotlin.random.Random

/**
 * Which groups an active admin upgrades on its own (MDK 0.24.0's `ReInitAutoUpgradeTiers`):
 * [directMessages] for chats of one or two accounts (notes-to-self included), [multiMemberGroups]
 * for more. Both on by default, as MDK's app config (`ReInitAutoUpgradeTiers::all()`).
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
 * Where a reinitialized predecessor's successor stands for this device (MDK's
 * `ReInitSuccessorStatus`), for the frozen chat's notice.
 */
enum class ReInitSuccessorStatus {
    /** The ReInit settled and the successor's Welcome has not arrived yet. */
    AWAITING,

    /** This device holds the successor. */
    RECEIVED,

    /** A day passed (or the abandonment deadline) without the successor: the notice shows. */
    NOT_RECEIVED,

    /**
     * The user dismissed the notice; the predecessor is erased: its resumption PSKs are wiped from
     * its MLS state (memory and store) and its unused offers are gone.
     */
    DISMISSED,
}

/**
 * Group reinitialization, `marmot.group.reinit.v1` (`0x8010`): `protocol-core/reinit.md` and
 * `features/group-reinit.md`, as MDK 0.24.0 runs them (`cgka-engine/src/reinit.rs`,
 * `marmot-session/src/runtime/reinit_auto_upgrade.rs`).
 *
 * Every member: answers an active admin's kind 462 KeyPackage request with a kind 463 offer (an
 * unpublished single-use KeyPackage of the target suite whose leaf carries a `0x8010` proof signed
 * by its current leaf) after MDK's 5-60 s jitter, and joins the successor from the Epoch-1 ReInit
 * Welcome once the ReInit commit settled, checking the successor's tree against the predecessor's
 * leaves. A Welcome ahead of its commit waits durably (8 per predecessor, 64 in all).
 *
 * An active admin: asks for offers ([requestUpgrade]), asks again every 24 h or after an epoch
 * change, commits the pathless ReInit once every other leaf has an offer with a week left
 * ([commitUpgrade], Phase 1), then, once branch selection kept the ReInit, creates the successor
 * and seals one Welcome per leaf ([completeUpgrade], Phase 2). [advance] drives all of it, with the
 * auto-upgrade tiers and the random delays before the request and before the commit.
 *
 * A predecessor is retired: its traffic is dropped once the ReInit settled, and it is erased
 * (MDK's `resumption_psk_erased`) at the abandonment deadline, when the successor joins, or when
 * the user dismisses the "successor not received" notice ([successorStatus]): its unused offers
 * are wiped, its resumption PSKs are wiped from its MLS state and the wiped state saved
 * ([MlsGroupManager.wipeResumptionPsks][com.vitorpamplona.marmot.groups.MlsGroupManager.wipeResumptionPsks]),
 * its convergence window collapses to that wiped state,
 * and the mark refuses every later ReInit Welcome into it (see [ReInitPredecessor.erased]).
 *
 * Kinds 462 and 463 go through a durable outbox kept in [store]: a crash or an offline relay
 * does not lose one, and [advance] sends what is still owed.
 */
class MarmotGroupReInit internal constructor(
    private val m: MarmotManager,
) {
    /**
     * Every ReInit this device followed or ran, as MDK's continuity edges: what a backup lists in
     * its lineage and what a restore checks against the successor's origin. A predecessor-successor
     * pair stored without one (a layout-1 store) is read off the successor's origin while it still
     * carries one.
     */
    suspend fun reInitLinks(): List<ReInitLineageLink> {
        val s = mutex.withLock { state() }
        val missing =
            s.lineage.filter { (old, _) -> s.links.none { it.oldNostrGroupId == old } }.mapNotNull { (old, new) ->
                m.groupManager.getGroup(new)?.let { linkOf(old, new, it) }
            }
        return s.links + missing
    }

    private fun linkOf(
        oldNostrGroupId: HexKey,
        successorNostrGroupId: HexKey,
        successor: MlsGroup,
    ): ReInitLineageLink? {
        val origin = GroupReInitV1.originIn(successor.view().extensions) ?: return null
        return ReInitLineageLink(oldNostrGroupId, successorNostrGroupId, origin.oldGroupId, successor.groupId, origin.oldGroupEpoch, successor.cipherSuite.id, origin.primaryCreatorSignatureKey)
    }

    private fun List<ReInitLineageLink>.withLink(link: ReInitLineageLink?): List<ReInitLineageLink> = if (link == null) this else filterNot { it.oldNostrGroupId == link.oldNostrGroupId } + link

    /** Where the offers, open upgrades and lineage live; set before [restore]. The app encrypts it at rest. */
    @Volatile
    var store: MarmotReInitStore = InMemoryMarmotReInitStore()

    /** Which groups this device, as an active admin, upgrades on its own in [advance]. */
    @Volatile
    var autoUpgrade: ReInitAutoUpgradeTiers = ReInitAutoUpgradeTiers.ALL

    /**
     * The longest random delay, in seconds, before an automatic kind 462 and before the commit
     * (MDK's `reinit_auto_upgrade_delay_max`, 15 minutes). 0 runs every step at once, MDK's
     * `MaintenanceTiming::immediate()`; it also makes a member answer a request at once.
     */
    @Volatile
    var autoUpgradeDelayMaxSecs: Long = AUTO_UPGRADE_DELAY_MAX_SECS

    /** Called with each Welcome Phase 2 seals, besides keeping it for [pendingWelcomes]. */
    @Volatile
    var onWelcomes: (suspend (List<WelcomeDelivery>) -> Unit)? = null

    /** Guards [loaded] and every read-modify-write of [store]; never held across a signer or relay call. */
    private val mutex = Mutex()

    /**
     * Serializes the admin steps (request, Phase 1, Phase 2) so two of them never act on one upgrade
     * record at once: a UI's [commitUpgrade] racing [advance] would otherwise save two creator keys
     * and keep the one the published ReInit does not name. Held across signer and relay calls, but
     * no read and no member path takes it.
     */
    private val adminMutex = Mutex()
    private var loaded: ReInitStoreState? = null

    /** Offers that passed [GroupReInitRules.validateOffer], by [offerCacheKey], with their lifetime: an [advance] pass re-checks only the clock. */
    private val validatedOffers = LinkedHashMap<String, LongArray>()
    private val validatedOffersLock = Mutex()

    private val lineageFlow = MutableStateFlow<Map<HexKey, HexKey>>(emptyMap())

    /**
     * Every predecessor-to-successor link this device recorded, as it changes: a front end follows
     * it to show one conversation across a ReInit, whichever path adopted the successor (this
     * device's own upgrade, a Welcome, a Welcome that waited for its commit). Filled by [restore].
     */
    val lineageState: StateFlow<Map<HexKey, HexKey>> = lineageFlow.asStateFlow()

    /** The bytes of each record in [store] as [loaded] last saw them: [save] writes only the records that differ. */
    private var written: MutableMap<String, ByteArray> = HashMap()

    private suspend fun state(): ReInitStoreState =
        loaded ?: read().also {
            loaded = it
            lineageFlow.value = it.lineage.toMap()
        }

    /**
     * [store]'s records merged, after moving an older version's single blob into records: every
     * record written first, any record the blob does not hold deleted (a migration a crash cut
     * short wrote them), and the blob deleted last, so a crash midway migrates again.
     */
    private suspend fun read(): ReInitStoreState {
        written = HashMap()
        val legacy = store.loadLegacy()
        if (legacy != null) {
            val state = ReInitStoreState.decode(legacy)
            val records = state.records().mapValues { it.value.encode() }
            for ((key, bytes) in records) store.save(key, bytes)
            (store.keys() - records.keys).forEach { store.delete(it) }
            store.deleteLegacy()
            written.putAll(records)
            return state
        }
        val records = LinkedHashMap<String, ReInitStoreState>()
        for (key in store.keys()) {
            val bytes = store.load(key) ?: continue
            records[key] = ReInitStoreState.decode(bytes)
            written[key] = bytes
        }
        return ReInitStoreState.merge(records)
    }

    /**
     * Writes the records of [next] that changed, the groups' before [ReInitStoreState.GLOBAL_KEY]'s,
     * and deletes the ones it no longer has. A write that fails leaves [loaded] unset, so the next
     * read sees what the store holds, as a restart would.
     */
    private suspend fun save(next: ReInitStoreState) {
        val records = next.records().mapValues { it.value.encode() }
        val before = written
        loaded = null
        val changed = records.entries.filter { (key, bytes) -> before[key]?.contentEquals(bytes) != true }.sortedBy { it.key == ReInitStoreState.GLOBAL_KEY }
        for ((key, bytes) in changed) {
            store.save(key, bytes)
            before[key] = bytes
        }
        for (key in before.keys - records.keys) {
            store.delete(key)
            before.remove(key)
        }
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

    /** The retirement record of [nostrGroupId], once its ReInit settled here. */
    suspend fun predecessorRecord(nostrGroupId: HexKey): ReInitPredecessor? = mutex.withLock { state().predecessors.firstOrNull { it.nostrGroupId == nostrGroupId } }

    // --- Readiness and initiation (admin) ---------------------------------------------------

    /**
     * Why [nostrGroupId] cannot be upgraded to [targetSuite] by this device now, or null when it can:
     * the checks of `features/group-reinit.md` "Initiation and readiness" that do not depend on the
     * group's lifecycle ([upgradeBlockerNow] adds that one).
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
     * [upgradeBlocker], plus MDK's `ensure_reinit_stageable` lifecycle rule: a request or a ReInit
     * commit only goes out of a `Stable` group (no publish in flight, no convergence pass open).
     */
    suspend fun upgradeBlockerNow(
        nostrGroupId: HexKey,
        targetSuite: Int = MlsCiphersuite.PQ.id,
    ): String? {
        upgradeBlocker(nostrGroupId, targetSuite)?.let { return it }
        val lifecycle = m.lifecycle(nostrGroupId)
        if (lifecycle != GroupLifecycleState.STABLE) return "the group is $lifecycle, not Stable"
        return null
    }

    /**
     * Phase 0 (`features/group-reinit.md` "In-group KeyPackage collection"): send a kind 462 asking
     * every member for an offer of [targetSuite] now. Returns the request id. Offers already
     * received in this group still count.
     */
    suspend fun requestUpgrade(
        nostrGroupId: HexKey,
        targetSuite: Int = MlsCiphersuite.PQ.id,
        now: Long = TimeUtils.now(),
    ): String = adminMutex.withLock { requestUpgradeLocked(nostrGroupId, targetSuite, now) }

    private suspend fun requestUpgradeLocked(
        nostrGroupId: HexKey,
        targetSuite: Int,
        now: Long,
    ): String {
        if (m.isUnlinkedDevice()) throw MarmotDeviceUnlinkedException("upgrade a group")
        upgradeBlockerNow(nostrGroupId, targetSuite)?.let { throw IllegalStateException("Cannot upgrade $nostrGroupId: $it") }
        val requestId = newRequestId()
        val epoch = m.groupManager.getGroup(nostrGroupId)?.epoch ?: -1
        mutex.withLock {
            val s = state()
            val prior = s.upgrades.firstOrNull { it.nostrGroupId == nostrGroupId && it.targetCiphersuite == targetSuite && it.phase != ReInitAdminUpgrade.PHASE_COMMITTED }
            val next =
                prior?.copy(requestId = requestId, requestedAt = now, phase = ReInitAdminUpgrade.PHASE_COLLECTING, dueAt = 0, requestEpoch = epoch)
                    ?: ReInitAdminUpgrade(nostrGroupId, requestId, targetSuite, now, emptyList(), requestEpoch = epoch)
            save(s.copy(upgrades = s.upgrades.filterNot { it.nostrGroupId == nostrGroupId } + next))
        }
        sendAppEvent(nostrGroupId, MarmotReInitKinds.KEY_PACKAGE_REQUEST, ReInitKeyPackageRequestV1(targetSuite, requestId).encode(), now)
        return requestId
    }

    /**
     * The leaves of [nostrGroupId] an upgrade still waits on: every other non-blank leaf without a
     * selectable offer, one that still validates against the leaf as it is now and has at least
     * [GroupReInitV1.MIN_OFFER_REMAINING_LIFETIME_SECS] left (MDK's `all_offers_ready`).
     */
    suspend fun missingOffers(
        nostrGroupId: HexKey,
        now: Long = TimeUtils.now(),
    ): List<Int> {
        val group = m.groupManager.getGroup(nostrGroupId) ?: return emptyList()
        val upgrade = upgradeIn(nostrGroupId) ?: return emptyList()
        val offered = selectOffers(nostrGroupId, group, upgrade, now)
        return otherLeaves(group).filter { it !in offered }
    }

    private fun otherLeaves(group: MlsGroup): List<Int> = group.members().map { it.first }.filter { it != group.leafIndex }

    /**
     * MDK's staged creator offers: for every current non-blank leaf but this device's, the one
     * offer received from it that validates against the leaf as it is now and has a week left. An
     * offer from a leaf that has since left, or been replaced, is never selected.
     */
    private suspend fun selectOffers(
        nostrGroupId: HexKey,
        group: MlsGroup,
        upgrade: ReInitAdminUpgrade,
        now: Long,
    ): Map<Int, ReInitReceivedOffer> {
        val current = otherLeaves(group).toSet()
        val view = group.view()
        val selected = LinkedHashMap<Int, ReInitReceivedOffer>()
        for (offer in upgrade.offers) {
            if (offer.senderLeafIndex !in current || offer.senderLeafIndex in selected) continue
            if (isSelectable(nostrGroupId, group, view, upgrade.targetCiphersuite, offer, now)) selected[offer.senderLeafIndex] = offer
        }
        return selected
    }

    /**
     * [GroupReInitRules.validateOffer] with `requireMinRemainingLifetime`, its signature checks run
     * once per offer, leaf and epoch: a pass over an unchanged group re-checks only the clock.
     */
    private suspend fun isSelectable(
        nostrGroupId: HexKey,
        group: MlsGroup,
        view: GroupView,
        targetSuite: Int,
        offer: ReInitReceivedOffer,
        now: Long,
    ): Boolean {
        val oldLeaf = view.leafNode(offer.senderLeafIndex) ?: return false
        val key = offerCacheKey(nostrGroupId, group.epoch, offer, oldLeaf.signatureKey, targetSuite)
        val lifetime =
            validatedOffersLock.withLock { validatedOffers[key] }
                ?: try {
                    val kp = GroupReInitRules.validateOffer(view, group.epoch, offer.asWire(targetSuite), offer.senderLeafIndex, offer.senderPubKey, now, requireMinRemainingLifetime = false)
                    val range = kp.leafNode.lifetime ?: return false
                    longArrayOf(range.notBefore, range.notAfter).also { valid ->
                        validatedOffersLock.withLock {
                            validatedOffers[key] = valid
                            while (validatedOffers.size > MAX_VALIDATED_OFFERS) validatedOffers.remove(validatedOffers.keys.first())
                        }
                    }
                } catch (e: IllegalStateException) {
                    return false
                } catch (e: IllegalArgumentException) {
                    return false
                }
        return lifetime[0] <= now && now <= lifetime[1] && lifetime[1] >= now + GroupReInitV1.MIN_OFFER_REMAINING_LIFETIME_SECS
    }

    private fun offerCacheKey(
        nostrGroupId: HexKey,
        epoch: Long,
        offer: ReInitReceivedOffer,
        oldLeafSignatureKey: ByteArray,
        targetSuite: Int,
    ): String = "$nostrGroupId|$epoch|${offer.senderLeafIndex}|${offer.senderPubKey}|${oldLeafSignatureKey.toHexKey()}|$targetSuite|${offer.sendingEpoch}|${sha256(offer.keyPackage).toHexKey()}"

    /**
     * Phase 1 (`protocol-core/reinit.md`): once every other leaf has a selectable offer, commit the
     * sole pathless ReInit naming a fresh creator key of the target suite, a fresh 16-byte group id
     * and a rotated `nostr_group_id`, over exactly one selected offer per other leaf (MDK's staged
     * creator offers), which the record keeps for Phase 2. Returns whether a relay acknowledged it.
     *
     * Unacknowledged is not refused: the publish obligation stays open, the creator key stays in the
     * record, and [advance] ([completeUpgrade]) retries the publish until it resolves. The record
     * goes back to collecting only when nothing of the ReInit can still land.
     */
    suspend fun commitUpgrade(
        nostrGroupId: HexKey,
        now: Long = TimeUtils.now(),
    ): Boolean = adminMutex.withLock { commitUpgradeLocked(nostrGroupId, now) }

    private suspend fun commitUpgradeLocked(
        nostrGroupId: HexKey,
        now: Long,
    ): Boolean {
        if (m.isUnlinkedDevice()) throw MarmotDeviceUnlinkedException("upgrade a group")
        val upgrade = upgradeIn(nostrGroupId) ?: throw IllegalStateException("No upgrade was requested in $nostrGroupId")
        check(upgrade.phase != ReInitAdminUpgrade.PHASE_COMMITTED) { "The ReInit of $nostrGroupId was already committed" }
        upgradeBlockerNow(nostrGroupId, upgrade.targetCiphersuite)?.let { throw IllegalStateException("Cannot upgrade $nostrGroupId: $it") }
        val group = m.groupManager.getGroup(nostrGroupId) ?: throw IllegalStateException("not a member")
        val selected = selectOffers(nostrGroupId, group, upgrade, now)
        val missing = otherLeaves(group).filter { it !in selected }
        check(missing.isEmpty()) { "reinit_missing_valid_leaf_offer: leaves $missing have no valid offer" }
        val offers = selected.values.toList()
        phase2DeliveryProblem(group, offers)?.let { throw IllegalStateException(it) }

        val suite = MlsCiphersuite.fromId(upgrade.targetCiphersuite) ?: throw IllegalStateException("unknown ciphersuite")
        val creator = CurrentProfileGroupFactory.newLeafIdentity(m.signer, suite, successorComponents(), m.pqKeyPairOrNull()) { key -> m.deviceGroups?.ownTagComponents(key).orEmpty() }
        val requireV3Only = requiresV3Only(group, offers, suite, creator.leafExtensions)
        val newGroupId = RandomInstance.bytes(NEW_GROUP_ID_SIZE)
        val newNostrGroupId = RandomInstance.bytes(NostrRoutingV1.GROUP_ID_SIZE)
        val committed =
            upgrade.copy(
                offers = offers,
                creatorPrivateKey = creator.keyPair.privateKey,
                creatorPublicKey = creator.keyPair.publicKey,
                creatorLeafExtensions = encodeExtensions(creator.leafExtensions),
                newGroupId = newGroupId,
                newNostrGroupId = newNostrGroupId.toHexKey(),
                phase = ReInitAdminUpgrade.PHASE_COMMITTED,
                dueAt = 0,
                commitEpoch = group.epoch,
            )
        // Durable before the publish: a crash after a relay took the commit must still find the key.
        mutex.withLock { replaceUpgrade(committed) }
        val publication =
            try {
                m.publishReInitCommit(nostrGroupId) {
                    m.groupManager.stageOwn(nostrGroupId) { clone ->
                        val extensions = GroupReInitRules.buildReInitExtensions(clone.view().extensions, clone.groupId, clone.epoch, creator.keyPair.publicKey, newNostrGroupId, requireV3Only = requireV3Only)
                        clone.proposeReInit(newGroupId, GroupReInitRules.MLS_10, MlsCipherSuite.forId(suite.id), extensions)
                        clone.commit(pathWhenOptional = false)
                    }
                }
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                // Back to collecting only while nothing of ours can still land: no publish
                // obligation open (a relay may hold it) and no ReInit applied.
                val inFlight = m.lifecycle(nostrGroupId) == GroupLifecycleState.PENDING_PUBLISH || m.groupManager.getGroup(nostrGroupId)?.reInitPending != null
                if (!inFlight) {
                    mutex.withLock { replaceUpgrade(upgrade) }
                    committed.creatorPrivateKey.fill(0)
                }
                throw e
            }
        // Unconfirmed is not rejected (`commitAndPublish` leaves the obligation UNKNOWN and
        // retryable): members may already have frozen on the relay's copy, so the creator key stays
        // and [completeUpgrade] retries the publish. The `group_reinitialized` row is written once
        // the ReInit settles ([noteSettled]), whichever path confirmed it.
        // The applied ReInit opened a convergence pass (`Recovering`) that nothing else carries.
        if (publication.confirmed) m.carryConvergence()
        return publication.confirmed
    }

    /**
     * MDK's `reinit_upgrade_account_proof_transition`: a move to a post-quantum suite requires
     * `{0x8011}` alone (`RequireV3Only`) when the creator, every predecessor leaf and every offer
     * carry a valid `0x8011`; otherwise the predecessor's proof requirement is kept (`Preserve`).
     */
    private fun requiresV3Only(
        group: MlsGroup,
        offers: List<ReInitReceivedOffer>,
        suite: MlsCiphersuite,
        creatorLeafExtensions: List<Extension>,
    ): Boolean {
        if (suite != MlsCiphersuite.PQ) return false
        val view = group.view()
        if (AccountIdentityProofs.requiredBy(view.extensions) == AccountIdentityProofs.ProofSet(v2 = false, v3 = true)) return false
        if (AppDataDictionary.fromExtensions(creatorLeafExtensions)?.contains(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3) != true) return false
        val parentSuite = MlsCiphersuite.fromId(view.cipherSuite) ?: return false
        val v3Only = AccountIdentityProofs.ProofSet(v2 = false, v3 = true)
        for (i in 0 until view.leafCount) {
            val leaf = view.leafNode(i) ?: continue
            if (AccountIdentityProofs.leafProblem(leaf, parentSuite, v3Only) != null) return false
        }
        return offers.all { offer ->
            val kp =
                try {
                    KeyPackageUtils.decodeKeyPackage(offer.keyPackage)
                } catch (e: IllegalArgumentException) {
                    return false
                }
            AccountIdentityProofs.leafProblem(kp.leafNode, suite, v3Only, AccountIdentityProofs.Scope.LOCAL) == null
        }
    }

    /**
     * Phase 2: in a predecessor whose ReInit commit settled, create the successor with the offered
     * KeyPackages, adopt it, record the lineage, and seal one Welcome per leaf (kind 442
     * `delivery_kind = 2` for an offer carrying `0x8014`, else kind 444 with an `i` tag). Returns the
     * successor's nostr group id, or null while the predecessor is not ready. An offer that lapsed
     * abandons the upgrade (fail closed, MDK's `ReInitOfferLapsed`); a ReInit that lost branch
     * selection ends this device's upgrade, so a later pass starts a fresh one.
     */
    suspend fun completeUpgrade(
        nostrGroupId: HexKey,
        now: Long = TimeUtils.now(),
    ): HexKey? = adminMutex.withLock { completeUpgradeLocked(nostrGroupId, now) }

    private suspend fun completeUpgradeLocked(
        nostrGroupId: HexKey,
        now: Long,
    ): HexKey? {
        val upgrade = upgradeIn(nostrGroupId) ?: return null
        if (upgrade.phase != ReInitAdminUpgrade.PHASE_COMMITTED) return null
        // A Phase 2 built before a crash: finish that one, never a second successor.
        mutex.withLock { state().phase2.firstOrNull { it.oldNostrGroupId == nostrGroupId } }?.let { return finishPhase2(it, upgrade) }
        // The ReInit's publish went unacknowledged: retry it, as `commitAndPublish` would before
        // the group's next commit. Confirmed, it applies the ReInit here.
        if (m.lifecycle(nostrGroupId) == GroupLifecycleState.PENDING_PUBLISH) m.retryPendingPublishObligations(onlyGroupId = nostrGroupId)
        val group = m.groupManager.getGroup(nostrGroupId) ?: return null
        val settled = m.lifecycle(nostrGroupId) == GroupLifecycleState.STABLE
        val reinit = group.reInitPending
        if (reinit == null) {
            // Stable with no obligation left and no ReInit applied: ours did not land (an ordinary
            // Commit from the same epoch won, or the publish failed for good), and cannot any more.
            if (settled && upgrade.commitEpoch >= 0 && group.epoch >= upgrade.commitEpoch) {
                Log.d(TAG) { "The ReInit of ${nostrGroupId.take(8)}… did not land; a later pass starts over" }
                dropUpgrade(nostrGroupId)
            }
            return null
        }
        if (!settled) {
            // A ReInit confirmed on a retry opened a convergence pass that nothing else carries.
            m.carryConvergence()
            return null
        }
        // Our ReInit is not the one that settled (another admin's won): ours is void, and this
        // device follows the winner's Welcome as any member does.
        if (!reinit.groupId.contentEquals(upgrade.newGroupId)) {
            dropUpgrade(nostrGroupId)
            return null
        }
        noteSettled(nostrGroupId, now)
        val view = group.view()
        val targetRequired = GroupReInitRules.requiredComponents(reinit.extensions)
        val keyPackages =
            try {
                upgrade.offers.map { offer ->
                    val kp =
                        GroupReInitRules.validateOffer(
                            view,
                            group.epoch,
                            offer.asWire(upgrade.targetCiphersuite),
                            offer.senderLeafIndex,
                            offer.senderPubKey,
                            now,
                            requireMinRemainingLifetime = false,
                            targetRequiredComponents = targetRequired,
                        )
                    kp to offer
                }
            } catch (e: IllegalStateException) {
                Log.w(TAG, "Phase 2 of $nostrGroupId abandoned: an offer no longer validates", e)
                abandonPhase2(nostrGroupId)
                return null
            } catch (e: IllegalArgumentException) {
                Log.w(TAG, "Phase 2 of $nostrGroupId abandoned: an offer no longer decodes", e)
                abandonPhase2(nostrGroupId)
                return null
            }
        val leafExtensions = decodeExtensions(upgrade.creatorLeafExtensions)
        val suite = MlsCiphersuite.fromId(upgrade.targetCiphersuite) ?: return null
        val creator =
            MlsGroup.SuccessorCreator(
                SignatureKeyPair(upgrade.creatorPrivateKey, upgrade.creatorPublicKey),
                leafExtensions,
                MarmotCapabilities.currentProfileLeaf(MlsCiphersuite.preferenceOrder(m.supportedCiphersuites + suite.id)),
            )
        val kpBytes = keyPackages.map { it.first.toTlsBytes() }
        // `features/ratchet-tree-reference.md`, as MDK's external-tree Phase 2: the tree by reference
        // when every offer takes it that way and the send policy asks for it, inline otherwise.
        var inline: MlsGroup.SuccessorGroup? = null
        val byReferenceWanted =
            treeByReferencePossible(keyPackages.map { it.first }) &&
                when (m.ratchetTreeSendPolicy) {
                    RatchetTreeSendPolicy.INLINE -> {
                        false
                    }

                    RatchetTreeSendPolicy.WHEN_SUPPORTED -> {
                        true
                    }

                    RatchetTreeSendPolicy.WHEN_LARGE -> {
                        val built = group.reinit(kpBytes, includeRatchetTreeInWelcome = true, creator = creator)
                        inline = built
                        // The largest one-recipient Welcome, as it travels (about 7/3 of its MLS bytes).
                        val largest = built.commit.welcomeBytes?.let { w -> WelcomeInspection.splitPerRecipient(w).maxOfOrNull { it.second.size } } ?: 0
                        largest.toLong() * 7 / 3 > RatchetTreeSendPolicy.INLINE_THRESHOLD_BYTES
                    }
                }
        var reference: RatchetTreeReference? = null
        var chosen = inline
        if (byReferenceWanted) {
            val byReference = group.reinit(kpBytes, includeRatchetTreeInWelcome = false, creator = creator)
            reference = m.uploadSuccessorTree(nostrGroupId, byReference.group)
            if (reference != null) {
                chosen = byReference
            } else {
                Log.w(TAG) { "No endpoint stored the successor's tree of ${nostrGroupId.take(8)}…; its Welcomes carry it inline" }
            }
        }
        val successor = chosen ?: group.reinit(kpBytes, includeRatchetTreeInWelcome = true, creator = creator)
        val newNostrId = successor.group.currentNostrGroupId() ?: throw IllegalStateException("The successor carries no routing")
        val welcomeBytes = successor.commit.welcomeBytes ?: throw IllegalStateException("The successor's creation produced no Welcome")
        val relays = m.groupRelays(nostrGroupId)
        val perRecipient = WelcomeInspection.splitPerRecipient(welcomeBytes).associate { (ref, bytes) -> ref.toHexKey() to bytes }
        val deliveries =
            keyPackages.mapNotNull { (kp, offer) ->
                val ref = kp.reference()
                val single = perRecipient[ref.toHexKey()] ?: return@mapNotNull null
                val delivery =
                    when (val presence = NostrWelcomeWrapKeyV1.presenceIn(kp)) {
                        is NostrWelcomeWrapKeyV1.Presence.Present -> {
                            WelcomeDelivery(
                                WelcomeGiftWrap.wrapPqForRecipient(single, presence.key, ref, offer.senderPubKey, ratchetTree = reference, deliveryKind = MarmotPqWelcomeV1.DELIVERY_REINIT),
                                offer.senderPubKey,
                                MarmotPqWelcomeV1.KIND,
                            )
                        }

                        else -> {
                            WelcomeDelivery(WelcomeGiftWrap.wrapReInitForRecipient(Base64.encode(single), ref, relays, offer.senderPubKey, m.signer, ratchetTree = reference), offer.senderPubKey)
                        }
                    }
                // MDK's `deliver_until`: a week, or the KeyPackage's end if sooner.
                val until = minOf(now + WELCOME_DELIVERY_WINDOW_SECS, kp.leafNode.lifetime?.notAfter ?: Long.MAX_VALUE)
                val json = delivery.giftWrapEvent.toJson()
                if (json.length > MAX_WELCOME_EVENT_BYTES) Log.w(TAG) { "A successor Welcome of ${nostrGroupId.take(8)}… is ${json.length} bytes, past the ${MAX_WELCOME_EVENT_BYTES}-byte event size relays are asked to take" }
                ReInitPendingWelcome(delivery.giftWrapEvent.id, delivery.recipientPubKey, json, delivery.welcomeKind, until, oldNostrGroupId = nostrGroupId)
            }
        // Durable before the adoption: a crash from here on resumes into this successor.
        val staged = ReInitPhase2Staged(nostrGroupId, newNostrId, successor.group.saveState().encodeTls(), deliveries)
        mutex.withLock {
            val s = state()
            save(s.copy(phase2 = s.phase2.filterNot { it.oldNostrGroupId == nostrGroupId } + staged))
        }
        return finishPhase2(staged, upgrade, successor.group)
    }

    /**
     * Phase 2's second half, idempotent: adopt the staged successor (unless this device already
     * holds it), then record the lineage, queue its Welcomes, retire the predecessor's offers and
     * end the upgrade, in one save.
     */
    private suspend fun finishPhase2(
        staged: ReInitPhase2Staged,
        upgrade: ReInitAdminUpgrade,
        built: MlsGroup? = null,
    ): HexKey {
        val oldId = staged.oldNostrGroupId
        val newNostrId = staged.newNostrGroupId
        val successor =
            m.groupManager.getGroup(newNostrId)
                ?: (built ?: MlsGroup.restore(MlsGroupState.decodeTls(staged.successorState), MarmotGroupPolicy))
        m.adoptSuccessorGroup(newNostrId, successor, predecessor = oldId)
        val held = m.groupManager.getGroup(newNostrId) ?: successor
        mutex.withLock {
            val s = state()
            val retired = s.offers.filter { it.oldNostrGroupId == oldId }
            val ids = staged.welcomes.map { it.id }.toSet()
            save(
                s.copy(
                    offers = s.offers - retired.toSet(),
                    upgrades = s.upgrades.filterNot { it.nostrGroupId == oldId },
                    pendingWelcomes = s.pendingWelcomes.filterNot { it.id in ids } + staged.welcomes,
                    lineage = s.lineage + (oldId to newNostrId),
                    links = s.links.withLink(linkOf(oldId, newNostrId, held)),
                    // MDK's `resumption_psk_erased`: the mark here, the PSK wiped below.
                    predecessors = s.predecessors.map { if (it.nostrGroupId == oldId) it.copy(erased = true) else it },
                    deferredWelcomes = s.deferredWelcomes.filterNot { it.oldNostrGroupId == oldId },
                    phase2 = s.phase2.filterNot { it.oldNostrGroupId == oldId },
                ),
            )
            retired.forEach { it.wipe() }
        }
        wipeResumptionPsk(oldId)
        // The successor's state holds the creator key now; the record's copy is gone with it.
        upgrade.creatorPrivateKey.fill(0)
        val sealed = staged.welcomes.mapNotNull { it.toDelivery() }
        onWelcomes?.let { deliver -> if (sealed.isNotEmpty()) deliver(sealed) }
        Log.d(TAG) { "Reinitialized ${oldId.take(8)}… into ${newNostrId.take(8)}…, ${sealed.size} Welcome(s)" }
        return newNostrId
    }

    private fun ReInitPendingWelcome.toDelivery(): WelcomeDelivery? = (Event.fromJsonOrNull(giftWrapJson) as? GiftWrapEvent)?.let { WelcomeDelivery(it, recipientPubKey, welcomeKind) }

    /** Whether Phase 2 can send the tree by reference: [MarmotManager.ratchetTreeBlobs] is set, the send policy is not inline, and every offer lists `0xf2e1`. */
    private fun treeByReferencePossible(keyPackages: List<MlsKeyPackage>): Boolean = m.ratchetTreeBlobs != null && m.ratchetTreeSendPolicy != RatchetTreeSendPolicy.INLINE && keyPackages.isNotEmpty() && keyPackages.all { MarmotCapabilities.joinsFromTreeReference(it) }

    /**
     * Why Phase 2 could not reach every member of [group] over [offers], or null: checked before the
     * ReInit commit (MDK commits Phase 1 only once Phase 2 can deliver, `EventTooLarge`). A Welcome
     * that must carry the tree inline is estimated from the offers' sizes.
     */
    private fun phase2DeliveryProblem(
        group: MlsGroup,
        offers: List<ReInitReceivedOffer>,
    ): String? {
        val kps =
            try {
                offers.map { KeyPackageUtils.decodeKeyPackage(it.keyPackage) }
            } catch (e: IllegalArgumentException) {
                return "reinit_missing_valid_leaf_offer: an offer does not decode"
            }
        if (treeByReferencePossible(kps)) return null
        // The successor's tree: every offered leaf, the creator's (about the largest offer), and a
        // parent node per leaf at most, each with an HPKE key of the target suite.
        val largest = offers.maxOfOrNull { it.keyPackage.size.toLong() } ?: 0L
        val parentKey =
            kps.maxOfOrNull {
                it.leafNode.encryptionKey.size
                    .toLong()
            } ?: 0L
        val tree = offers.sumOf { it.keyPackage.size.toLong() } + largest + (offers.size + 1) * (parentKey + PARENT_NODE_OVERHEAD_BYTES) + group.view().extensions.sumOf { it.extensionData.size.toLong() }
        return inlineWelcomeProblem(tree, offers.size + 1)
    }

    /** The successor Welcomes Phase 2 sealed and the app has not yet reported delivered, minus those past their `deliver_until`. */
    suspend fun pendingWelcomes(now: Long = TimeUtils.now()): List<WelcomeDelivery> =
        mutex.withLock {
            val s = state()
            val (live, lapsed) = s.pendingWelcomes.partition { it.deliverUntil >= now }
            if (lapsed.isNotEmpty()) {
                Log.w(TAG) { "${lapsed.size} successor Welcome(s) passed their delivery deadline undelivered" }
                save(s.copy(pendingWelcomes = live))
            }
            live.mapNotNull { it.toDelivery() }
        }

    /** The app delivered the Welcome whose gift wrap id is [giftWrapId]. */
    suspend fun welcomeDelivered(giftWrapId: HexKey) =
        mutex.withLock {
            val s = state()
            save(s.copy(pendingWelcomes = s.pendingWelcomes.filterNot { it.id == giftWrapId }))
        }

    /**
     * Drives every upgrade forward, as the app's timer (MDK's maintenance pass): sends what the
     * outbox still owes, retires predecessors, answers requests whose jitter ran out, and, as an
     * active admin, runs MDK's auto-upgrade schedule: a random delay, the kind 462, a re-request
     * every 24 h or after an epoch change, a second random delay once every offer is in, the
     * commit, and Phase 2 once branch selection kept it. At most one request or commit goes out
     * per pass (MDK's `MAX_REINIT_AUTO_UPGRADE_SENDS_PER_PASS`). Returns the groups it acted on.
     */
    suspend fun advance(now: Long = TimeUtils.now()): List<HexKey> {
        // An unlinked device acts for the account no more (`device-group.md` "On the removed device").
        if (!isSupported || m.isUnlinkedDevice()) return emptyList()
        flushOutbox()
        pruneExpired(now)
        retirePredecessors(now)
        answerOwed(now)
        val acted = mutableListOf<HexKey>()
        var sends = 0
        for (groupId in m.groupManager.activeGroupIds()) {
            try {
                when (adminMutex.withLock { adminStep(groupId, now, sends < MAX_SENDS_PER_PASS) }) {
                    StepOutcome.SENT -> {
                        sends++
                        acted += groupId
                    }

                    StepOutcome.ACTED -> {
                        acted += groupId
                    }

                    StepOutcome.IDLE -> {}
                }
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                Log.w(TAG, "ReInit of ${groupId.take(8)}… did not advance", e)
            }
        }
        return acted
    }

    /**
     * Sends what this device owes and nothing more: the outbox, then every answer whose jitter ran
     * out. The member half of [advance], for a client without its timer (`amy` between verbs), so
     * it starts no upgrade of its own. Returns how many messages a relay took.
     */
    suspend fun sendOwed(now: Long = TimeUtils.now()): Int {
        if (!isSupported || m.isUnlinkedDevice()) return 0
        pruneExpired(now)
        return flushOutbox() + answerOwed(now)
    }

    /**
     * Erases this device's own offers past their `not_after` (with their private keys: no ReInit
     * Welcome can join with a lapsed KeyPackage) and, in an admin's collecting upgrades, the
     * received offers that lapsed.
     */
    private suspend fun pruneExpired(now: Long) =
        mutex.withLock {
            val s = state()
            val lapsed = s.offers.filter { it.notAfter < now }
            val upgrades = s.upgrades.map { u -> if (u.phase == ReInitAdminUpgrade.PHASE_COMMITTED || u.offers.none { it.notAfter < now }) u else u.copy(offers = u.offers.filter { it.notAfter >= now }) }
            if (lapsed.isEmpty() && upgrades.indices.all { upgrades[it] === s.upgrades[it] }) return@withLock
            save(s.copy(offers = s.offers - lapsed.toSet(), upgrades = upgrades))
            lapsed.forEach { it.wipe() }
        }

    private enum class StepOutcome { IDLE, ACTED, SENT }

    /** One group's step of MDK's `next_reinit_auto_upgrade` schedule. */
    private suspend fun adminStep(
        groupId: HexKey,
        now: Long,
        maySend: Boolean,
    ): StepOutcome {
        var upgrade = upgradeIn(groupId)
        if (upgrade == null) {
            if (!autoUpgradeWanted(groupId)) return StepOutcome.IDLE
            upgrade = ReInitAdminUpgrade(groupId, newRequestId(), MlsCiphersuite.PQ.id, now, emptyList(), phase = ReInitAdminUpgrade.PHASE_SCHEDULED, dueAt = now + randomDelay())
            mutex.withLock { replaceUpgrade(upgrade) }
            if (upgrade.dueAt > now) return StepOutcome.ACTED
        }
        if (upgrade.phase == ReInitAdminUpgrade.PHASE_COMMITTED) {
            return if (completeUpgradeLocked(groupId, now) != null) StepOutcome.ACTED else StepOutcome.IDLE
        }
        // MDK cancels the schedule once a leaf loses the capability, this device its admin rights,
        // or the group its eligibility; a lifecycle that is not Stable only waits.
        if (upgradeBlocker(groupId, upgrade.targetCiphersuite) != null) {
            dropUpgrade(groupId)
            return StepOutcome.ACTED
        }
        if (m.lifecycle(groupId) != GroupLifecycleState.STABLE) return StepOutcome.IDLE
        val group = m.groupManager.getGroup(groupId) ?: return StepOutcome.IDLE

        if (upgrade.phase == ReInitAdminUpgrade.PHASE_SCHEDULED) {
            if (now < upgrade.dueAt || !maySend) return StepOutcome.IDLE
            return try {
                requestUpgradeLocked(groupId, upgrade.targetCiphersuite, now)
                StepOutcome.SENT
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                retryLater(upgrade, now)
                throw e
            }
        }

        // PHASE_COLLECTING.
        if (upgrade.requestEpoch >= 0 && upgrade.requestEpoch != group.epoch) {
            // The request went out in an older epoch: a fresh one after a new delay.
            reschedule(upgrade, now)
            return maxOf(StepOutcome.ACTED, adminStep(groupId, now, maySend))
        }
        val ready = missingOffers(groupId, now).isEmpty()
        if (!ready) {
            if (upgrade.dueAt > 0) {
                // An offer lapsed or was evicted during the commit countdown: ask again.
                reschedule(upgrade, now)
                return maxOf(StepOutcome.ACTED, adminStep(groupId, now, maySend))
            }
            if (now - upgrade.requestedAt >= REREQUEST_SECS && maySend) {
                requestUpgradeLocked(groupId, upgrade.targetCiphersuite, now)
                return StepOutcome.SENT
            }
            return StepOutcome.IDLE
        }
        if (upgrade.dueAt == 0L) {
            val countdown = upgrade.copy(dueAt = now + randomDelay())
            mutex.withLock { replaceUpgrade(countdown) }
            if (countdown.dueAt > now) return StepOutcome.ACTED
        }
        if (now < (upgradeIn(groupId)?.dueAt ?: return StepOutcome.IDLE) || !maySend) return StepOutcome.IDLE
        return try {
            if (commitUpgradeLocked(groupId, now)) {
                StepOutcome.SENT
            } else {
                // Unacknowledged: the record stays committed, and the next pass retries the publish.
                StepOutcome.SENT
            }
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            upgradeIn(groupId)?.takeIf { it.phase != ReInitAdminUpgrade.PHASE_COMMITTED }?.let { retryLater(it, now) }
            throw e
        }
    }

    private suspend fun autoUpgradeWanted(nostrGroupId: HexKey): Boolean {
        if (upgradeBlockerNow(nostrGroupId) != null) return false
        val group = m.groupManager.getGroup(nostrGroupId) ?: return false
        if (successorOf(nostrGroupId) != null) return false
        val accounts =
            group
                .members()
                .mapNotNull { m.groupManager.memberIdentityHex(nostrGroupId, it.first) }
                .toSet()
                .size
        return autoUpgrade.covers(accounts)
    }

    /** MDK's fresh `RequestOffers`: a new request id after a new random delay; the offers already in stay. */
    private suspend fun reschedule(
        upgrade: ReInitAdminUpgrade,
        now: Long,
    ) = mutex.withLock { replaceUpgrade(upgrade.copy(requestId = newRequestId(), phase = ReInitAdminUpgrade.PHASE_SCHEDULED, dueAt = now + randomDelay())) }

    /** MDK's failure retry: the same step again after `rand[0, delay_max]`, at least a second. */
    private suspend fun retryLater(
        upgrade: ReInitAdminUpgrade,
        now: Long,
    ) = mutex.withLock { replaceUpgrade(upgrade.copy(dueAt = now + maxOf(1L, randomDelay()))) }

    /** `rand[0, delay_max]` seconds, rounded up, as MDK's `sample_inclusive(0, max_ms).div_ceil(1000)`. */
    private fun randomDelay(): Long {
        val max = autoUpgradeDelayMaxSecs
        if (max <= 0) return 0
        val ms = Random.nextLong(0, max * 1000 + 1)
        return (ms + 999) / 1000
    }

    /** MDK's answer jitter: uniform in `[5, min(60, delay_max)]` seconds, 0 when the max is 0. */
    private fun answerDelay(): Long {
        val max = autoUpgradeDelayMaxSecs
        if (max <= 0) return 0
        val upper = minOf(ANSWER_JITTER_MAX_SECS, max)
        val lower = minOf(ANSWER_JITTER_MIN_SECS, upper)
        return Random.nextLong(lower, upper + 1)
    }

    // --- Inbound app events -------------------------------------------------------------------

    /**
     * A kind 462 or 463 decrypted in [nostrGroupId] from leaf [senderLeafIndex]. A member owes a
     * request an offer, sent after MDK's jitter; the admin that asked records an offer. Never
     * stored as a message.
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
                MarmotReInitKinds.KEY_PACKAGE_REQUEST -> {
                    val request = GroupReInitRules.validateRequest(view, senderLeafIndex, inner.pubKey, inner.content)
                    // Only a suite this device runs is answered (MDK: the configured suites).
                    if (request.targetCiphersuite !in m.supportedCiphersuites) return
                    // One owed answer per group: a newer request replaces the older one.
                    val due = now + answerDelay()
                    mutex.withLock {
                        val s = state()
                        val owed = ReInitOwedAnswer(nostrGroupId, request.targetCiphersuite, request.requestId, due)
                        save(s.copy(owedAnswers = s.owedAnswers.filterNot { it.nostrGroupId == nostrGroupId } + owed))
                    }
                    if (due <= now) answerOwed(now, only = nostrGroupId)
                }

                MarmotReInitKinds.KEY_PACKAGE_OFFER -> {
                    recordOffer(nostrGroupId, group, ReInitKeyPackageOfferV1.decode(inner.content), senderLeafIndex, inner.pubKey, now)
                }
            }
        } catch (e: IllegalStateException) {
            Log.w(TAG) { "Refused a kind ${inner.kind} in ${nostrGroupId.take(8)}…: ${e.message}" }
        } catch (e: IllegalArgumentException) {
            Log.w(TAG) { "Refused a kind ${inner.kind} in ${nostrGroupId.take(8)}…: ${e.message}" }
        }
    }

    /**
     * Sends every owed answer whose jitter ran out (just [only]'s, when given). One whose group is
     * not `Stable` stays owed; one that fails any other way is dropped, and the admin asks again.
     * Returns how many a relay took (one it did not stays in the outbox).
     */
    private suspend fun answerOwed(
        now: Long,
        only: HexKey? = null,
    ): Int {
        var sent = 0
        val due = mutex.withLock { state().owedAnswers.filter { (only == null || it.nostrGroupId == only) && it.dueAt <= now } }
        for (owed in due) {
            val groupId = owed.nostrGroupId
            val group = m.groupManager.getGroup(groupId)
            if (group != null && group.reInitPending == null && m.lifecycle(groupId) != GroupLifecycleState.STABLE) continue
            mutex.withLock {
                val s = state()
                save(s.copy(owedAnswers = s.owedAnswers.filterNot { it.nostrGroupId == groupId && it.requestId == owed.requestId }))
            }
            if (group == null || group.reInitPending != null) continue
            try {
                if (answerRequest(groupId, group, ReInitKeyPackageRequestV1(owed.targetCiphersuite, owed.requestId), now)) sent++
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                Log.w(TAG, "Could not answer the ReInit request in ${groupId.take(8)}…", e)
            }
        }
        return sent
    }

    private suspend fun answerRequest(
        nostrGroupId: HexKey,
        group: MlsGroup,
        request: ReInitKeyPackageRequestV1,
        now: Long,
    ): Boolean {
        val suite = MlsCiphersuite.fromId(request.targetCiphersuite) ?: return false
        val ownLeaf = group.members().firstOrNull { it.first == group.leafIndex }?.second ?: return false

        fun ReInitStoreState.mine() = offers.filter { it.oldNostrGroupId == nostrGroupId && it.oldLeafIndex == group.leafIndex && it.oldLeafSignatureKey.contentEquals(ownLeaf.signatureKey) && it.targetCiphersuite == suite.id }

        // MDK's O(1) reuse: the same KeyPackage answers every request while it has a week left.
        fun List<ReInitOwnOffer>.retained() = firstOrNull { it.notAfter >= now + GroupReInitV1.MIN_OFFER_REMAINING_LIFETIME_SECS }
        val reusable =
            mutex.withLock {
                val mine = state().mine()
                if (mine.any { request.requestId in it.answeredRequestIds }) return false
                mine.retained()
            }
        // A new one is minted outside the lock: its account proofs go through the signer, which may
        // wait on the user (NIP-46, NIP-55) while every other ReInit call must still answer.
        val minted = if (reusable == null) mintOffer(nostrGroupId, group, ownLeaf.signatureKey, suite) else null
        val offer =
            mutex.withLock {
                val s = state()
                val mine = s.mine()
                if (mine.any { request.requestId in it.answeredRequestIds }) {
                    minted?.wipe()
                    return false
                }
                // Another answer may have stored an offer meanwhile: that one wins, ours is dropped.
                val chosen = mine.retained() ?: minted ?: reusable ?: return false
                if (chosen !== minted) minted?.wipe()
                val answered = (chosen.answeredRequestIds + request.requestId).takeLast(MAX_ANSWERED_REQUEST_IDS)
                val updated = ReInitOwnOffer(chosen.oldNostrGroupId, chosen.oldLeafIndex, chosen.oldLeafSignatureKey, chosen.targetCiphersuite, chosen.bundle, chosen.wrapPrivateKey, chosen.notAfter, answered)
                save(s.copy(offers = s.offers.filterNot { it.bundle.contentEquals(chosen.bundle) } + updated))
                updated
            }
        val keyPackage = KeyPackageBundleCodec.decode(offer.bundle).keyPackage
        val content = ReInitKeyPackageOfferV1(suite.id, group.leafIndex.toLong(), group.epoch, KeyPackageUtils.frameKeyPackage(keyPackage)).encode()
        return sendAppEvent(nostrGroupId, MarmotReInitKinds.KEY_PACKAGE_OFFER, content, now)
    }

    /**
     * A fresh single-use, non-last-resort KeyPackage of [suite] whose leaf proves [oldLeafKey]'s
     * consent. Its lifetime is the engine's default, 84 days backdated an hour: within MDK's
     * `REINIT_MAX_OFFER_LIFETIME_SECS` range (84 days + 1 h), which is all the spec bounds.
     */
    private suspend fun mintOffer(
        nostrGroupId: HexKey,
        group: MlsGroup,
        oldLeafKey: ByteArray,
        suite: MlsCiphersuite,
    ): ReInitOwnOffer {
        val components = (successorComponents() + GroupReInitRules.requiredComponents(group.view().extensions)).distinct()
        val wrapKey = if (AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1 in m.advertisedComponents) XWing.generateKeyPair() else null
        val bundle =
            CurrentProfileGroupFactory.createKeyPackage(m.signer, false, suite, components, m.ratchetTreeBlobs != null, wrapKey, m.supportedCiphersuites, m.pqKeyPairOrNull()) { key ->
                listOf(GroupReInitRules.leafProofComponent(GroupReInitV1.signLeafProof(group, key))) + m.deviceGroups?.ownTagComponents(key).orEmpty()
            }
        val notAfter =
            bundle.keyPackage.leafNode.lifetime
                ?.notAfter ?: 0
        return ReInitOwnOffer(nostrGroupId, group.leafIndex, oldLeafKey, suite.id, KeyPackageBundleCodec.encode(bundle), wrapKey?.privateKey ?: ByteArray(0), notAfter, emptyList())
    }

    /**
     * MDK's `record_valid_reinit_offer_in_group`: validated without the week-left rule (that one
     * applies when an offer is selected), and only the newest per leaf kept, by `sending_epoch`.
     */
    private suspend fun recordOffer(
        nostrGroupId: HexKey,
        group: MlsGroup,
        offer: ReInitKeyPackageOfferV1,
        senderLeafIndex: Int,
        senderPubKey: HexKey,
        now: Long,
    ) {
        val upgrade = upgradeIn(nostrGroupId) ?: return
        if (upgrade.phase == ReInitAdminUpgrade.PHASE_COMMITTED || offer.targetCiphersuite != upgrade.targetCiphersuite) return
        val kp = GroupReInitRules.validateOffer(group.view(), group.epoch, offer, senderLeafIndex, senderPubKey, now, requireMinRemainingLifetime = false)
        val received = ReInitReceivedOffer(senderLeafIndex, senderPubKey, offer.keyPackage, kp.leafNode.lifetime?.notAfter ?: 0, offer.sendingEpoch)
        mutex.withLock {
            val s = state()
            val current = s.upgrades.firstOrNull { it.nostrGroupId == nostrGroupId && it.phase != ReInitAdminUpgrade.PHASE_COMMITTED } ?: return
            val held = current.offers.firstOrNull { it.senderLeafIndex == senderLeafIndex }
            if (held != null && held.sendingEpoch > received.sendingEpoch) return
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
                state().offers.firstOrNull { it.keyPackageRefHex() == ref }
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
        return join(offer, bytes, reference, welcome.toJson())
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
            return join(offer, payload.mlsWelcome, payload.ratchetTree, rumor.toJson())
        }
        return null
    }

    /**
     * `protocol-core/reinit.md` "Receiver validation of ReInit Welcomes": the predecessor must be
     * reinitialized, settled and not yet erased, into the group the Welcome names; the successor's
     * extensions must be the ReInit's own, its tree the bijection of the predecessor's, and the
     * GroupInfo signer the named creator. Auto-accepted: the consent is the predecessor's. A
     * Welcome ahead of its ReInit commit waits in [store] until that commit settles.
     */
    private suspend fun join(
        offer: ReInitOwnOffer,
        welcomeBytes: ByteArray,
        reference: RatchetTreeReference?,
        rumorJson: String,
    ): MarmotIngestResult {
        if (m.isUnlinkedDevice()) return MarmotIngestResult.Failure(MarmotManager.UNLINKED_WELCOME)
        val oldId = offer.oldNostrGroupId
        val old = m.groupManager.getGroup(oldId) ?: return MarmotIngestResult.Failure("reinit_predecessor_mismatch: the predecessor ${oldId.take(8)}… is unknown here")
        val digest = sha256(welcomeBytes).toHexKey()
        val s0 = mutex.withLock { state() }
        if (digest in s0.acceptedWelcomes) {
            return s0.lineage[oldId]?.let { MarmotIngestResult.AlreadyInGroup(it) } ?: MarmotIngestResult.Ignored(ALREADY_PROCESSED)
        }
        val record = s0.predecessors.firstOrNull { it.nostrGroupId == oldId }
        if (record != null && (record.erased || record.dismissed)) return MarmotIngestResult.Failure("reinit_predecessor_mismatch: the predecessor's resumption PSK was erased")
        val reinit = old.reInitPending
        // `protocol-core/reinit.md` step 1: held while the predecessor has no ReInit yet or its pass
        // has not settled, so a ReInit on a losing branch never founds a successor here.
        if (reinit == null || m.lifecycle(oldId) != GroupLifecycleState.STABLE) return defer(oldId, rumorJson)
        val origin = GroupReInitV1.originIn(reinit.extensions) ?: return MarmotIngestResult.Failure("reinit_predecessor_mismatch: the ReInit names no origin")
        val bundle = KeyPackageBundleCodec.decode(offer.bundle)
        if (bundle.keyPackage.cipherSuite != reinit.cipherSuite) return MarmotIngestResult.Failure("reinit_predecessor_mismatch: the offer is not of the ReInit's suite")
        // `features/ratchet-tree-reference.md`: the tree inline or by reference, never both.
        val ratchetTree =
            when (val tree = m.inboundProcessor.referencedRatchetTree(reference, welcomeBytes, bundle, predecessor = old)) {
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
            // The suite: RFC 9420 §12.4.3.1 refuses a Welcome whose suite is not the KeyPackage's,
            // and the offer's KeyPackage was checked to be of the ReInit's suite above.
            // MDK compares the successor's GroupContext extensions with `new_extensions_tls` byte for byte.
            check(sameExtensions(staged.extensions, reinit.extensions)) { "reinit_predecessor_mismatch: the successor's extensions differ from the ReInit's" }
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
        } catch (e: IllegalArgumentException) {
            // A malformed `0x8010` in a successor leaf, say.
            return MarmotIngestResult.Failure(e.message ?: "reinit Welcome refused", e)
        }
        val joined = staged.join()
        val newNostrId = joined.currentNostrGroupId() ?: return MarmotIngestResult.Failure("the successor carries no routing")
        // Held already, with this predecessor's lineage unrecorded: a crash came between the
        // adoption and the save below. This Welcome, just verified against the predecessor, names
        // that successor, so the adoption is finished and the bookkeeping written now.
        val alreadyHeld = m.groupManager.isMember(newNostrId)
        m.adoptSuccessorGroup(newNostrId, joined, predecessor = oldId)
        val held = m.groupManager.getGroup(newNostrId) ?: joined
        mutex.withLock {
            val s = state()
            val retired = s.offers.filter { it.oldNostrGroupId == oldId }
            save(
                s.copy(
                    offers = s.offers - retired.toSet(),
                    lineage = s.lineage + (oldId to newNostrId),
                    links = s.links.withLink(linkOf(oldId, newNostrId, held)),
                    // MDK's `record_reinit_accepted_welcome_in`: the digest, and the PSK erased.
                    acceptedWelcomes = (s.acceptedWelcomes + digest).takeLast(MAX_ACCEPTED_WELCOMES),
                    predecessors = s.predecessors.map { if (it.nostrGroupId == oldId) it.copy(erased = true) else it },
                    deferredWelcomes = s.deferredWelcomes.filterNot { it.oldNostrGroupId == oldId },
                ),
            )
            retired.forEach { it.wipe() }
        }
        wipeResumptionPsk(oldId)
        Log.d(TAG) { "Followed the ReInit of ${oldId.take(8)}… into ${newNostrId.take(8)}…" }
        if (alreadyHeld) return MarmotIngestResult.AlreadyInGroup(newNostrId)
        return MarmotIngestResult.JoinedGroup(newNostrId, needsKeyPackageRotation = false)
    }

    /** MDK's `reinit_deferred` Welcome row: durable, at most 8 per predecessor and 64 in all, never evicted. */
    private suspend fun defer(
        oldId: HexKey,
        rumorJson: String,
    ): MarmotIngestResult =
        mutex.withLock {
            val s = state()
            if (s.deferredWelcomes.any { it.oldNostrGroupId == oldId && it.rumorJson == rumorJson }) return@withLock MarmotIngestResult.Ignored(DEFERRED)
            if (s.deferredWelcomes.count { it.oldNostrGroupId == oldId } >= MAX_DEFERRED_PER_PREDECESSOR || s.deferredWelcomes.size >= MAX_DEFERRED_TOTAL) {
                return@withLock MarmotIngestResult.Failure(DEFERRED_CAPACITY)
            }
            save(s.copy(deferredWelcomes = s.deferredWelcomes + ReInitDeferredWelcome(oldId, rumorJson)))
            MarmotIngestResult.Ignored(DEFERRED)
        }

    /**
     * Re-evaluates the Welcomes deferred for [nostrGroupId] (MDK's `reevaluate_pending_reinit_welcomes`).
     * Each stays in [store] until a definitive answer: one that still waits is not touched (no
     * rewrite), and a crash mid-retry loses none.
     */
    private suspend fun retryDeferred(nostrGroupId: HexKey) {
        val waiting = mutex.withLock { state().deferredWelcomes.filter { it.oldNostrGroupId == nostrGroupId } }
        for (w in waiting) {
            val rumor = Event.fromJsonOrNull(w.rumorJson)
            val result =
                try {
                    when {
                        rumor is WelcomeEvent -> tryJoin(rumor)
                        rumor?.kind == MarmotPqWelcomeV1.KIND -> tryJoinPq(rumor)
                        else -> null
                    }
                } catch (e: Exception) {
                    currentCoroutineContext().ensureActive()
                    MarmotIngestResult.Failure("deferred ReInit Welcome failed: ${e.message}", e)
                }
            Log.d(TAG) { "Deferred ReInit Welcome for ${nostrGroupId.take(8)}…: $result" }
            if (result == MarmotIngestResult.Ignored(DEFERRED)) continue
            // Joined, refused, or no offer of ours opens it any more: it never will.
            mutex.withLock {
                val s = state()
                val left = s.deferredWelcomes.filterNot { it.oldNostrGroupId == w.oldNostrGroupId && it.rumorJson == w.rumorJson }
                if (left.size != s.deferredWelcomes.size) save(s.copy(deferredWelcomes = left))
            }
        }
    }

    /** After a commit in [nostrGroupId]: the frozen group's row, and a deferred ReInit Welcome may now apply. */
    internal suspend fun onCommitApplied(
        nostrGroupId: HexKey,
        committer: HexKey? = null,
    ) {
        val group = m.groupManager.getGroup(nostrGroupId) ?: return
        if (group.reInitPending == null) return
        // A frozen group applies no later commit, so the one that froze it lands here once. This
        // device's own ReInit gets its row once it settles ([noteSettled]).
        if (committer != null && !isOwnReInit(nostrGroupId, group)) recordReInitializedRow(nostrGroupId, committer)
        // The ReInit opened a convergence pass; carry it to settlement, which [onSettled] follows.
        m.carryConvergence()
        onSettled(nostrGroupId)
    }

    /** A convergence pass in [nostrGroupId] settled: a ReInit it kept starts its retirement, and waiting Welcomes apply. */
    internal suspend fun onSettled(
        nostrGroupId: HexKey,
        now: Long = TimeUtils.now(),
    ) {
        if (m.groupManager.getGroup(nostrGroupId)?.reInitPending == null || m.lifecycle(nostrGroupId) != GroupLifecycleState.STABLE) return
        noteSettled(nostrGroupId, now)
        retryDeferred(nostrGroupId)
    }

    /**
     * The predecessor [nostrGroupId]'s ReInit settled: start its retirement clock. MDK's
     * `abandonment_deadline` is `min(settled + 84 d 1 h, the staged offers' not_after)` on the
     * committer and the latest own offer's `not_after` on a member.
     */
    private suspend fun noteSettled(
        nostrGroupId: HexKey,
        now: Long,
    ) {
        val first =
            mutex.withLock {
                val s = state()
                if (s.predecessors.any { it.nostrGroupId == nostrGroupId }) return@withLock false
                val cap = now + GroupReInitV1.MAX_OFFER_LIFETIME_SECS
                val upgrade = s.upgrades.firstOrNull { it.nostrGroupId == nostrGroupId && it.phase == ReInitAdminUpgrade.PHASE_COMMITTED }
                val deadline =
                    if (upgrade != null) {
                        minOf(cap, upgrade.offers.minOfOrNull { it.notAfter } ?: cap)
                    } else {
                        s.offers.filter { it.oldNostrGroupId == nostrGroupId }.maxOfOrNull { it.notAfter } ?: cap
                    }
                save(s.copy(predecessors = s.predecessors + ReInitPredecessor(nostrGroupId, now, deadline)))
                true
            }
        // This device's own ReInit, confirmed at once or on a later retry, gets its row here, once.
        val group = m.groupManager.getGroup(nostrGroupId) ?: return
        if (first && isOwnReInit(nostrGroupId, group)) recordReInitializedRow(nostrGroupId, m.signer.pubKey)
    }

    /** Whether the ReInit [group] holds is the one this device committed (its upgrade record names that successor). */
    private suspend fun isOwnReInit(
        nostrGroupId: HexKey,
        group: MlsGroup,
    ): Boolean {
        val reinit = group.reInitPending ?: return false
        val upgrade = upgradeIn(nostrGroupId) ?: return false
        return upgrade.phase == ReInitAdminUpgrade.PHASE_COMMITTED && reinit.groupId.contentEquals(upgrade.newGroupId)
    }

    /**
     * MDK's `sweep_expired_reinit_predecessors`: a predecessor past its abandonment deadline loses
     * its unused offers and waiting Welcomes, and no ReInit Welcome joins it any more. Settled
     * ReInits this device has not timed yet are timed here, and their waiting Welcomes retried.
     */
    private suspend fun retirePredecessors(now: Long) {
        for (groupId in m.groupManager.activeGroupIds()) {
            if (m.groupManager.getGroup(groupId)?.reInitPending == null) continue
            if (predecessorRecord(groupId) == null) onSettled(groupId, now)
        }
        val (lapsed, erased) =
            mutex.withLock {
                val p = state().predecessors
                p.filter { !it.erased && now >= it.abandonmentDeadline }.map { it.nostrGroupId } to p.filter { it.erased }.map { it.nostrGroupId }
            }
        lapsed.forEach { erase(it) }
        // A crash between an erase's mark and its wipe left the PSK behind, in the group's state or
        // its convergence window: wipe it now. A window already collapsed is not written again.
        erased.filter { m.groupManager.getGroup(it) != null }.forEach { wipeResumptionPsk(it) }
        // Only where a retry can decide: the predecessor settled its ReInit, or is gone. One still
        // waiting for its commit is left alone until [onSettled].
        mutex
            .withLock { state().deferredWelcomes.map { it.oldNostrGroupId }.distinct() }
            .filter { m.groupManager.getGroup(it) == null || isRetired(it) }
            .forEach { retryDeferred(it) }
    }

    /**
     * MDK's `resumption_psk_erased`, for real: wipes [nostrGroupId]'s resumption PSKs from its MLS
     * state and saves it, then collapses its convergence window to that wiped state, since the
     * window's older snapshots still carry them and a frozen predecessor selects no branch. Called
     * after the erased mark is saved, outside [mutex]; a failure is logged and the next [advance]
     * sweep retries it. Both steps skip a group already done.
     */
    private suspend fun wipeResumptionPsk(nostrGroupId: HexKey) {
        try {
            m.groupManager.wipeResumptionPsks(nostrGroupId)
            m.inboundProcessor.collapseConvergenceWindow(nostrGroupId)
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w(TAG, "Could not wipe the resumption PSKs of ${nostrGroupId.take(8)}…", e)
        }
    }

    private suspend fun erase(
        nostrGroupId: HexKey,
        dismissed: Boolean = false,
    ) {
        eraseMark(nostrGroupId, dismissed)
        wipeResumptionPsk(nostrGroupId)
    }

    private suspend fun eraseMark(
        nostrGroupId: HexKey,
        dismissed: Boolean,
    ) = mutex.withLock {
        val s = state()
        val retired = s.offers.filter { it.oldNostrGroupId == nostrGroupId }
        val known = s.predecessors.any { it.nostrGroupId == nostrGroupId }
        val now = TimeUtils.now()
        val predecessors =
            if (known) {
                s.predecessors.map { if (it.nostrGroupId == nostrGroupId) it.copy(erased = true, dismissed = dismissed || it.dismissed) else it }
            } else {
                s.predecessors + ReInitPredecessor(nostrGroupId, now, now, erased = true, dismissed = dismissed)
            }
        save(
            s.copy(
                offers = s.offers - retired.toSet(),
                deferredWelcomes = s.deferredWelcomes.filterNot { it.oldNostrGroupId == nostrGroupId },
                predecessors = predecessors,
            ),
        )
        retired.forEach { it.wipe() }
    }

    /**
     * Where [nostrGroupId]'s successor stands (MDK's `ReInitSuccessorStatus`), null when it is no
     * settled predecessor. The notice turns to [ReInitSuccessorStatus.NOT_RECEIVED] a day after
     * settlement, at the abandonment deadline if sooner, or at once when the PSK was erased.
     */
    suspend fun successorStatus(
        nostrGroupId: HexKey,
        now: Long = TimeUtils.now(),
    ): ReInitSuccessorStatus? =
        mutex.withLock {
            val s = state()
            if (s.lineage.containsKey(nostrGroupId)) return@withLock ReInitSuccessorStatus.RECEIVED
            val p = s.predecessors.firstOrNull { it.nostrGroupId == nostrGroupId } ?: return@withLock null
            when {
                p.dismissed -> ReInitSuccessorStatus.DISMISSED
                p.erased || now >= minOf(p.settledAt + SUCCESSOR_NOTICE_DELAY_SECS, p.abandonmentDeadline) -> ReInitSuccessorStatus.NOT_RECEIVED
                else -> ReInitSuccessorStatus.AWAITING
            }
        }

    /** The user dismissed the "successor not received" notice: MDK's `dismiss_reinit_predecessor` (PSK and offers erased). */
    suspend fun dismissSuccessorNotice(nostrGroupId: HexKey) {
        if (m.groupManager.getGroup(nostrGroupId)?.reInitPending == null) return
        erase(nostrGroupId, dismissed = true)
    }

    /**
     * Whether [nostrGroupId] is a predecessor whose ReInit settled (MDK's `Reinitialized`): its
     * traffic is dropped from here on, as MDK's `Ignored{UnknownGroup}`.
     */
    internal suspend fun isRetired(nostrGroupId: HexKey): Boolean = m.groupManager.getGroup(nostrGroupId)?.reInitPending != null && m.lifecycle(nostrGroupId) == GroupLifecycleState.STABLE

    /**
     * MDK's guards on a Welcome that is not a ReInit one (`group_lifecycle.rs`): it may not found a
     * ReInit successor (a GroupContext with a `0x8010` origin at epoch 1), nor join a group this
     * device knows as a successor or as a reinitialized predecessor. Throws to refuse it.
     */
    internal fun admitOrdinaryWelcome(
        group: MlsGroup,
        nostrGroupId: HexKey,
    ) {
        if (group.epoch == 1L && GroupReInitV1.originIn(group.view().extensions) != null) {
            throw IllegalStateException("reinit_predecessor_mismatch: an ordinary Welcome cannot found a ReInit successor")
        }
        val lineage = lineageFlow.value
        if (nostrGroupId in lineage.keys || nostrGroupId in lineage.values) {
            throw IllegalStateException("invalid_welcome: ${nostrGroupId.take(8)}… is a reinitialized group or its successor")
        }
    }

    // --- Outbox ---------------------------------------------------------------------------------

    /**
     * The kind 462/463 messages no relay has taken yet. [advance] sends them again; a front end
     * that publishes on its own may read this and report each with [groupEventDelivered].
     */
    suspend fun pendingGroupEvents(): List<OutboundGroupEvent> = mutex.withLock { state().outbox }

    /** A relay took the queued group event whose id is [eventId]. */
    suspend fun groupEventDelivered(eventId: HexKey) =
        mutex.withLock {
            val s = state()
            if (s.outbox.any { it.signedEvent.id == eventId }) save(s.copy(outbox = s.outbox.filterNot { it.signedEvent.id == eventId }))
        }

    /**
     * Publishes every queued kind 462/463 again and forgets each one a relay took. One whose group
     * is gone, retired or past the epoch it was sealed in is dropped: receivers could no longer
     * act on it, and the protocol asks again (a re-request after an epoch change). Returns how
     * many went out.
     */
    suspend fun flushOutbox(): Int {
        val queued = mutex.withLock { state().outbox }
        if (queued.isEmpty()) return 0
        var sent = 0
        for (event in queued) {
            val group = m.groupManager.getGroup(event.nostrGroupId)
            if (group == null || group.reInitPending != null || (event.epoch != null && event.epoch != group.epoch)) {
                groupEventDelivered(event.signedEvent.id)
                continue
            }
            if (publishQueued(event)) sent++
        }
        return sent
    }

    private suspend fun publishQueued(event: OutboundGroupEvent): Boolean {
        val ok =
            try {
                m.publisher.publish(event.signedEvent, m.groupRelays(event.nostrGroupId).toSet())
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                Log.w(TAG, "could not publish a queued ReInit message in ${event.nostrGroupId.take(8)}…", e)
                false
            }
        if (ok) {
            groupEventDelivered(event.signedEvent.id)
        } else {
            Log.w(TAG) { "no relay took a ReInit message in ${event.nostrGroupId.take(8)}…; it stays queued" }
        }
        return ok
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

    /**
     * Seals [content] as a kind [kind] for [nostrGroupId], queues it in the durable outbox, then
     * publishes it; it stays queued until a relay takes it ([flushOutbox]).
     */
    private suspend fun sendAppEvent(
        nostrGroupId: HexKey,
        kind: Int,
        content: String,
        now: Long,
    ): Boolean {
        val rumor: Event = RumorAssembler.assembleRumor(m.signer.pubKey, now, kind, emptyArray(), content)
        val outbound = m.buildGroupMessage(nostrGroupId, rumor)
        val queued =
            mutex.withLock {
                val s = state()
                if (s.outbox.size >= DeviceGroupOutbox.MAX_EVENTS) {
                    false
                } else {
                    save(s.copy(outbox = s.outbox + outbound))
                    true
                }
            }
        if (!queued) Log.w(TAG) { "the ReInit outbox is full; a kind $kind in ${nostrGroupId.take(8)}… goes out once" }
        val ok = publishQueued(outbound)
        if (!ok) Log.w(TAG) { "no relay took the kind $kind in ${nostrGroupId.take(8)}…" }
        return ok
    }

    private suspend fun dropUpgrade(nostrGroupId: HexKey) =
        mutex.withLock {
            val s = state()
            val dropped = s.upgrades.filter { it.nostrGroupId == nostrGroupId }
            save(s.copy(upgrades = s.upgrades - dropped.toSet(), phase2 = s.phase2.filterNot { it.oldNostrGroupId == nostrGroupId }))
            dropped.forEach { it.creatorPrivateKey.fill(0) }
        }

    /** Zeroes this offer's private keys in memory: the KeyPackage bundle (init, encryption and signature keys) and the wrap key. */
    private fun ReInitOwnOffer.wipe() {
        bundle.fill(0)
        wrapPrivateKey.fill(0)
    }

    /** Phase 2 cannot run (an offer lapsed): MDK erases the PSK and the offers and ends the upgrade. */
    private suspend fun abandonPhase2(nostrGroupId: HexKey) {
        dropUpgrade(nostrGroupId)
        erase(nostrGroupId)
    }

    private suspend fun replaceUpgrade(upgrade: ReInitAdminUpgrade) {
        val s = state()
        save(s.copy(upgrades = s.upgrades.filterNot { it.nostrGroupId == upgrade.nostrGroupId } + upgrade))
    }

    private fun newRequestId(): String = RandomInstance.bytes(32).toHexKey()

    private fun ReInitReceivedOffer.asWire(targetSuite: Int) = ReInitKeyPackageOfferV1(targetSuite, senderLeafIndex.toLong(), sendingEpoch, keyPackage)

    private fun ReInitOwnOffer.keyPackageRefHex(): String =
        KeyPackageBundleCodec
            .decode(bundle)
            .keyPackage
            .reference()
            .toHexKey()

    private fun sameExtensions(
        a: List<Extension>,
        b: List<Extension>,
    ): Boolean = a.size == b.size && a.indices.all { a[it].extensionType == b[it].extensionType && a[it].extensionData.contentEquals(b[it].extensionData) }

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

        /** MDK's `REINIT_AUTO_UPGRADE_DELAY_MAX_SECS`, 15 minutes. */
        const val AUTO_UPGRADE_DELAY_MAX_SECS = 15L * 60

        /** MDK's `REINIT_OFFER_REREQUEST_SECS`: an unanswered request is sent again after a day. */
        const val REREQUEST_SECS = 86_400L

        /** MDK's answer jitter bounds. */
        const val ANSWER_JITTER_MIN_SECS = 5L
        const val ANSWER_JITTER_MAX_SECS = 60L

        /** MDK's `MAX_REINIT_AUTO_UPGRADE_SENDS_PER_PASS`. */
        const val MAX_SENDS_PER_PASS = 1

        /** MDK's successor group id length (16 random bytes). */
        const val NEW_GROUP_ID_SIZE = 16

        /** MDK's `deliver_until` window for a successor Welcome. */
        const val WELCOME_DELIVERY_WINDOW_SECS = 7L * 24 * 60 * 60

        /** MDK's `REINIT_SUCCESSOR_NOTICE_DELAY_SECS`. */
        const val SUCCESSOR_NOTICE_DELAY_SECS = 86_400L

        /** MDK's deferred ReInit Welcome capacity, per predecessor and in all. */
        const val MAX_DEFERRED_PER_PREDECESSOR = 8
        const val MAX_DEFERRED_TOTAL = 64

        /** How many accepted ReInit Welcome digests are kept. */
        const val MAX_ACCEPTED_WELCOMES = 256

        /** The [MarmotIngestResult.Ignored] reason of a ReInit Welcome held for its commit. */
        const val DEFERRED = "reinit welcome deferred until its ReInit commit applies"

        /** How many validated offers [isSelectable] remembers. */
        private const val MAX_VALIDATED_OFFERS = 1024

        /**
         * The event size a successor Welcome must fit: the 2 MiB `transports/nostr.md` asks group and
         * inbox relays to accept (MDK's operated relays' `max_event_bytes`).
         */
        const val MAX_WELCOME_EVENT_BYTES = 2L * 1024 * 1024

        /** A parent node's bytes besides its HPKE key: parent hash, unmerged leaves, framing. */
        private const val PARENT_NODE_OVERHEAD_BYTES = 96L

        /** A Welcome's bytes besides the tree: GroupInfo, its signature, one recipient's secrets. */
        private const val WELCOME_OVERHEAD_BYTES = 8_192L

        /**
         * A gift-wrapped Welcome carrying [treeBytes] inline, on the wire: base64 inside two NIP-44
         * layers, each again base64, about 7/3 of the MLS bytes (as `RatchetTreeSendPolicy.WHEN_LARGE`).
         */
        internal fun estimatedWelcomeWireBytes(treeBytes: Long): Long = (treeBytes + WELCOME_OVERHEAD_BYTES) * 7 / 3

        /** Why an inline Phase 2 Welcome of a successor of [memberCount] leaves whose tree is about [estimatedTreeBytes] cannot go out, or null. */
        internal fun inlineWelcomeProblem(
            estimatedTreeBytes: Long,
            memberCount: Int,
        ): String? {
            val wire = estimatedWelcomeWireBytes(estimatedTreeBytes)
            if (wire <= MAX_WELCOME_EVENT_BYTES) return null
            return "reinit_welcome_too_large: a Welcome into the successor of $memberCount leaves would be about $wire bytes, past $MAX_WELCOME_EVENT_BYTES, and not every offer takes the tree by reference"
        }

        /** MDK's `ReInitDeferredCapacity`. */
        const val DEFERRED_CAPACITY = "reinit_deferred_capacity: too many ReInit Welcomes wait for their commit"

        /** MDK's `WelcomeAlreadyProcessed`. */
        const val ALREADY_PROCESSED = "welcome_already_processed"

        /** The [MarmotIngestResult.Ignored] reason of traffic in a retired predecessor. */
        const val RETIRED = "reinitialized predecessor"
    }
}
