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

import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.DeviceRosterRules
import com.vitorpamplona.marmot.appComponents.GroupReInitV1
import com.vitorpamplona.marmot.appComponents.MarmotProtocolProfile
import com.vitorpamplona.marmot.appComponents.NostrRoutingV1
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.marmot.groups.MarmotGroupPolicy
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.mls.InternalMlsApi
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentData
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.group.GroupView
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.group.PendingProposal
import com.vitorpamplona.mls.messages.MlsKeyPackage
import com.vitorpamplona.mls.messages.Proposal
import com.vitorpamplona.mls.tree.Credential
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.mls.tree.LeafNode
import com.vitorpamplona.quartz.nip01Core.core.toHexKey

/**
 * The rules of `protocol-core/reinit.md` and `features/group-reinit.md` that every member applies
 * alike, ported from MDK 0.24.0 (`cgka-engine/src/reinit.rs`): which upgrades are allowed, when a
 * group is ready, what a ReInit proposal and its commit must look like, what a kind 462 request
 * and a kind 463 offer must hold, and the leaf bijection of a successor's Epoch-1 tree.
 *
 * Failures throw [IllegalStateException] whose message starts with MDK's reason code, so a log
 * line names the same rule on both clients.
 */
@OptIn(InternalMlsApi::class)
object GroupReInitRules {
    /** RFC 9420's default extension types (§7.2), which a leaf never needs to list. */
    private val DEFAULT_EXTENSION_TYPES = 1..5

    /** RFC 9420's default proposal types, which a leaf never needs to list. */
    private val DEFAULT_PROPOSAL_TYPES = 1..7

    /** The only protocol version a ReInit may name. */
    const val MLS_10 = 1

    /**
     * Security rank of the suites Marmot runs: a ReInit only ever moves up (`protocol-core/reinit.md`
     * "Allowed ciphersuite transitions"), so today that is `0x0001` to `0x0020` and nothing else.
     */
    private fun rank(suite: Int): Int? =
        when (suite) {
            MlsCiphersuite.DEFAULT.id -> 0
            MlsCiphersuite.PQ.id -> 1
            else -> null
        }

    /** Whether a group on [from] may reinitialize onto [to]. */
    fun isAllowedUpgrade(
        from: Int,
        to: Int,
    ): Boolean {
        if (from == to) return false
        val a = rank(from) ?: return false
        val b = rank(to) ?: return false
        return b > a
    }

    /** The components the GroupContext [extensions] require. */
    fun requiredComponents(extensions: List<Extension>): Set<Int> = ComponentsList.supportedOrRequired(AppDataDictionary.fromExtensionsOrEmpty(extensions)).toSet()

    /** The components a leaf advertises in its own `app_components`. */
    fun advertisedComponents(leaf: LeafNode): Set<Int> =
        AppDataDictionary
            .fromExtensions(leaf.extensions)
            ?.let { ComponentsList.supportedOrRequired(it) }
            .orEmpty()
            .toSet()

    /**
     * The MLS extension and proposal types every successor leaf must support: the parent's
     * `required_capabilities` plus `0x0006` and `0x0008` (MDK's `expected_required_capabilities_sets`).
     */
    fun expectedRequiredCapabilities(parentExtensions: List<Extension>): Pair<Set<Int>, Set<Int>> {
        val exts = mutableSetOf(AppDataDictionary.EXTENSION_TYPE)
        val props = mutableSetOf(MlsGroup.APP_DATA_UPDATE_PROPOSAL_TYPE)
        MlsGroup.findRequiredCapabilities(parentExtensions)?.let {
            exts.addAll(it.extensions)
            props.addAll(it.proposals)
        }
        return exts to props
    }

    /** MDK's `leaf_meets_reinit_capabilities`: [leaf] can live in a successor on [targetSuite]. */
    fun leafMeetsCapabilities(
        leaf: LeafNode,
        targetSuite: Int,
        requiredExtensions: Set<Int>,
        requiredProposals: Set<Int>,
        requiredComponents: Set<Int>,
    ): Boolean {
        val caps = leaf.capabilities
        if (MLS_10 !in caps.versions || targetSuite !in caps.ciphersuites) return false
        if (!requiredExtensions.all { it in DEFAULT_EXTENSION_TYPES || it in caps.extensions }) return false
        if (!requiredProposals.all { it in DEFAULT_PROPOSAL_TYPES || it in caps.proposals }) return false
        val advertised =
            try {
                advertisedComponents(leaf)
            } catch (e: IllegalArgumentException) {
                return false
            }
        return GroupReInitV1.COMPONENT_ID in advertised && requiredComponents.all { it in advertised }
    }

    /**
     * The leaves of [group] not ready for a ReInit onto [targetSuite] (MDK's `reinit_readiness`):
     * every non-blank leaf must advertise the suite, the required capabilities and components, and
     * `0x8010`. Empty means ready.
     */
    fun unreadyLeaves(
        group: GroupView,
        targetSuite: Int,
    ): List<Int> {
        val (exts, props) = expectedRequiredCapabilities(group.extensions)
        val required = requiredComponents(group.extensions) + GroupReInitV1.COMPONENT_ID
        return (0 until group.leafCount).filter { i ->
            val leaf = group.leafNode(i) ?: return@filter false
            !leafMeetsCapabilities(leaf, targetSuite, exts, props, required)
        }
    }

    private fun refuse(reason: String): Nothing = throw IllegalStateException("authorization_failed: $reason")

    /**
     * The ReInit extensions an active admin proposes (MDK's `plan_reinit_commit`): the parent's
     * GroupContext with `0x8004` rotated to [newNostrGroupId] (on [relays], or the parent's), the
     * `0x8010` origin naming the epoch the commit creates and [creatorSignatureKey], and `0x8010`
     * added to the required `app_components`. [requireV3Only] is MDK's `RequireV3Only` account-proof
     * transition: `0x8011` required in place of `0x8009`.
     */
    fun buildReInitExtensions(
        parentExtensions: List<Extension>,
        parentGroupId: ByteArray,
        parentEpoch: Long,
        creatorSignatureKey: ByteArray,
        newNostrGroupId: ByteArray,
        relays: List<String>? = null,
        requireV3Only: Boolean = false,
    ): List<Extension> {
        val dictionary = AppDataDictionary.fromExtensionsOrEmpty(parentExtensions)
        val required = ComponentsList.supportedOrRequired(dictionary)
        var newRequired = if (GroupReInitV1.COMPONENT_ID in required) required else required + GroupReInitV1.COMPONENT_ID
        if (requireV3Only) {
            newRequired = newRequired.filter { it != AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2 }
            if (AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 !in newRequired) newRequired = newRequired + AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3
        }
        var newDictionary =
            dictionary
                .with(ComponentsList.APP_COMPONENTS_ID, ComponentsList.encode(newRequired))
                .with(GroupReInitV1.COMPONENT_ID, GroupReInitV1.Origin(parentGroupId, parentEpoch + 1, creatorSignatureKey).encode())
        dictionary[NostrRoutingV1.COMPONENT_ID]?.let {
            val old = NostrRoutingV1.decode(it)
            require(!old.nostrGroupId.contentEquals(newNostrGroupId)) { "the successor's nostr_group_id must be fresh" }
            newDictionary = newDictionary.with(NostrRoutingV1.COMPONENT_ID, NostrRoutingV1(newNostrGroupId, relays ?: old.relays).encode())
        }
        return parentExtensions.map { if (it.extensionType == AppDataDictionary.EXTENSION_TYPE) newDictionary.toExtension() else it }
    }

    /**
     * MDK's `validate_reinit_proposal_against_parent`: [reinit] is a ReInit every member of [parent]
     * accepts. Returns the origin it names.
     */
    fun validateProposal(
        parent: GroupView,
        reinit: Proposal.ReInit,
    ): GroupReInitV1.Origin {
        if (DeviceRosterRules.rosterOf(parent.extensions) != null || DeviceRosterRules.isRequired(parent.extensions)) refuse("reinit_disallowed_on_device_group")
        check(reinit.groupId.size in 1..GroupReInitV1.MAX_GROUP_ID) { "invalid_encoding: ReInit.group_id must be 1..255 bytes" }
        val parentGroupId = parent.groupId
        if (reinit.groupId.contentEquals(parentGroupId)) refuse("reinit_new_group_id_not_distinct")
        if (reinit.version != MLS_10) refuse("reinit_version_downgrade_or_unsupported")
        if (!isAllowedUpgrade(parent.cipherSuite, reinit.cipherSuite)) refuse("reinit_ciphersuite_not_allowed_upgrade")

        val newExts = reinit.extensions
        val parentCurrent = MarmotProtocolProfile.isCurrent(parent.extensions)
        val oldProofs = AccountIdentityProofs.requiredBy(parent.extensions)
        val newProofs = AccountIdentityProofs.requiredBy(newExts)
        if (parentCurrent) {
            AccountIdentityProofs.groupContextProblem(newExts)?.let { throw IllegalStateException("reinit proposal: $it") }
            if (oldProofs.v3 && !newProofs.v3) refuse("reinit_cannot_drop_account_identity_proof_v3")
        }
        if (MarmotProtocolProfile.isCurrent(newExts) != parentCurrent) refuse("reinit_cannot_change_protocol_profile")

        val newRequired = requiredComponents(newExts)
        val oldRequired = requiredComponents(parent.extensions)
        check(AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1 !in newRequired && AppComponentIds.LEAF_INSTANCE_V1 !in newRequired) { "reinit proposal: a GroupContext may not require 0x8013 or 0x8014" }
        if (AppComponentIds.DEVICE_ROSTER_V1 in newRequired) refuse("reinit_cannot_add_device_roster")
        if (GroupReInitV1.COMPONENT_ID !in newRequired) refuse("reinit_extensions_must_require_0x8010")
        for (component in oldRequired) {
            if (component in newRequired) continue
            if (parentCurrent && component == AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2 && newProofs.v3) continue
            refuse("reinit_drops_carried_required_component")
        }

        val oldDict = AppDataDictionary.fromExtensions(parent.extensions)
        val newDict = AppDataDictionary.fromExtensions(newExts) ?: throw IllegalStateException("invalid_encoding: ReInit extensions missing app_data_dictionary")
        if (newDict.contains(AppComponentIds.DEVICE_ROSTER_V1)) refuse("reinit_cannot_add_device_roster")
        val ids = (oldDict?.entries?.map { it.componentId }.orEmpty() + newDict.entries.map { it.componentId }).distinct().sorted()
        for (id in ids) {
            when (id) {
                ComponentsList.APP_COMPONENTS_ID, GroupReInitV1.COMPONENT_ID -> {}

                NostrRoutingV1.COMPONENT_ID -> {
                    val oldBytes = oldDict?.get(id)
                    val newBytes = newDict[id]
                    if ((oldBytes == null) != (newBytes == null)) refuse("reinit_routing_component_presence_mismatch")
                    if (oldBytes != null && newBytes != null) {
                        // Relays may change (`nostr-routing-v1.md`): an active admin migrates them here.
                        if (NostrRoutingV1.decode(oldBytes).nostrGroupId.contentEquals(NostrRoutingV1.decode(newBytes).nostrGroupId)) refuse("reinit_must_rotate_nostr_group_id")
                    }
                }

                else -> {
                    val oldBytes = oldDict?.get(id)
                    val newBytes = newDict[id]
                    val same = if (oldBytes == null || newBytes == null) oldBytes == null && newBytes == null else oldBytes.contentEquals(newBytes)
                    if (!same || (id in newRequired) != (id in oldRequired)) refuse("reinit_must_preserve_carried_components")
                }
            }
        }
        for (id in newRequired) {
            if (id == GroupReInitV1.COMPONENT_ID || id in oldRequired) continue
            if (parentCurrent && id == AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3) continue
            refuse("reinit_cannot_require_new_unrelated_components")
        }

        val originBytes = newDict[GroupReInitV1.COMPONENT_ID] ?: throw IllegalStateException("invalid_encoding: ReInit extensions missing 0x8010 origin")
        val origin = GroupReInitV1.decodeOrigin(originBytes)
        if (!origin.oldGroupId.contentEquals(parentGroupId)) refuse("reinit_origin_old_group_id_mismatch")
        if (parent.epoch < 0 || origin.oldGroupEpoch != parent.epoch + 1) refuse("reinit_origin_old_group_epoch_mismatch")
        val newSuite = MlsCipherSuite.forIdOrNull(reinit.cipherSuite) ?: refuse("reinit_ciphersuite_not_allowed_upgrade")
        check(origin.primaryCreatorSignatureKey.size == newSuite.signaturePublicKeyLength) { "invalid_encoding: primary_creator_signature_key is not a key of the new suite" }

        val (reqExts, reqProps) = expectedRequiredCapabilities(parent.extensions)
        val newCaps = MlsGroup.findRequiredCapabilities(newExts) ?: throw IllegalStateException("invalid_encoding: ReInit extensions missing required_capabilities")
        if (!reqExts.all { it in newCaps.extensions } || !reqProps.all { it in newCaps.proposals }) refuse("reinit_extensions_drop_required_capabilities")
        val allExts = reqExts + newCaps.extensions
        val allProps = reqProps + newCaps.proposals
        val parentSuite = MlsCiphersuite.fromId(parent.cipherSuite)
        for (i in 0 until parent.leafCount) {
            val leaf = parent.leafNode(i) ?: continue
            if (!newCaps.credentials.all { it in leaf.capabilities.credentials }) refuse("reinit_leaf_missing_required_capabilities")
            if (!leafMeetsCapabilities(leaf, reinit.cipherSuite, allExts, allProps, newRequired)) refuse("reinit_leaf_missing_required_capabilities")
            if (parentCurrent && parentSuite != null && AccountIdentityProofs.leafProblem(leaf, parentSuite, newProofs) != null) refuse("reinit_leaf_missing_required_account_proof")
        }
        return origin
    }

    /**
     * A commit carrying a ReInit (`protocol-core/reinit.md` "Pre-ReInit preparation and Commit
     * invariants"): the sole proposal, inline, without an UpdatePath, from an active admin, never in
     * a device group, and valid against the parent.
     */
    fun authorizeCommit(
        group: GroupView,
        proposals: List<PendingProposal>,
        committerLeafIndex: Int,
        hasUpdatePath: Boolean,
    ) {
        val reinits = proposals.filter { it.proposal is Proposal.ReInit }
        if (reinits.isEmpty()) return
        if (DeviceRosterRules.rosterOf(group.extensions) != null || DeviceRosterRules.isRequired(group.extensions)) refuse("reinit_disallowed_on_device_group")
        if (proposals.size != 1 || hasUpdatePath) refuse("reinit_commit_must_be_sole_without_path")
        val admins = MarmotGroupPolicy.adminIdentitiesIn(group.extensions)
        if (!MarmotGroupPolicy.isLeafAdmin(group, committerLeafIndex) || admins.isEmpty()) refuse("reinit_committer_not_admin")
        validateProposal(group, reinits.single().proposal as Proposal.ReInit)
    }

    /**
     * `group-reinit-v1.md` "GroupContext presence and immutability" and "Predecessor leaf proof":
     * outside a ReInit no commit adds, changes or removes the GroupContext `0x8010` origin, and a
     * `0x8010` leaf proof enters a tree only through the successor's Epoch-1 creation (the creator's
     * Adds at epoch 0 of a group whose GroupContext names its origin).
     */
    fun validateOrdinaryCommit(
        group: GroupView,
        proposals: List<PendingProposal>,
    ) {
        if (proposals.any { it.proposal is Proposal.ReInit }) return
        val creating = group.epoch == 0L && GroupReInitV1.originIn(group.extensions) != null
        for (pending in proposals) {
            when (val p = pending.proposal) {
                is Proposal.GroupContextExtensions -> {
                    val before = AppDataDictionary.fromExtensionsOrEmpty(group.extensions)[GroupReInitV1.COMPONENT_ID]
                    val after = AppDataDictionary.fromExtensionsOrEmpty(p.extensions)[GroupReInitV1.COMPONENT_ID]
                    val same = if (before == null || after == null) before == null && after == null else before.contentEquals(after)
                    if (!same) refuse("reinit_origin_is_immutable")
                }

                is Proposal.AppDataUpdate -> {
                    if (p.componentId == GroupReInitV1.COMPONENT_ID) refuse("reinit_origin_is_immutable")
                }

                is Proposal.Add -> {
                    if (!creating && GroupReInitV1.leafCarries(p.keyPackage.leafNode)) refuse("reinit_leaf_proof_outside_reinit")
                }

                else -> {}
            }
        }
    }

    /**
     * MDK's `validate_inbound_reinit_request_event`: a kind 462 [content] from leaf [senderLeafIndex]
     * of [group] is a request this member answers.
     */
    fun validateRequest(
        group: GroupView,
        senderLeafIndex: Int,
        senderPubKey: String,
        content: String,
    ): ReInitKeyPackageRequestV1 {
        if (DeviceRosterRules.rosterOf(group.extensions) != null || DeviceRosterRules.isRequired(group.extensions)) refuse("reinit_disallowed_on_device_group")
        val leafIdentity = group.memberIdentityHex(senderLeafIndex) ?: refuse("reinit_request_sender_blank")
        if (leafIdentity != senderPubKey) refuse("reinit_request_sender_identity_mismatch")
        if (leafIdentity !in MarmotGroupPolicy.adminIdentitiesIn(group.extensions)) refuse("reinit_request_sender_not_admin")
        val request = ReInitKeyPackageRequestV1.decode(content)
        if (!isAllowedUpgrade(group.cipherSuite, request.targetCiphersuite)) refuse("reinit_request_ciphersuite_not_allowed_upgrade")
        return request
    }

    /**
     * MDK's `validate_reinit_offer_key_package`: [offer], sent by leaf [senderLeafIndex] of [group]
     * (whose current state is at [currentEpoch]), carries a KeyPackage the successor's creator may
     * add for that leaf. [now] is in seconds; [requireMinRemainingLifetime] is the creator's check
     * at Phase 2 time. Returns the decoded KeyPackage.
     */
    fun validateOffer(
        group: GroupView,
        currentEpoch: Long,
        offer: ReInitKeyPackageOfferV1,
        senderLeafIndex: Int,
        senderPubKey: String,
        now: Long,
        requireMinRemainingLifetime: Boolean,
        targetRequiredComponents: Set<Int>? = null,
    ): MlsKeyPackage {
        if (DeviceRosterRules.rosterOf(group.extensions) != null || DeviceRosterRules.isRequired(group.extensions)) refuse("reinit_disallowed_on_device_group")
        if (!isAllowedUpgrade(group.cipherSuite, offer.targetCiphersuite)) refuse("reinit_offer_ciphersuite_not_allowed_upgrade")
        if (offer.senderLeafIndex != senderLeafIndex.toLong()) refuse("reinit_offer_sender_leaf_index_mismatch")
        if (offer.sendingEpoch > currentEpoch) refuse("reinit_offer_outside_leaf_incarnation")
        val oldLeaf = group.leafNode(senderLeafIndex) ?: refuse("reinit_offer_sender_leaf_blank")
        if (group.memberIdentityHex(senderLeafIndex) != senderPubKey) refuse("reinit_offer_sender_identity_mismatch")

        val keyPackage = KeyPackageUtils.decodeKeyPackage(offer.keyPackage)
        check(keyPackage.verifySignature()) { "kind 463 key_package signature does not verify" }
        if (keyPackage.cipherSuite != offer.targetCiphersuite) refuse("reinit_offer_ciphersuite_mismatch")
        if (keyPackage.isLastResort()) refuse("reinit_offer_cannot_be_last_resort")
        check(AppDataDictionary.fromExtensions(keyPackage.extensions)?.contains(GroupReInitV1.COMPONENT_ID) != true) { "kind 463 KeyPackage extensions cannot carry 0x8010" }
        val lifetime = keyPackage.leafNode.lifetime ?: throw IllegalStateException("kind 463 KeyPackage has no lifetime")
        check(lifetime.notBefore <= now && now <= lifetime.notAfter) { "kind 463 KeyPackage is outside its lifetime" }
        check(lifetime.notAfter - lifetime.notBefore <= GroupReInitV1.MAX_OFFER_LIFETIME_SECS) { "kind 463 KeyPackage lifetime range is too long" }
        if (requireMinRemainingLifetime && lifetime.notAfter < now + GroupReInitV1.MIN_OFFER_REMAINING_LIFETIME_SECS) throw IllegalStateException("reinit_offer_lapsed")

        val leaf = keyPackage.leafNode
        if (identityHex(leaf) != senderPubKey) refuse("reinit_offer_leaf_identity_mismatch")

        val (exts, props) = expectedRequiredCapabilities(group.extensions)
        val required = (targetRequiredComponents ?: requiredComponents(group.extensions)) + ComponentsList.APP_COMPONENTS_ID + GroupReInitV1.COMPONENT_ID
        val proofs = AccountIdentityProofs.ProofSet(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2 in required, AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3 in required)
        val targetSuite = MlsCiphersuite.fromId(offer.targetCiphersuite) ?: refuse("reinit_offer_unknown_ciphersuite")
        AccountIdentityProofs.keyPackageProblem(leaf, targetSuite, proofs, AccountIdentityProofs.Scope.LOCAL)?.let { throw IllegalStateException("kind 463 KeyPackage: $it") }
        if (!leafMeetsCapabilities(leaf, offer.targetCiphersuite, exts, props, required)) refuse("reinit_offer_missing_required_capabilities")

        val proof = GroupReInitV1.leafProofOf(leaf) ?: throw IllegalStateException("kind 463 KeyPackage missing LeafNode[0x8010] proof")
        if (proof.oldLeafIndex != senderLeafIndex.toLong()) throw IllegalStateException("reinit_leaf_mismatch")
        val oldSuite = MlsCipherSuite.forIdOrNull(group.cipherSuite) ?: throw IllegalStateException("unknown ciphersuite")
        if (!GroupReInitV1.verifyLeafProof(proof, oldSuite, group.groupId, oldLeaf.signatureKey, leaf.signatureKey)) throw IllegalStateException("reinit_leaf_mismatch")
        return keyPackage
    }

    /** One surviving leaf of the reinitialized predecessor, as `ReInitInfo.old_leaf_keys` holds it. */
    class OldLeaf(
        val index: Int,
        val signatureKey: ByteArray,
        val identity: String,
    )

    /** The leaves of a predecessor, read once its ReInit commit has applied (no path: the tree is unchanged). */
    fun oldLeavesOf(group: GroupView): List<OldLeaf> =
        (0 until group.leafCount).mapNotNull { i ->
            val leaf = group.leafNode(i) ?: return@mapNotNull null
            OldLeaf(i, leaf.signatureKey, identityHex(leaf) ?: return@mapNotNull null)
        }

    /**
     * MDK's `verify_staged_reinit_welcome_tree` (`protocol-core/reinit.md` "Receiver validation",
     * steps 2 and 3): the successor's Epoch-1 tree holds exactly one creator leaf (the GroupInfo
     * signer, under the origin's key, without a leaf proof) and, for every other old leaf, one leaf
     * of the same account whose proof verifies under that old leaf's key.
     *
     * The creator's old leaf is the one no proof names; it must belong to the creator's account.
     * Returns that old leaf index.
     */
    fun verifySuccessorTree(
        oldGroupId: ByteArray,
        oldSuite: Int,
        oldLeaves: List<OldLeaf>,
        creatorSignatureKey: ByteArray,
        welcomeSender: LeafNode,
        newLeaves: List<LeafNode>,
    ): Int {
        if (!welcomeSender.signatureKey.contentEquals(creatorSignatureKey) || GroupReInitV1.leafCarries(welcomeSender)) throw IllegalStateException("reinit_predecessor_mismatch: the GroupInfo signer is not the named creator")
        val creator = identityHex(welcomeSender) ?: throw IllegalStateException("reinit_predecessor_mismatch: the creator has no identity")
        val byIndex = oldLeaves.associateBy { it.index }
        val suite = MlsCipherSuite.forIdOrNull(oldSuite) ?: throw IllegalStateException("reinit_predecessor_mismatch: unknown predecessor suite")
        var creators = 0
        val seen = mutableSetOf<Int>()
        for (leaf in newLeaves) {
            val id = identityHex(leaf) ?: throw IllegalStateException("reinit_leaf_mismatch: a leaf has no identity")
            val proof = GroupReInitV1.leafProofOf(leaf)
            if (proof == null) {
                if (!leaf.signatureKey.contentEquals(creatorSignatureKey) || id != creator) throw IllegalStateException("reinit_leaf_mismatch: a leaf without proof is not the creator")
                creators++
                continue
            }
            val old = byIndex[proof.oldLeafIndex.toInt()] ?: throw IllegalStateException("reinit_leaf_mismatch: a proof names no old leaf")
            if (!seen.add(old.index)) throw IllegalStateException("reinit_leaf_mismatch: two leaves claim old leaf ${old.index}")
            if (old.identity != id) throw IllegalStateException("reinit_leaf_mismatch: leaf identity differs from old leaf ${old.index}")
            if (!GroupReInitV1.verifyLeafProof(proof, suite, oldGroupId, old.signatureKey, leaf.signatureKey)) throw IllegalStateException("reinit_leaf_mismatch: proof for old leaf ${old.index} does not verify")
        }
        if (creators != 1 || newLeaves.size != oldLeaves.size || seen.size != oldLeaves.size - 1) throw IllegalStateException("reinit_leaf_mismatch: the successor tree is not a bijection of the predecessor's")
        val creatorOld = oldLeaves.single { it.index !in seen }
        if (creatorOld.identity != creator) throw IllegalStateException("reinit_predecessor_mismatch: the creator's old leaf belongs to another account")
        return creatorOld.index
    }

    private fun identityHex(leaf: LeafNode): String? = (leaf.credential as? Credential.Basic)?.identity?.toHexKey()

    /** A component entry for a leaf's dictionary carrying [proof]. */
    fun leafProofComponent(proof: GroupReInitV1.LeafProof): ComponentData = ComponentData(GroupReInitV1.COMPONENT_ID, proof.encode())
}
