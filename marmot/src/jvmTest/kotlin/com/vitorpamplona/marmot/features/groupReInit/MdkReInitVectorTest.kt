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

import com.vitorpamplona.marmot.appComponents.GroupReInitV1
import com.vitorpamplona.marmot.appComponents.MarmotGroupState
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.group.GroupView
import com.vitorpamplona.mls.messages.Proposal
import com.vitorpamplona.mls.tree.Credential
import com.vitorpamplona.mls.tree.Extension
import com.vitorpamplona.mls.tree.LeafNode
import com.vitorpamplona.mls.tree.RatchetTree
import com.vitorpamplona.quartz.utils.Hex
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * A group ReInit that three MDK 0.24.0 clients ran (`marmot/tools/mdk-vector-gen/reinit`,
 * `mdk-reinit.json`): the admin's kind 462, the members' kind 463 offers, the ReInit proposal and
 * the successor's Epoch-1 group. Our rules follow it step by step, as a member of that group would.
 */
class MdkReInitVectorTest {
    private val v: JsonObject =
        Json
            .parseToJsonElement(
                checkNotNull(javaClass.classLoader?.getResourceAsStream("marmot/mdk-reinit.json")) { "mdk-reinit.json is missing" }.readBytes().decodeToString(),
            ).jsonObject
    private val now = v.long("generated_at")
    private val predecessor = v.obj("predecessor")
    private val reinit = v.obj("reinit")
    private val successor = v.obj("successor")
    private val offers = v["offers"]!!.jsonArray.map { it.jsonObject }

    private val oldTree = tree(predecessor.str("ratchet_tree"))
    private val oldExtensions = extensions(predecessor.str("extensions"))
    private val oldGroupId = Hex.decode(predecessor.str("group_id"))

    private fun oldView(me: Int) =
        GroupView(
            extensions = oldExtensions,
            leafCount = oldTree.leafCount,
            myLeafIndex = me,
            identityAt = { i -> identityOf(oldTree.getLeaf(i)) },
            capabilitiesAt = { oldTree.getLeaf(it)?.capabilities },
            leafAt = { oldTree.getLeaf(it) },
            cipherSuite = predecessor.int("ciphersuite"),
            groupId = oldGroupId,
            epoch = predecessor.long("epoch"),
        )

    private fun reInitProposal() =
        Proposal.ReInit(
            groupId = Hex.decode(reinit.str("new_group_id")),
            version = reinit.int("version"),
            cipherSuite = reinit.int("ciphersuite"),
            extensions = extensions(reinit.str("extensions")),
        )

    @Test
    fun theAdminsRequestIsValid() {
        val request = v.obj("request")
        assertEquals(predecessor.str("admin_pubkey"), request.str("sender_pubkey"))
        val parsed = GroupReInitRules.validateRequest(oldView(me = 1), request.int("sender_leaf_index"), request.str("sender_pubkey"), request.str("content"))
        assertEquals(0x0020, parsed.targetCiphersuite)
        // MDK's canonical JSON, byte for byte.
        assertEquals(request.str("content"), parsed.encode())
    }

    @Test
    fun everyMembersOfferIsValidAndSelectable() {
        assertEquals(2, offers.size)
        for (o in offers) {
            val offer = ReInitKeyPackageOfferV1.decode(o.str("content"))
            assertEquals(o.long("sending_epoch"), offer.sendingEpoch)
            assertEquals(o.int("sender_leaf_index").toLong(), offer.senderLeafIndex)
            // MDK's padded encoding, byte for byte.
            assertEquals(o.str("content"), offer.encode())
            // Selectable: valid against the group as it is, with at least a week left.
            val keyPackage = GroupReInitRules.validateOffer(oldView(me = 0), predecessor.long("epoch"), offer, o.int("sender_leaf_index"), o.str("sender_pubkey"), now, requireMinRemainingLifetime = true)
            assertEquals(o.str("key_package_ref"), Hex.encode(keyPackage.reference()))
            assertEquals(0x0020, keyPackage.cipherSuite)
            assertEquals(o.long("not_after"), keyPackage.leafNode.lifetime?.notAfter)
        }
    }

    @Test
    fun theReInitProposalIsValidAndNamesItsOrigin() {
        val origin = GroupReInitRules.validateProposal(oldView(me = 1), reInitProposal())
        assertContentEquals(oldGroupId, origin.oldGroupId)
        assertEquals(reinit.long("old_group_epoch"), origin.oldGroupEpoch)
        assertEquals(predecessor.long("epoch") + 1, origin.oldGroupEpoch)
        assertEquals(reinit.str("primary_creator_signature_key"), Hex.encode(origin.primaryCreatorSignatureKey))
        // MDK: a fresh 16-byte group id.
        assertEquals(MarmotGroupReInit.NEW_GROUP_ID_SIZE, reInitProposal().groupId.size)
    }

    @Test
    fun theSuccessorIsTheReInitsGroupAndItsTreeCarriesTheOfferedLeaves() {
        val proposal = reInitProposal()
        assertEquals(reinit.str("new_group_id"), successor.str("group_id"))
        assertEquals(1L, successor.long("epoch"))
        assertEquals(proposal.cipherSuite, successor.int("ciphersuite"))
        val successorExtensions = extensions(successor.str("extensions"))
        assertEquals(proposal.extensions, successorExtensions, "the successor runs exactly the ReInit's extensions")
        val origin = assertNotNull(GroupReInitV1.originIn(successorExtensions))
        assertContentEquals(oldGroupId, origin.oldGroupId)

        // A rotated nostr_group_id.
        val newNostr = MarmotGroupState.fromExtensions(successorExtensions).routing?.nostrGroupIdHex
        assertEquals(successor.str("nostr_group_id"), newNostr)
        assertNotEquals(MarmotGroupState.fromExtensions(oldExtensions).routing?.nostrGroupIdHex, newNostr)

        val newTree = tree(successor.str("ratchet_tree"))
        val newLeaves = (0 until newTree.leafCount).mapNotNull { newTree.getLeaf(it) }
        val creator = newTree.getLeaf(successor.int("creator_leaf_index"))!!
        val oldCreator =
            GroupReInitRules.verifySuccessorTree(
                oldGroupId = oldGroupId,
                oldSuite = predecessor.int("ciphersuite"),
                oldLeaves = GroupReInitRules.oldLeavesOf(oldView(me = 1)),
                creatorSignatureKey = origin.primaryCreatorSignatureKey,
                welcomeSender = creator,
                newLeaves = newLeaves,
            )
        assertEquals(reinit.int("old_creator_leaf_index"), oldCreator)

        // Every member joined with the KeyPackage it offered, and its leaf proves its old one.
        val members = newLeaves.filter { it !== creator }
        assertEquals(offers.map { Hex.encode(offeredLeaf(it).signatureKey) }.toSet(), members.map { Hex.encode(it.signatureKey) }.toSet())
        assertTrue(members.all { GroupReInitV1.leafProofOf(it) != null })
    }

    private fun offeredLeaf(o: JsonObject): LeafNode =
        GroupReInitRules
            .validateOffer(oldView(me = 0), predecessor.long("epoch"), ReInitKeyPackageOfferV1.decode(o.str("content")), o.int("sender_leaf_index"), o.str("sender_pubkey"), now, requireMinRemainingLifetime = false)
            .leafNode

    private fun identityOf(leaf: LeafNode?): String? = (leaf?.credential as? Credential.Basic)?.identity?.let { Hex.encode(it) }

    private fun tree(hex: String) = RatchetTree.decodeTls(TlsReader(Hex.decode(hex)))

    private fun extensions(hex: String): List<Extension> {
        val r = TlsReader(TlsReader(Hex.decode(hex)).readOpaqueVarInt())
        return buildList { while (r.hasRemaining) add(Extension.decodeTls(r)) }
    }

    private fun JsonObject.obj(k: String) = this[k]!!.jsonObject

    private fun JsonObject.str(k: String) = this[k]!!.jsonPrimitive.content

    private fun JsonObject.int(k: String) = this[k]!!.jsonPrimitive.int

    private fun JsonObject.long(k: String) = this[k]!!.jsonPrimitive.long
}
