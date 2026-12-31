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
package com.vitorpamplona.marmot.client.scenario

import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.marmot.appComponents.AccountDevicesV1
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.client.MarmotIngestResult
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.MarmotPublisher
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.client.ingest
import com.vitorpamplona.marmot.protocolCore.ConvergenceResolution
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal

/**
 * Replays a CGKA conformance scenario vector against our own MLS stack.
 *
 * The vectors are the reference implementation's, marked `portable` in its
 * manifest, and that word is the whole point: a script written for one engine
 * and replayed by another. Our interop harness proves we can talk to `wn` over
 * a relay; this proves we reach the same GROUP STATE from the same sequence of
 * events, which is a different claim and the one MLS conformance is actually
 * about.
 *
 * ## What is simulated, and what is not
 *
 * There is no relay and no gift-wrap round trip here — the harness covers that.
 * Publishing is captured into a queue, `deliver_all` moves the queue into every
 * other client's inbox, and `tick` drains an inbox. That mirrors the vector's
 * own model, where delivery and processing are separate steps precisely so a
 * script can hold a message back.
 *
 * ## Refusing rather than skipping
 *
 * A step type the runner does not implement throws [UnsupportedScenarioStep],
 * and an expected outcome it cannot check throws [UnsupportedScenarioOutcome].
 * Nineteen of the portable vectors need fault injection or group-data steps we
 * have not modelled, and a runner that quietly ignored those steps would report
 * a pass for a script it did not execute — worse than no coverage, because it
 * would look like coverage. The same is true one level up: a vector whose
 * conclusion is a `convergence_decision` we do not model is refused, not passed
 * on the parts that happen to be checkable.
 */
class MarmotScenarioRunner(
    private val vector: ScenarioVector,
) {
    /** One key per account: the clients of one account are its devices. */
    private val accountKeys = mutableMapOf<String, KeyPair>()

    private val clients =
        vector.clients.associateWith {
            VectorClient(
                name = it,
                keyPair = accountKeys.getOrPut(vector.accountOf[it] ?: it) { deterministicKeyPair(vector.accountOf[it] ?: it) },
                supportsAccountDevices = vector.steps.none { step -> step.type == "set_account_devices_support" },
            )
        }

    /**
     * The decisive rule of every convergence pass a client settled, in order.
     * The vectors that race two commits state which step of branch selection
     * settled each client's fork.
     */
    private val decisions = mutableMapOf<String, MutableList<ConvergenceResolution>>()

    /** Errors the `expect_*_error` steps observed, by step index. */
    private val observedErrors = mutableMapOf<Int, String>()

    /** Queued outbound events, drained by `deliver_all`. */
    private val inFlight = mutableListOf<Queued>()

    /** Messages pulled out of the queue by `withhold_message`, by label. */
    private val withheld = mutableMapOf<String, MutableList<Queued>>()

    /**
     * One event sitting in the delivery queue, with the facts a fault selector
     * matches on: who sent it, whether it is an application message or a
     * commit, and — for a commit — the publication label the vector gave it.
     */
    private class Queued(
        val sender: String,
        val event: Event,
        val messageClass: String,
        val publication: String?,
    )

    /**
     * The group label the current step runs against.
     *
     * `in_group` wraps a step and names a label; everything else runs against
     * [DEFAULT_GROUP]. A client can be in several groups at once and the
     * isolation vectors are entirely about what does NOT cross between them,
     * so a single group per client would test the opposite of the point.
     */
    private var currentGroup = DEFAULT_GROUP

    /** Which label each created group id belongs to, so joiners can be filed. */
    private val labelByGroupId = mutableMapOf<HexKey, String>()

    private class VectorClient(
        val name: String,
        keyPair: KeyPair,
        /**
         * Whether this client advertises `marmot.group.account-devices.v1`.
         * Ours always does; the reference simulator's clients do not until a
         * `set_account_devices_support` step says so, and the vectors that
         * have such a step depend on that default.
         */
        var supportsAccountDevices: Boolean,
    ) {
        val signer = NostrSignerInternal(keyPair)
        val mlsStore = SnapshotStateStore()
        val messageStore = SnapshotMessageStore()
        val bundleStore = SnapshotBundleStore()
        lateinit var manager: MarmotManager

        /** Delivered but not yet processed — `tick` is what processes. */
        val inbox = mutableListOf<Event>()
        val received = mutableListOf<String>()

        /** Group label -> nostr group id, for every group this client is in. */
        val groups = mutableMapOf<String, HexKey>()

        /** Members this client watched join, by pubkey, since the last `clear_events`. */
        val sawJoin = mutableListOf<HexKey>()

        /** Members this client watched leave, by pubkey, since the last `clear_events`. */
        val sawLeave = mutableListOf<HexKey>()
    }

    /**
     * Whether the next publication by this client should be accepted.
     *
     * The vector acknowledges a publication in a step AFTER the one that
     * created it, but our `commitAndPublish` decides synchronously — publish
     * before apply means the relay's answer is what makes the commit canonical.
     * So the outcome is read ahead out of the matching `acknowledge_outbound`
     * step. It is the same information in the same order, just consulted when
     * this implementation needs it.
     */
    private val publishOutcomes = mutableMapOf<String, MutableList<Pair<String, Boolean>>>()

    /** Publication label -> whether OUR gate confirmed it, for `pending_resolution`. */
    private val resolved = mutableMapOf<String, Boolean>()

    private fun preScanPublishOutcomes() {
        vector.steps.filter { it.type == "acknowledge_outbound" }.forEach { step ->
            val client = step.string("client") ?: return@forEach
            val accepted = step.string("outcome") == "accepted"
            publishOutcomes
                .getOrPut(client) { mutableListOf() }
                .add(step.string("publication").orEmpty() to accepted)
        }
    }

    /** The publication label the NEXT publish by this client carries, if any. */
    private fun peekLabel(client: String): String? = publishOutcomes[client]?.firstOrNull()?.first?.takeIf { it.isNotEmpty() }

    private fun nextOutcome(client: String): Boolean {
        val queue = publishOutcomes[client] ?: return true
        if (queue.isEmpty()) return true
        val (label, accepted) = queue.removeAt(0)
        if (label.isNotEmpty()) resolved[label] = accepted
        return accepted
    }

    /**
     * A manager over this client's stores.
     *
     * Built through a function rather than inline so `restart_client` can make
     * a SECOND one over the SAME stores — which is exactly what a restart is:
     * every in-memory ratchet, retained epoch and pending pool is gone, and
     * whatever the client still knows has to come back off durable state.
     */
    private fun buildManager(client: VectorClient) =
        MarmotManager(
            client.signer,
            client.mlsStore,
            client.messageStore,
            client.bundleStore,
            publisher =
                MarmotPublisher { event, _ ->
                    val label = peekLabel(client.name)
                    val accepted = nextOutcome(client.name)
                    if (accepted) inFlight.add(Queued(client.name, event, COMMIT_CLASS, label))
                    accepted
                },
            supportedComponents =
                if (client.supportsAccountDevices) {
                    CurrentProfileGroupFactory.SUPPORTED_COMPONENTS
                } else {
                    CurrentProfileGroupFactory.SUPPORTED_COMPONENTS - AccountDevicesV1.COMPONENT_ID
                },
        )

    suspend fun run() {
        vector.unmodelledOutcomes.firstOrNull()?.let { throw UnsupportedScenarioOutcome(it.type) }
        preScanPublishOutcomes()
        clients.values.forEach { client -> client.manager = buildManager(client) }

        vector.steps.forEachIndexed { index, step ->
            stepIndex = index
            execute(step)
        }
        verify()
    }

    /** The index of the top-level step being executed, for `expected_error`. */
    private var stepIndex = 0

    private suspend fun execute(step: ScenarioVector.Step) {
        when (step.type) {
            "create_group" -> createGroup(step)

            "invite_members" -> inviteMembers(step)

            "send_app_message" -> sendAppMessage(step)

            "deliver_all" -> deliverAll()

            "tick" -> step.strings("clients").ifEmpty { vector.clients }.forEach { tick(it) }

            "in_group" -> inGroup(step)

            "clear_events" -> clearEvents(step)

            "assert" -> assertPredicate(step)

            "update_group_data" -> updateGroupData(step)

            "remove_members" -> removeMembers(step)

            "omit_message" -> omitMessage(step)

            "duplicate_message" -> duplicateMessage(step)

            "reorder_messages" -> reorderMessages(step)

            "withhold_message" -> withholdMessage(step)

            "release_withheld" -> releaseWithheld(step)

            "restart_client" -> restartClient(step)

            "leave" -> leave(step)

            "set_account_devices_support" -> setAccountDevicesSupport(step)

            "self_update" -> selfUpdate(step)

            "require_account_devices" -> requireAccountDevices(step)

            "expect_require_account_devices_error" -> expectRequireAccountDevicesError(step)

            "remove_own_account_devices" -> removeOwnAccountDevices(step)

            // The publication's outcome was consumed when it was made; the step
            // itself carries no further state change.
            "acknowledge_outbound" -> Unit

            // Assertions the trace re-states; `verify()` checks them from the
            // expected observations, which is the same information.
            "observe", "observe_exact", "await_quiescence" -> Unit

            else -> throw UnsupportedScenarioStep(step.type)
        }
    }

    /** Run the wrapped step against the named group label. */
    private suspend fun inGroup(step: ScenarioVector.Step) {
        val action = step.step("action") ?: error("in_group without an action")
        val previous = currentGroup
        currentGroup = step.string("group") ?: DEFAULT_GROUP
        try {
            execute(action)
        } finally {
            currentGroup = previous
        }
    }

    /**
     * Reset the observation counters, as the reference's `clear_events` does.
     *
     * It is what makes a later `received_payloads` mean "since this point"
     * rather than "ever", so dropping it would make every post-clear
     * expectation fail against a list that still holds the setup traffic.
     */
    private fun clearEvents(step: ScenarioVector.Step) {
        step.strings("clients").ifEmpty { vector.clients }.forEach {
            client(it).received.clear()
            client(it).sawJoin.clear()
            client(it).sawLeave.clear()
        }
    }

    /**
     * Check an inline `assert` predicate.
     *
     * The only predicate our vectors use is `payload_count`, and every one of
     * them asserts a count of ZERO: it is how forward secrecy and multigroup
     * isolation are stated — a payload this client must NOT hold. That makes it
     * the highest-value assertion in the set and the last one that should be
     * skipped.
     */
    private fun assertPredicate(step: ScenarioVector.Step) {
        val assertion = step.obj("assertion") ?: error("assert without an assertion")
        // `exactly` is the only mode in this set. A different one would mean a
        // different comparison (at-least, at-most), so refuse rather than
        // silently applying equality to it.
        val mode = assertion.string("mode") ?: "exactly"
        if (mode != "exactly") throw UnsupportedScenarioStep("assert/mode=$mode")
        val predicate = assertion.step("predicate") ?: error("assertion without a predicate")
        when (predicate.type) {
            "payload_count" -> {
                val who = predicate.string("client") ?: error("payload_count without a client")
                val payload = predicate.string("payload").orEmpty()
                val want = predicate.int("count") ?: 0
                val got = client(who).received.count { it == payload }
                check(got == want) {
                    "vector ${vector.name}: $who holds $got copies of '$payload', expected $want"
                }
            }

            else -> {
                throw UnsupportedScenarioStep("assert/${predicate.type}")
            }
        }
    }

    private suspend fun createGroup(step: ScenarioVector.Step) {
        val creator = client(step.string("creator") ?: error("create_group without a creator"))
        val name = step.string("name").orEmpty()
        val groupId = RandomInstance.bytes(32).toHexKey()
        val invitees = step.strings("invitees")

        creator.manager.createCurrentProfileGroup(
            nostrGroupId = groupId,
            relays = listOf("wss://vector.invalid"),
            profile = if (name.isEmpty()) null else GroupProfileV1(name, ""),
            additionalAdmins =
                step.strings("initial_admins").map { admin ->
                    client(admin).signer.pubKey.hexToByteArray()
                },
        )
        labelByGroupId[groupId] = currentGroup
        creator.groups[currentGroup] = groupId
        addMembers(creator, groupId, invitees)
    }

    private suspend fun inviteMembers(step: ScenarioVector.Step) {
        val inviter = client(step.string("inviter") ?: error("invite_members without an inviter"))
        val groupId = inviter.groups[currentGroup] ?: error("${inviter.name} invited before joining a group")
        addMembers(inviter, groupId, step.strings("invitees"))
    }

    private suspend fun addMembers(
        inviter: VectorClient,
        groupId: HexKey,
        invitees: List<String>,
    ) {
        if (invitees.isEmpty()) return

        // A KeyPackage per invitee, minted on demand: the vector names
        // members, not key material.
        val bundles =
            invitees.map { inviteeName ->
                val invitee = client(inviteeName)
                invitee to invitee.manager.generateKeyPackageEvent(relays = emptyList())
            }

        // ONE commit for the whole batch, as the reference does — N Adds in a
        // single Commit and a single Welcome carrying N EncryptedGroupSecrets.
        // Adding them one at a time would burn an epoch per invitee and the
        // traces would no longer line up.
        val (commit, deliveries) =
            inviter.manager.addMembers(
                nostrGroupId = groupId,
                keyPackageEvents = bundles.map { it.second },
                relays = emptyList(),
            )

        // A FOUNDING add publishes no commit, so the publisher stub — which is
        // what normally consumes a step's outcome — is never called. The vector
        // still labels this step (`pending: "create"`) and acknowledges it,
        // because the obligation founding creation owes is the per-invitee
        // WELCOME delivery, not a group message: publish-lifecycle.md makes the
        // founding Add Commit's own obligation empty and each Welcome a separate
        // retryable delivery. Consume the outcome here so it resolves against
        // the right label — and so every later publication still lines up with
        // its own, since the queue is consumed in order.
        val accepted =
            if (commit == null) {
                nextOutcome(inviter.name)
            } else {
                true
            }
        if (!accepted) {
            // The founding creation's outbound was rejected. Under the legacy
            // profile these vectors are written for, the founding Add is
            // publish-gated and the group would stay at epoch 0 with one
            // member; under ours it is already canonical and only the Welcome
            // delivery failed. That is the single point where the two creation
            // lifecycles disagree, so the vector is refused by name instead of
            // being replayed into an expectation it cannot meet.
            throw LegacyOnlyScenario(
                "the founding creation's outbound was rejected, which only holds the group at " +
                    "epoch 0 under the legacy publish-gated creation lifecycle",
            )
        }

        // One Welcome per added KeyPackage, in invite order; each goes straight
        // to the device that minted that KeyPackage — two devices of one account
        // share a pubkey, so the address alone cannot pick. Gift-wrap
        // addressing is the transport's job and the interop harness's test.
        // None at all when the Add was not confirmed: no Welcome for an epoch nobody accepted.
        check(deliveries.isEmpty() || deliveries.size == bundles.size) { "${bundles.size} invitees but ${deliveries.size} Welcomes" }
        bundles.zip(deliveries).forEach { (bundle, delivery) ->
            check(delivery.recipientPubKey == bundle.first.signer.pubKey)
            bundle.first.inbox.add(delivery.giftWrapEvent)
        }
    }

    /**
     * Rename the group — the vector's `update_group_data`.
     *
     * Only `name` ever appears in these vectors, and the current profile keeps
     * it in `marmot.group.profile.v1` (`0x8001`), so this is a profile commit
     * that preserves the description rather than a blanket metadata replace.
     */
    private suspend fun updateGroupData(step: ScenarioVector.Step) {
        val who = client(step.string("client") ?: error("update_group_data without a client"))
        val groupId = who.groups[currentGroup] ?: error("${who.name} renamed a group it is not in")
        val name = step.string("name").orEmpty()
        val description =
            who.manager
                .groupView(groupId)
                ?.description
                .orEmpty()
        who.manager.setGroupProfile(groupId, name, description, emptyList())
    }

    /**
     * Evict members by name. The vector names people (accounts); an account
     * leaves by losing EVERY leaf it holds, in one commit
     * (`member-departure.md`), so this is [MarmotManager.removeAccount].
     */
    private suspend fun removeMembers(step: ScenarioVector.Step) {
        val remover = client(step.string("remover") ?: error("remove_members without a remover"))
        val groupId = remover.groups[currentGroup] ?: error("${remover.name} evicted from a group it is not in")
        val targets = step.strings("members").map { client(it).signer.pubKey }.toSet()
        // One account per commit. Every vector in this set evicts exactly one
        // member per step, and the step names ONE publication — so a
        // multi-member step would publish N commits against one
        // acknowledgement and silently mis-align every outcome after it.
        // Refuse instead, the same way an unimplemented step is refused.
        check(targets.size == 1) {
            "remove_members evicts ${targets.size} members in one step; this runner commits one " +
                "account at a time and the vector's single acknowledgement would not line up"
        }
        remover.manager.removeAccount(groupId, targets.single(), emptyList())
        // The evictor watched this departure too. Only ticks diff membership,
        // and an eviction the client commits itself never passes through one —
        // so without this the actor is the one participant who does not
        // remember doing it.
        remover.sawLeave.addAll(targets)
    }

    /**
     * Turn `marmot.group.account-devices.v1` support on or off for a client:
     * a new manager over the same stores, as an upgrade restarts the app. Its
     * next KeyPackage and leaf advertise the new set; a leaf already in a
     * group changes only with the client's next self-update.
     */
    private suspend fun setAccountDevicesSupport(step: ScenarioVector.Step) {
        val client = client(step.string("client") ?: error("set_account_devices_support without a client"))
        client.supportsAccountDevices = step.bool("supported") ?: error("set_account_devices_support without a boolean 'supported'")
        client.manager = buildManager(client)
        client.manager.restoreAll()
    }

    private suspend fun selfUpdate(step: ScenarioVector.Step) {
        val who = client(step.string("client") ?: error("self_update without a client"))
        val groupId = who.groups[currentGroup] ?: error("${who.name} self-updated in a group it is not in")
        who.manager.selfUpdate(groupId, emptyList())
    }

    private suspend fun requireAccountDevices(step: ScenarioVector.Step) {
        val who = client(step.string("client") ?: error("require_account_devices without a client"))
        val groupId = who.groups[currentGroup] ?: error("${who.name} activated in a group it is not in")
        who.manager.requireAccountDevices(groupId, emptyList())
    }

    /**
     * The activation must be refused, with nothing published. The reference's
     * error is `account_devices_activation_refused`; ours is the blocker
     * reason plus a refused commit, recorded under that name.
     */
    private suspend fun expectRequireAccountDevicesError(step: ScenarioVector.Step) {
        val who = client(step.string("client") ?: error("expect_require_account_devices_error without a client"))
        val groupId = who.groups[currentGroup] ?: error("${who.name} is not in the group")
        val blocker = who.manager.accountDevicesActivationBlocker(groupId)
        val queued = inFlight.size
        val refused = runCatching { who.manager.requireAccountDevices(groupId, emptyList()) }.isFailure
        check(inFlight.size == queued) { "a refused activation published something" }
        if (blocker != null && refused) observedErrors[stepIndex] = "account_devices_activation_refused"
    }

    /** A device removes other devices of its own account, by their client names. */
    private suspend fun removeOwnAccountDevices(step: ScenarioVector.Step) {
        val who = client(step.string("client") ?: error("remove_own_account_devices without a client"))
        val groupId = who.groups[currentGroup] ?: error("${who.name} is not in the group")
        val leaves =
            step.strings("devices").map { name ->
                val device = client(name)
                check(device.signer.pubKey == who.signer.pubKey) { "$name is not a device of ${who.name}'s account" }
                checkNotNull(device.manager.groupManager.getGroup(groupId)) { "$name is not in the group" }.leafIndex
            }
        who.manager.removeOwnAccountDevices(groupId, leaves, emptyList())
    }

    /**
     * Does this queued event match a fault selector?
     *
     * Every key is a conjunct and an unknown key is refused rather than
     * ignored — a selector we silently widen would inject a different fault
     * from the one the vector scripted, and still report on the vector's name.
     */
    private fun matches(
        queued: Queued,
        selector: ScenarioVector.Step,
    ): Boolean {
        selector.keys().forEach { key ->
            when (key) {
                "sender" -> if (selector.string("sender") != queued.sender) return false

                "class" -> if (selector.string("class") != queued.messageClass) return false

                "publication" -> if (selector.string("publication") != queued.publication) return false

                // Handled by the caller: it picks which of the matches to act on.
                "occurrence" -> Unit

                else -> throw UnsupportedScenarioStep("selector/$key")
            }
        }
        return true
    }

    /** Indices in [inFlight] the selector names, honouring `occurrence`. */
    private fun select(selector: ScenarioVector.Step): List<Int> {
        val all = inFlight.indices.filter { matches(inFlight[it], selector) }
        val occurrence = selector.int("occurrence") ?: return all
        return listOfNotNull(all.getOrNull(occurrence))
    }

    private fun selectorOf(step: ScenarioVector.Step) = step.obj("selector") ?: error("${step.type} without a selector")

    /** Drop a queued message entirely — it never reaches anyone. */
    private fun omitMessage(step: ScenarioVector.Step) {
        val hit = select(selectorOf(step))
        check(hit.isNotEmpty()) { "omit_message matched nothing in a queue of ${inFlight.size}" }
        hit.sortedDescending().forEach { inFlight.removeAt(it) }
    }

    /** Deliver a queued message twice. The receiver must not act on it twice. */
    private fun duplicateMessage(step: ScenarioVector.Step) {
        val hit = select(selectorOf(step))
        check(hit.isNotEmpty()) { "duplicate_message matched nothing in a queue of ${inFlight.size}" }
        hit.sortedDescending().forEach { inFlight.add(it + 1, inFlight[it]) }
    }

    /** Deliver the queue in the order the vector names, not the order it was sent. */
    private fun reorderMessages(step: ScenarioVector.Step) {
        val order = step.steps("order")
        val taken = mutableSetOf<Int>()
        val reordered = mutableListOf<Queued>()
        order.forEach { selector ->
            val index = select(selector).firstOrNull { it !in taken }
            checkNotNull(index) { "reorder_messages names a message that is not queued" }
            taken.add(index)
            reordered.add(inFlight[index])
        }
        inFlight.indices.filter { it !in taken }.forEach { reordered.add(inFlight[it]) }
        inFlight.clear()
        inFlight.addAll(reordered)
    }

    /** Hold a message back under a label; `release_withheld` puts it back. */
    private fun withholdMessage(step: ScenarioVector.Step) {
        val label = step.string("label") ?: error("withhold_message without a label")
        val hit = select(selectorOf(step))
        check(hit.isNotEmpty()) { "withhold_message matched nothing in a queue of ${inFlight.size}" }
        val held = withheld.getOrPut(label) { mutableListOf() }
        hit.sortedDescending().forEach { held.add(0, inFlight.removeAt(it)) }
    }

    private fun releaseWithheld(step: ScenarioVector.Step) {
        val label = step.string("label") ?: error("release_withheld without a label")
        val held = withheld.remove(label) ?: error("release_withheld names an unknown label '$label'")
        inFlight.addAll(held)
    }

    /**
     * Drop the client's process and bring it back over the same stores.
     *
     * The point is what does NOT survive: the ratchet position, the retained
     * epoch window, any staged commit. A client that reads the same traffic
     * correctly only because it kept those in memory is not durable, and the
     * fault vectors pair a restart with a replayed queue to catch exactly
     * that.
     */
    private suspend fun restartClient(step: ScenarioVector.Step) {
        val client = client(step.string("client") ?: error("restart_client without a client"))
        client.manager = buildManager(client)
        // A fresh manager knows nothing until it reads its stores — the same
        // call `Account` makes at startup. Skipping it would model a client
        // that lost its groups, not one that restarted.
        client.manager.restoreAll()
    }

    /**
     * A member departs: a standalone SelfRemove PROPOSAL, not a commit.
     *
     * The leaver does not advance the group — another authorized member
     * commits the proposal — so this queues the proposal for delivery and
     * nothing else. It deliberately does not consume a publication outcome:
     * the vectors never acknowledge a leave, because there is no commit to
     * acknowledge.
     */
    private suspend fun leave(step: ScenarioVector.Step) {
        val who = client(step.string("client") ?: error("leave without a client"))
        val groupId = who.groups[currentGroup] ?: error("${who.name} left a group it is not in")
        val proposal = who.manager.leaveGroup(groupId)
        inFlight.add(Queued(who.name, proposal.signedEvent, PROPOSAL_CLASS, null))
        who.groups.remove(currentGroup)
    }

    private suspend fun sendAppMessage(step: ScenarioVector.Step) {
        val sender = client(step.string("sender") ?: error("send_app_message without a sender"))
        val groupId = sender.groups[currentGroup] ?: error("${sender.name} sent before joining a group")
        val payload = step.string("payload").orEmpty()
        // An application message does NOT go through the publish gate — it
        // advances nothing and has nothing to roll back — so the runner queues
        // it itself. Leaving that out meant every `send_app_message` built an
        // event nobody ever delivered.
        val bundle = sender.manager.buildTextMessage(groupId, payload, persistOwn = false)
        inFlight.add(Queued(sender.name, bundle.outbound.signedEvent, APPLICATION_CLASS, null))
    }

    private fun deliverAll() {
        val batch = inFlight.toList()
        inFlight.clear()
        batch.forEach { queued ->
            // Broadcast to everyone else, including clients who are not in the
            // sending group. Their engine refusing that traffic is precisely
            // what multigroup isolation asserts.
            clients.values.filter { it.name != queued.sender }.forEach { it.inbox.add(queued.event) }
        }
    }

    private suspend fun tick(clientName: String) {
        val client = client(clientName)
        val batch = client.inbox.toList()
        client.inbox.clear()

        // Snapshot membership of the groups this client is ALREADY in, so a
        // commit processed below can be attributed as "saw N join". A group
        // joined during this tick has no before-state and contributes nothing:
        // the joiner did not watch anyone join, it arrived to a membership.
        val before = client.groups.values.associateWith { membersOf(client, it) }

        batch.forEach { event ->
            when (val result = client.manager.ingest(event)) {
                is MarmotIngestResult.JoinedGroup -> {
                    client.groups[labelByGroupId[result.nostrGroupId] ?: DEFAULT_GROUP] = result.nostrGroupId
                }

                is MarmotIngestResult.Message -> {
                    Event
                        .fromJsonOrNull(result.inner.innerEventJson)
                        ?.takeIf { it.kind == CHAT_KIND }
                        ?.let { client.received.add(it.content) }
                }

                else -> {}
            }
        }

        // A fork this batch opened is settled by now or here: the vector's
        // clock is logical, and every competitor of a race arrives in the same
        // delivery, so the pass has nothing left to wait for. A pass usually
        // settles inside the ingest that made it due; either way the last
        // contested resolution says which rule decided it.
        client.groups.values.forEach { groupId ->
            if (groupId in client.manager.inboundProcessor.openConvergencePasses()) {
                client.manager.inboundProcessor.resolveConvergence(groupId)
            }
            client.manager.inboundProcessor.lastContestedResolution(groupId)?.let { resolution ->
                val seen = decisions.getOrPut(clientName) { mutableListOf() }
                if (seen.lastOrNull() !== resolution) seen.add(resolution)
            }
        }

        // A standalone proposal advances nothing on its own. The reference
        // commits what it staged as part of processing, and so must we — a
        // SelfRemove nobody commits leaves the departing member in the tree,
        // still reading the group. Only an admin may do it; a non-admin's
        // commit would be rejected by every peer.
        client.groups.values.forEach { groupId ->
            val admins =
                client.manager
                    .groupView(groupId)
                    ?.adminPubkeys
                    .orEmpty()
            if (client.signer.pubKey in admins) {
                try {
                    client.manager.commitPendingProposals(groupId, emptyList())
                } catch (_: Throwable) {
                }
            }
        }

        before.forEach { (groupId, was) ->
            val now = membersOf(client, groupId)
            client.sawJoin.addAll(now - was)
            // A client evicted from the group reads an empty roster, which
            // would otherwise look like watching everybody leave at once. It
            // did not watch anything: it lost the group.
            if (now.isNotEmpty()) client.sawLeave.addAll(was - now)
        }
    }

    /**
     * The membership this client currently sees, or empty when it can no
     * longer see the group at all — a client that was just evicted has no
     * roster to read, and the vectors reach that state on purpose.
     */
    private fun membersOf(
        client: VectorClient,
        groupId: HexKey,
    ): Set<HexKey> =
        try {
            client.manager
                .memberPubkeys(groupId)
                .map { it.pubkey }
                .toSet()
        } catch (_: Exception) {
            emptySet()
        }

    /** Compare every client's end state against the vector's expected trace. */
    private fun verify() {
        val failures = mutableListOf<String>()

        vector.pendingResolutions.forEach { expected ->
            val confirmed = resolved[expected.publication]
            val want = expected.resolution == "confirmed"
            if (confirmed == null) {
                failures.add("publication '${expected.publication}' never happened")
            } else if (confirmed != want) {
                failures.add(
                    "publication '${expected.publication}' resolved " +
                        "${if (confirmed) "confirmed" else "rolled_back"}, expected ${expected.resolution}",
                )
            }
        }

        vector.quiescentClients.forEach { name ->
            val client = clients[name] ?: return@forEach
            if (client.inbox.isNotEmpty()) failures.add("$name still has ${client.inbox.size} events unprocessed")
        }
        if (vector.quiescentClients.isNotEmpty() && inFlight.isNotEmpty()) {
            failures.add("${inFlight.size} events are still undelivered")
        }

        vector.observations.forEach { expected ->
            val client = clients[expected.client] ?: return@forEach
            if (client.groups.isEmpty()) {
                failures.add("${expected.client} is in no group")
                return@forEach
            }
            // A per-group fact stated once applies to EVERY group the client
            // holds — the isolation vectors put a client in several groups and
            // state one epoch and one member count for all of them.
            client.groups.forEach { (label, groupId) ->
                expected.epoch?.let { want ->
                    val got = client.manager.groupEpoch(groupId)
                    if (got != want) failures.add("${expected.client}[$label] epoch $got, expected $want")
                }
                expected.memberCount?.let { want ->
                    val got = client.manager.memberCount(groupId)
                    if (got != want) failures.add("${expected.client}[$label] has $got members, expected $want")
                }
                expected.groupName?.let { want ->
                    val got = client.manager.groupView(groupId)?.name
                    if (got != want) failures.add("${expected.client}[$label] group name '$got', expected '$want'")
                }
                expected.groupDescription?.let { want ->
                    val got = client.manager.groupView(groupId)?.description
                    if (got != want) failures.add("${expected.client}[$label] group description '$got', expected '$want'")
                }
            }
            if (expected.receivedPayloads.isNotEmpty()) {
                val got = client.received.sorted()
                val want = expected.receivedPayloads.sorted()
                if (got != want) failures.add("${expected.client} received $got, expected $want")
            }
            expected.addedMembers?.let { want ->
                val got = names(client.sawJoin)
                if (got.sorted() != want.sorted()) {
                    failures.add("${expected.client} saw $got join, expected $want")
                }
            }
            expected.removedMembers?.let { want ->
                val got = names(client.sawLeave)
                if (got.sorted() != want.sorted()) {
                    failures.add("${expected.client} saw $got leave, expected $want")
                }
            }
        }
        vector.convergenceDecisions.forEach { expected ->
            val settled = decisions[expected.client].orEmpty().filter { it.decisiveRule != null }
            if (settled.isEmpty()) {
                failures.add("${expected.client} settled no contested convergence pass")
                return@forEach
            }
            val got = settled.last()
            expected.decisiveRule?.let { want ->
                if (got.decisiveRule?.wireName != want) failures.add("${expected.client} settled by ${got.decisiveRule?.wireName}, expected $want")
            }
            expected.selectedTipEpoch?.let { want ->
                if (got.canonicalEpoch != want) failures.add("${expected.client} settled on epoch ${got.canonicalEpoch}, expected $want")
            }
            expected.witnessQuorumMet?.let { want ->
                if (got.witnessQuorumMet != want) failures.add("${expected.client} settled with witness quorum ${got.witnessQuorumMet}, expected $want")
            }
            // MDK's check is a floor on the selected branch's score, not an equality.
            expected.minAppWitnessScore?.let { want ->
                val score = got.appWitnessScore
                if (score == null || score < want) failures.add("${expected.client} settled with app witness score $score, expected at least $want")
            }
        }
        vector.accountDevicesStates.forEach { expected ->
            val client = clients[expected.client] ?: return@forEach
            client.groups.forEach { (label, groupId) ->
                val got = client.manager.requiresAccountDevices(groupId)
                if (got != expected.required) failures.add("${expected.client}[$label] requires account-devices: $got, expected ${expected.required}")
            }
        }

        // The very same epoch state: the epoch authenticator is derived from
        // the epoch secret, so two members share it only when they share the
        // whole key schedule, tree and transcript.
        vector.equivalentClients.forEach { names ->
            val states =
                names.map { name ->
                    val client = clients.getValue(name)
                    val groupId = client.groups[DEFAULT_GROUP]
                    val group = groupId?.let { client.manager.groupManager.getGroup(it) }
                    name to group?.let { it.epoch to it.epochAuthenticator.toHexKey() }
                }
            if (states.map { it.second }.toSet().size != 1) failures.add("clients are not exactly equivalent: $states")
        }

        vector.expectedErrors.forEach { expected ->
            val got = observedErrors[expected.stepIndex]
            if (got != expected.error) failures.add("step ${expected.stepIndex} (${expected.operation}) by ${expected.client}: got $got, expected ${expected.error}")
        }

        check(failures.isEmpty()) {
            "vector ${vector.name} diverged from its expected trace:\n  " + failures.joinToString("\n  ")
        }
    }

    private fun client(name: String) = clients[name] ?: error("vector names a client '$name' that its roster does not list")

    /** Client names for a list of pubkeys; the vectors talk about people. */
    private fun names(pubkeys: List<HexKey>) = pubkeys.mapNotNull { key -> clients.values.firstOrNull { it.signer.pubKey == key }?.name }

    private companion object {
        const val CHAT_KIND = 9

        /** The two message classes a fault selector distinguishes. */
        const val APPLICATION_CLASS = "application"
        const val COMMIT_CLASS = "commit"
        const val PROPOSAL_CLASS = "proposal"

        /** The label for a vector that never says `in_group` — most of them. */
        const val DEFAULT_GROUP = "default"
    }
}

/**
 * The account key MDK's conformance simulator gives [label]
 * (`deterministic_nostr_keys` over `pad32(label)`): SHA-256 of
 * `"marmot-cgka-conformance-nostr-key-v1" || pad32(label) || counter_be64`,
 * the first counter that yields a valid secret key. A vector that races two
 * admins is settled by `tip_committer`, the lower account key, so the replay
 * has to hold the very keys the vector was recorded with.
 */
internal fun deterministicKeyPair(label: String): KeyPair {
    val seed = ByteArray(32)
    label.encodeToByteArray().copyInto(seed, endIndex = minOf(label.length, 32))
    var counter = 0L
    while (true) {
        val counterBytes = ByteArray(8) { i -> (counter ushr (56 - 8 * i)).toByte() }
        val secret = sha256("marmot-cgka-conformance-nostr-key-v1".encodeToByteArray() + seed + counterBytes)
        try {
            return KeyPair(privKey = secret)
        } catch (_: Exception) {
            counter++
        }
    }
}
