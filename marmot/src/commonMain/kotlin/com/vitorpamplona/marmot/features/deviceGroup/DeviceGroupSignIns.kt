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
package com.vitorpamplona.marmot.features.deviceGroup

import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.marmot.appComponents.RejectionReasonV1
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageSlots
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.utils.Log
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random

/**
 * What a device keeps, across restarts, about the account's sign-ins and its compromise warning
 * (`features/device-group.md` "New sign-ins", "Answers", "A sign-in that goes away", "The warning").
 *
 * Persisted format (API), version 1, in the Marmot binary profile:
 *
 * ```
 * uint8  version = 1
 * opaque entries<V>:     { opaque slot[32]; opaque client<V>; uint64 appeared_at; uint64 last_seen_at; uint8 flags }*
 *                        flags: 0x01 before this device, 0x02 signed in, 0x04 not now, 0x08 dismissed
 * opaque warning<V>:     { uint8 reason; opaque slot[32]; uint8 has_ref; [opaque ref<V>]; uint64 occurred_at; uint64 seen_at }*
 * uint8  has_baseline;   [opaque baseline_group<V>]    the device group whose first roster counted as seen
 * opaque held_keys<V>:   { opaque sha256[32]; uint64 seen_at }*   this device's KeyPackage signature keys
 * uint64 last_refill     when this device last refilled its emptied slot
 * ```
 *
 * Frozen in `DeviceGroupSignInsTest`. Encrypt it at rest: it lists the account's devices.
 */
data class SignInBook(
    val entries: List<Entry> = emptyList(),
    val warning: List<WarningItem> = emptyList(),
    val baselineGroup: HexKey? = null,
    val heldKeys: List<HeldKey> = emptyList(),
    val lastRefill: Long = 0,
) {
    /** A listed sign-in (`Answers`): kept until the user links or rejects it. */
    data class Entry(
        val slot: HexKey,
        val client: String,
        /** Its earliest publication this device saw, never later than when it first saw it. */
        val appearedAt: Long,
        /** Its newest publication's `created_at`. */
        val lastSeenAt: Long,
        /** This device's first check returned the slot: "do you still have it?". */
        val beforeThisDevice: Boolean,
        /** The last complete check found a KeyPackage in its slot. */
        val signedIn: Boolean = true,
        /** The user answered Not now: listed, never asked again. */
        val notNow: Boolean = false,
        /** The user dismissed another device's answer (a link or a rejection elsewhere). */
        val dismissed: Boolean = false,
    )

    enum class Reason(
        val code: Int,
    ) {
        /** A `not_me` rejection, this device's or the roster's. */
        REJECTED_SIGN_IN(1),

        /** A valid current-profile KeyPackage in this device's own slot that it did not make. */
        FOREIGN_KEY_PACKAGE(2),
    }

    /** One thing the compromise warning gathers; [seenAt] is 0 until the user dismisses the warning. */
    data class WarningItem(
        val reason: Reason,
        val slot: HexKey,
        /** The found KeyPackage's `KeyPackageRef`, for [Reason.FOREIGN_KEY_PACKAGE]. */
        val keyPackageRef: HexKey? = null,
        val occurredAt: Long,
        val seenAt: Long = 0,
    ) {
        val seen: Boolean get() = seenAt != 0L
    }

    /** The SHA-256 of a signature key this device's KeyPackages carried, and when it last saw it held. */
    data class HeldKey(
        val keyHash: HexKey,
        val seenAt: Long,
    )

    fun encode(): ByteArray {
        val w = TlsWriter()
        w.putUint8(VERSION)
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    entries.forEach {
                        a.putBytes(it.slot.hexToByteArray())
                        a.putOpaqueVarInt(it.client.encodeToByteArray())
                        a.putUint64(it.appearedAt)
                        a.putUint64(it.lastSeenAt)
                        var flags = 0
                        if (it.beforeThisDevice) flags = flags or 0x01
                        if (it.signedIn) flags = flags or 0x02
                        if (it.notNow) flags = flags or 0x04
                        if (it.dismissed) flags = flags or 0x08
                        a.putUint8(flags)
                    }
                }.toByteArray(),
        )
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    warning.forEach {
                        a.putUint8(it.reason.code)
                        a.putBytes(it.slot.hexToByteArray())
                        if (it.keyPackageRef == null) {
                            a.putUint8(0)
                        } else {
                            a.putUint8(1)
                            a.putOpaqueVarInt(it.keyPackageRef.hexToByteArray())
                        }
                        a.putUint64(it.occurredAt)
                        a.putUint64(it.seenAt)
                    }
                }.toByteArray(),
        )
        if (baselineGroup == null) {
            w.putUint8(0)
        } else {
            w.putUint8(1)
            w.putOpaqueVarInt(baselineGroup.hexToByteArray())
        }
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    heldKeys.forEach {
                        a.putBytes(it.keyHash.hexToByteArray())
                        a.putUint64(it.seenAt)
                    }
                }.toByteArray(),
        )
        w.putUint64(lastRefill)
        return w.toByteArray()
    }

    companion object {
        const val VERSION = 1

        private fun presence(r: TlsReader): Boolean =
            when (r.readUint8()) {
                0 -> false
                1 -> true
                else -> throw IllegalArgumentException("invalid presence byte")
            }

        fun decode(bytes: ByteArray): SignInBook {
            val r = TlsReader(bytes)
            require(r.readUint8() == VERSION) { "unknown sign-in book version" }
            val er = TlsReader(r.readOpaqueVarInt())
            val entries = ArrayList<Entry>()
            while (er.hasRemaining) {
                val slot = er.readBytes(32).toHexKey()
                val client = er.readOpaqueVarInt().decodeToString()
                val appeared = er.readUint64()
                val lastSeen = er.readUint64()
                val flags = er.readUint8()
                require(flags and 0xF0 == 0) { "unknown sign-in flags" }
                entries.add(Entry(slot, client, appeared, lastSeen, flags and 0x01 != 0, flags and 0x02 != 0, flags and 0x04 != 0, flags and 0x08 != 0))
            }
            val wr = TlsReader(r.readOpaqueVarInt())
            val warning = ArrayList<WarningItem>()
            while (wr.hasRemaining) {
                val code = wr.readUint8()
                val reason = Reason.entries.firstOrNull { it.code == code } ?: throw IllegalArgumentException("unknown warning reason $code")
                val slot = wr.readBytes(32).toHexKey()
                val ref = if (presence(wr)) wr.readOpaqueVarInt().toHexKey() else null
                warning.add(WarningItem(reason, slot, ref, wr.readUint64(), wr.readUint64()))
            }
            val baseline = if (presence(r)) r.readOpaqueVarInt().toHexKey() else null
            val hr = TlsReader(r.readOpaqueVarInt())
            val held = ArrayList<HeldKey>()
            while (hr.hasRemaining) held.add(HeldKey(hr.readBytes(32).toHexKey(), hr.readUint64()))
            val lastRefill = r.readUint64()
            require(!r.hasRemaining) { "sign-in book has trailing bytes" }
            return SignInBook(entries, warning, baseline, held, lastRefill)
        }
    }
}

/** Where a device keeps its [SignInBook]. An app's implementation encrypts it at rest. */
interface DeviceGroupSignInStore {
    suspend fun load(): SignInBook?

    suspend fun save(book: SignInBook)
}

/** A [DeviceGroupSignInStore] in memory, for tests and headless runs. */
class InMemoryDeviceGroupSignInStore(
    private var book: SignInBook? = null,
) : DeviceGroupSignInStore {
    override suspend fun load(): SignInBook? = book

    override suspend fun save(book: SignInBook) {
        this.book = book
    }
}

/**
 * When to read the account's KeyPackages for sign-ins (`device-group.md` "New sign-ins"; MDK
 * `sign_ins.rs`): 5 to 45 s after start, then every six hours plus up to 30 minutes, ten minutes
 * plus up to two after a check that reached no relay, within the hour while some relay did not finish
 * reading this device's own slot, and on a nudge (a live KeyPackage of the account, a Welcome naming
 * another of its KeyPackages) at most once a minute. A nudge before the first check counts for nothing.
 * Times in seconds. Memory only: a restart starts over.
 */
class SignInCheckSchedule(
    private val random: Random = Random.Default,
) {
    private var nextAt: Long? = null
    private var lastRunAt: Long? = null

    /** When the next check is due; null before [started]. */
    val dueAt: Long? get() = nextAt

    fun started(now: Long) {
        if (nextAt == null) nextAt = now + STARTUP_MIN_SECS + random.nextLong(STARTUP_MAX_SECS - STARTUP_MIN_SECS + 1)
    }

    fun isDue(now: Long): Boolean = nextAt?.let { now >= it } == true

    /** A check ran: [reached] is false when no relay answered it, [complete] false when some relay did not finish. */
    fun ran(
        now: Long,
        reached: Boolean,
        complete: Boolean = true,
    ) {
        lastRunAt = now
        nextAt =
            when {
                !reached -> now + RETRY_SECS + random.nextLong(RETRY_JITTER_SECS + 1)
                !complete -> now + INCOMPLETE_RETRY_SECS + random.nextLong(INCOMPLETE_JITTER_SECS + 1)
                else -> now + INTERVAL_SECS + random.nextLong(INTERVAL_JITTER_SECS + 1)
            }
    }

    /** Something hints at a new sign-in: check soon. False when it counts for nothing (before the first check). */
    fun nudge(now: Long): Boolean {
        val last = lastRunAt ?: return false
        val soonest = maxOf(now, last + NUDGE_MIN_SECS)
        nextAt = nextAt?.let { minOf(it, soonest) } ?: soonest
        return true
    }

    companion object {
        const val STARTUP_MIN_SECS = 5L
        const val STARTUP_MAX_SECS = 45L
        const val INTERVAL_SECS = 6 * 3600L
        const val INTERVAL_JITTER_SECS = 30 * 60L
        const val RETRY_SECS = 10 * 60L
        const val RETRY_JITTER_SECS = 2 * 60L
        const val INCOMPLETE_RETRY_SECS = 3600L
        const val INCOMPLETE_JITTER_SECS = 10 * 60L
        const val NUDGE_MIN_SECS = 60L
    }
}

/**
 * The account's sign-ins and the compromise warning, for one device (`features/device-group.md`
 * "New sign-ins", "A KeyPackage the device did not make", "Rejections"; MDK `sign_ins.rs`,
 * `compromise_warning.rs`, `own_slot.rs`). A front end reads the account's kind 30443s and kind 5s
 * ([Read]), hands them to [check], shows [signIns] and [compromiseWarning], and does what
 * [OwnSlotAction] says to this device's own slot.
 *
 * Evidence is each slot's newest publication that is valid, current profile, not deleted and fresh
 * ([KeyPackageUtils.rankedCandidates], [KeyPackageUtils.FRESH_SECONDS]), grouped into logical devices;
 * a derived secondary slot of a roster device counts as that device only when its leaf lists the
 * suite. The list and its answers survive restarts in [store].
 */
class DeviceGroupSignIns(
    private val manager: MarmotManager,
    private val store: DeviceGroupSignInStore = InMemoryDeviceGroupSignInStore(),
) {
    private val groups: MarmotDeviceGroupManager = checkNotNull(manager.deviceGroups) { "MarmotManager was built without device groups" }
    private val lock = Mutex()
    private var cached: SignInBook? = null

    /**
     * One read of the account's KeyPackages: every kind 30443 and kind 5 of the account the relays
     * returned. [complete] when every KeyPackage relay ended both answers with fewer events than asked
     * (`Evidence`); only a complete read signs a sign-in out, or finds this device's slot emptied.
     */
    class Read(
        val events: List<Event>,
        val complete: Boolean,
    )

    /** How a listed sign-in shows (MDK `UnrecognizedSignInState`, plus this device's own rejections). */
    enum class State {
        /** Waiting for an answer. */
        PROMPT,

        /** Answered Not now ("That was me"): listed, never asked again. */
        NOT_NOW,

        /** Another device linked it while it waited here; dismiss ends it. */
        LINKED_ELSEWHERE,

        /** Another device rejected it while it waited here; dismiss ends it. */
        REJECTED_ELSEWHERE,

        /** This device's user said it wasn't them. */
        REJECTED,
    }

    class Listed(
        val slot: HexKey,
        val client: String,
        val appearedAt: Long,
        val lastSeenAt: Long,
        val beforeThisDevice: Boolean,
        val signedIn: Boolean,
        val state: State,
        /** This device approved a link of the slot that its roster no longer lists: context only, never proof. */
        val previouslyLinkedHere: Boolean,
    ) {
        /** The older classification the devices screen words. */
        val kind: MarmotDeviceGroupManager.SignInClass
            get() =
                when {
                    state == State.REJECTED || state == State.REJECTED_ELSEWHERE -> MarmotDeviceGroupManager.SignInClass.REJECTED
                    state == State.LINKED_ELSEWHERE -> MarmotDeviceGroupManager.SignInClass.LINKED
                    beforeThisDevice -> MarmotDeviceGroupManager.SignInClass.ALREADY_SIGNED_IN
                    else -> MarmotDeviceGroupManager.SignInClass.NEW_SIGN_IN
                }
    }

    /**
     * What this device should do to its own slot (`foundation/key-packages.md`, "A publication the
     * device did not make"): publish a new KeyPackage of each suite in [republish] (`0x0001` for the
     * primary slot), announced first like any other; delete [deleteById] by event id only (they are
     * dated too far ahead to outrank, so a newer one of ours could not replace them), then publish a
     * new KeyPackage of each suite in [republishAfterDeletion] once a relay accepted that deletion
     * (MDK `replace_foreign_slot_publications_for`). After a refill, call [ownSlotRefilled].
     */
    class OwnSlotAction(
        val republish: Set<Int> = emptySet(),
        val deleteById: List<KeyPackageEvent> = emptyList(),
        /** The slot was emptied (a complete read found nothing there): [republish] is a refill. */
        val refill: Boolean = false,
        /**
         * The suites whose slot holds only a publication in [deleteById]: republishing before the deletion
         * lands changes nothing, since ours cannot outrank it, so publish these only after a relay took it.
         */
        val republishAfterDeletion: Set<Int> = emptySet(),
    ) {
        val isEmpty: Boolean get() = republish.isEmpty() && deleteById.isEmpty()
    }

    class Result(
        val signIns: List<Listed>,
        val ownSlot: OwnSlotAction,
    )

    private suspend fun book(now: Long? = null): SignInBook {
        cached?.let { return it }
        val loaded =
            try {
                store.load()
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Log.w(TAG, "could not read the sign-in book; starting a new one", e)
                null
            }
        // A new book waits a day before refilling an empty slot: the first reads after an upgrade or a
        // first publication may not show this device's KeyPackage yet.
        // Read outside a check (the list, the warning, an answer), the book starts its day now too.
        return (loaded ?: SignInBook(lastRefill = now ?: TimeUtils.now())).also { cached = it }
    }

    private suspend fun save(book: SignInBook) {
        cached = book
        store.save(book)
    }

    /** Classifies [read] (`Evidence`), updates the list, gathers the warning, and says what to do to this device's slot. */
    @OptIn(ExperimentalEncodingApi::class)
    suspend fun check(
        read: Read,
        now: Long,
    ): Result =
        lock.withLock {
            var book = book(now)
            val t = groups.trust()
            val ownSlot = t.ownSlot
            val author = manager.signer.pubKey
            val keyPackages = read.events.filterIsInstance<KeyPackageEvent>().filter { it.pubKey == author }
            // The first check covers every slot the read returned, valid or not (`Already signed in, or new`).
            groups.recordFirstCheck(keyPackages.map { it.dTag() }.filter { isSlot(it) })

            // This device's signature keys, now and earlier: a KeyPackage that carries one is this device's.
            val heldNow = manager.keyPackageRotationManager.heldSignatureKeys().map { sha256(it).toHexKey() }
            val held =
                (book.heldKeys.filter { it.keyHash !in heldNow && now - it.seenAt <= HELD_KEY_KEPT_SECS } + heldNow.distinct().map { SignInBook.HeldKey(it, now) })
                    .takeLast(MAX_HELD_KEYS)
            val heldSet = held.mapTo(HashSet()) { it.keyHash }

            val ranked = KeyPackageUtils.rankedCandidates(read.events, author, now) { true }.filter { it.event.isCurrentProfile() }

            // ---- this device's own slots ----
            fun ownSuite(slot: String): Int? =
                when {
                    slot == ownSlot -> {
                        MlsCiphersuite.DEFAULT.id
                    }

                    else -> {
                        keyPackages
                            .firstOrNull { it.dTag() == slot }
                            ?.mlsCiphersuite()
                            ?.let { MlsCiphersuite.fromCode(it)?.id }
                            ?.takeIf { it != MlsCiphersuite.DEFAULT.id && KeyPackageSlots.deriveSuiteSlotHex(ownSlot, it) == slot }
                    }
                }
            val republish = HashSet<Int>()
            val republishAfterDeletion = HashSet<Int>()
            val deleteById = ArrayList<KeyPackageEvent>()
            val warning = book.warning.toMutableList()
            val supported = manager.supportedCiphersuites
            keyPackages
                .groupBy { it.dTag() }
                .forEach { (slot, versions) ->
                    val suite = ownSuite(slot) ?: return@forEach
                    val current = versions.sortedWith(compareByDescending<KeyPackageEvent> { it.createdAt }.thenBy { it.id }).first()
                    val signatureKey = signatureKeyOf(current)
                    if (signatureKey != null && sha256(signatureKey).toHexKey() in heldSet) return@forEach
                    // Not made here: replace it, or delete it by id when it is dated past what this device would
                    // sign; a newer one of ours cannot outrank that, so it is replaced only after the deletion lands.
                    if (current.createdAt > now + KeyPackageUtils.MAX_FUTURE_SKEW_SECONDS) {
                        deleteById.add(current)
                        if (suite in supported) republishAfterDeletion.add(suite)
                    } else if (suite in supported) {
                        republish.add(suite)
                    }
                    // A valid current-profile KeyPackage another key made warns, on this device only.
                    val valid = ranked.firstOrNull { it.event.id == current.id }
                    if (valid != null && signatureKey != null) {
                        val ref = valid.ref.ifEmpty { null }
                        if (warning.none { it.reason == SignInBook.Reason.FOREIGN_KEY_PACKAGE && it.keyPackageRef == ref }) {
                            Log.w(TAG) { "a KeyPackage this device did not make is in its slot ${slot.take(8)}" }
                            warning.add(SignInBook.WarningItem(SignInBook.Reason.FOREIGN_KEY_PACKAGE, ownSlot, ref, now))
                        }
                    }
                }
            // An emptied slot (`own_slot.rs`): a complete read shows nothing current of ours there.
            var refill = false
            if (read.complete && republish.isEmpty() && republishAfterDeletion.isEmpty() && ranked.none { it.slot == ownSlot } && now - book.lastRefill >= SLOT_REFILL_MIN_AGE_SECS) {
                val roster = groups.roster()
                val listed = !t.trustsDeviceGroup || roster?.device(ownSlot) != null
                if (listed && manager.keyPackageRotationManager.hasActiveKeyPackages()) {
                    republish.add(MlsCiphersuite.DEFAULT.id)
                    refill = true
                }
            }

            // ---- everyone else's ----
            val roster = if (t.trustsDeviceGroup && !t.unlinked) groups.roster() else null
            val leafSuites = if (roster != null) groups.leafCiphersuites() else emptyMap()
            val rejected =
                buildSet {
                    roster?.rejectedSlots?.forEach { add(it.slot) }
                    t.ownRejections.forEach { add(it.slot) }
                }
            val listedSlots = book.entries.mapTo(HashSet()) { it.slot }

            fun derivesFrom(
                primary: String,
                suite: Int,
                slot: String,
            ) = suite != MlsCiphersuite.DEFAULT.id && isSlot(primary) && KeyPackageSlots.deriveSuiteSlotHex(primary, suite) == slot

            val others =
                ranked.filter { c ->
                    if (ownSuite(c.slot) != null) return@filter false
                    // A KeyPackage carrying a key this device holds is this device's, wherever it was published.
                    if (sha256(c.keyPackage.leafNode.signatureKey).toHexKey() in heldSet) return@filter false
                    // A secondary slot of a roster device counts as it only when its leaf lists the suite.
                    val known =
                        roster?.devices.orEmpty().any { d -> c.ciphersuite in leafSuites[d.slot].orEmpty() && derivesFrom(d.slot, c.ciphersuite, c.slot) } ||
                            rejected.any { derivesFrom(it, c.ciphersuite, c.slot) }
                    !known
                }
            // Logical devices: a secondary slot pairs with a primary that lists its suite, or with a listed sign-in.
            val devices =
                KeyPackageUtils
                    .logicalDevices(others)
                    .entries
                    .groupBy({ (key, list) ->
                        val c = list.first()
                        if (key == c.slot && c.ciphersuite != MlsCiphersuite.DEFAULT.id) listedSlots.firstOrNull { derivesFrom(it, c.ciphersuite, c.slot) } ?: key else key
                    }) { it.value }
                    .mapValues { (_, lists) -> lists.flatten() }
            val holds = devices.keys
            val counted = devices.filterValues { list -> list.any { now - it.event.createdAt <= KeyPackageUtils.FRESH_SECONDS } }
            val classes = groups.classifySignIns(counted.map { (slot, list) -> MarmotDeviceGroupManager.Publication(slot, list.maxOf { it.event.createdAt }) })

            val entries = book.entries.associateByTo(LinkedHashMap()) { it.slot }
            for ((slot, list) in counted) {
                val kind = classes[slot] ?: continue
                val askable = kind == MarmotDeviceGroupManager.SignInClass.NEW_SIGN_IN || kind == MarmotDeviceGroupManager.SignInClass.ALREADY_SIGNED_IN
                if (!isSlot(slot)) continue
                val earliest = list.minOf { it.event.createdAt }
                val newest = list.maxOf { it.event.createdAt }
                val client = list.firstNotNullOfOrNull { it.event.clientName()?.takeIf { name -> name.isNotBlank() } }.orEmpty()
                val existing = entries[slot]
                entries[slot] =
                    if (existing == null) {
                        if (!askable) continue
                        SignInBook.Entry(slot, client.take(MAX_CLIENT_CHARS), minOf(earliest, now), newest, kind == MarmotDeviceGroupManager.SignInClass.ALREADY_SIGNED_IN)
                    } else {
                        existing.copy(
                            client = client.ifEmpty { existing.client }.take(MAX_CLIENT_CHARS),
                            lastSeenAt = maxOf(existing.lastSeenAt, newest),
                            // Another device's answer no longer stands in the roster: list it again.
                            dismissed = existing.dismissed && !askable,
                        )
                    }
            }
            // Only a complete read decides whether a listed sign-in still holds a KeyPackage.
            if (read.complete) {
                for (slot in entries.keys.toList()) entries[slot] = entries.getValue(slot).copy(signedIn = slot in holds)
            }
            val kept =
                entries.values
                    .sortedByDescending { it.lastSeenAt }
                    .take(MAX_ENTRIES)
            book = book.copy(entries = kept, warning = warning, heldKeys = held)
            book = gather(book, now)
            save(book)
            Result(listedLocked(book), OwnSlotAction(republish, deleteById, refill, republishAfterDeletion))
        }

    /** The sign-ins to show, as the roster stands now. */
    suspend fun signIns(): List<Listed> = lock.withLock { listedLocked(book()) }

    private suspend fun listedLocked(book: SignInBook): List<Listed> {
        val t = groups.trust()
        val roster = if (t.trustsDeviceGroup && !t.unlinked) groups.roster() else null
        val approved = t.approvals.mapTo(HashSet()) { it.slot }
        return book.entries.mapNotNull { e ->
            val device = roster?.device(e.slot)
            val rejection = roster?.rejectedSlot(e.slot)
            val own = t.ownRejections.any { it.slot == e.slot }
            val state =
                when {
                    e.slot == t.ownSlot -> return@mapNotNull null

                    own -> State.REJECTED

                    // This device linked it: nothing to tell.
                    device != null -> if (device.linkedBy == t.ownSlot || e.dismissed) return@mapNotNull null else State.LINKED_ELSEWHERE

                    rejection?.reason == RejectionReasonV1.REMOVED -> return@mapNotNull null

                    rejection != null -> if (e.dismissed) return@mapNotNull null else State.REJECTED_ELSEWHERE

                    t.removedSlots.any { it.slot == e.slot && e.lastSeenAt <= it.time + MarmotDeviceGroupManager.DIRECTORY_SKEW_SECS } -> return@mapNotNull null

                    e.notNow -> State.NOT_NOW

                    else -> State.PROMPT
                }
            Listed(e.slot, e.client, e.appearedAt, e.lastSeenAt, e.beforeThisDevice, e.signedIn, state, previouslyLinkedHere = device == null && e.slot in approved)
        }
    }

    private suspend inline fun update(block: (SignInBook) -> SignInBook) {
        val book = book()
        val next = block(book)
        if (next != book) save(next)
    }

    /** Not now ("That was me"): listed, never asked about again on this device. Nothing goes to the roster. */
    suspend fun notNow(slot: HexKey) = lock.withLock { update { b -> b.copy(entries = b.entries.map { if (it.slot == slot) it.copy(notNow = true) else it }) } }

    /** Answers Not now for slots an older store kept ("That was me" answers from before this record). */
    suspend fun importNotNow(slots: Collection<HexKey>) {
        if (slots.isEmpty()) return
        lock.withLock {
            update { b -> b.copy(entries = b.entries.map { if (it.slot in slots) it.copy(notNow = true) else it }) }
        }
    }

    /** Ends a prompt another device answered (linked or rejected elsewhere). */
    suspend fun dismiss(slot: HexKey) = lock.withLock { update { b -> b.copy(entries = b.entries.map { if (it.slot == slot) it.copy(dismissed = true) else it }) } }

    /** "This wasn't me": the roster Commit to publish and apply, if any; the warning gathers it. */
    suspend fun reject(
        slot: HexKey,
        now: Long,
    ): MarmotDeviceGroupManager.Staged? {
        val staged = groups.rejectSignIn(slot, now)
        lock.withLock { update { gather(it, now) } }
        return staged
    }

    /**
     * The open compromise warning: everything it gathers that the user has not seen on this device,
     * earliest first. Empty when none is open.
     */
    suspend fun compromiseWarning(now: Long): List<SignInBook.WarningItem> =
        lock.withLock {
            update { gather(it, now) }
            book().warning.filter { !it.seen }.sortedBy { it.occurredAt }
        }

    /** Dismisses the warning on this device: everything it gathers now is seen. */
    suspend fun dismissCompromiseWarning(now: Long) =
        lock.withLock {
            update { b -> gather(b, now).let { g -> g.copy(warning = g.warning.map { if (it.seen) it else it.copy(seenAt = maxOf(now, 1)) }) } }
        }

    /** This device published a refill of its emptied slot: the next waits a day. */
    suspend fun ownSlotRefilled(now: Long) = lock.withLock { update { it.copy(lastRefill = now) } }

    /**
     * `The warning`: every `not_me` rejection, this device's or its trusted roster's, and every foreign
     * KeyPackage found in its own slot. The first roster this device trusts counts its rejections as
     * seen (those made no later than its own link), except this device's own; an unseen rejection that neither holds any more leaves; a seen
     * foreign KeyPackage is kept for a KeyPackage's longest life.
     */
    private suspend fun gather(
        book: SignInBook,
        now: Long,
    ): SignInBook {
        val t = groups.trust()
        val roster = if (t.trustsDeviceGroup && !t.unlinked) groups.roster() else null
        val own = t.ownRejections.associate { it.slot to it.time }
        val rosterRejections =
            roster
                ?.rejectedSlots
                .orEmpty()
                .filter { it.reason == RejectionReasonV1.NOT_ME }
                .associate { it.slot to it.rejectedAt }
        val items = book.warning.toMutableList()
        var baseline = book.baselineGroup
        val group = t.trustedNostrGroupId
        if (roster != null && group != null && baseline != group) {
            // The roster as this device first trusted it: the rejections made no later than its own
            // link (a founder's roster holds only its own). Read from the roster, so a gather that runs
            // after a later rejection still tells the two apart.
            val ownEntry = roster.device(t.ownSlot)
            val linkedAt = if (ownEntry?.linkedBy != null) ownEntry.linkedAt else -1L
            rosterRejections.forEach { (slot, at) ->
                if (at <= linkedAt && slot !in own && items.none { it.reason == SignInBook.Reason.REJECTED_SIGN_IN && it.slot == slot }) {
                    items.add(SignInBook.WarningItem(SignInBook.Reason.REJECTED_SIGN_IN, slot, null, at, seenAt = maxOf(now, 1)))
                }
            }
            baseline = group
        }
        val standing = own + rosterRejections.filterKeys { it !in own }
        standing.forEach { (slot, at) ->
            if (isSlot(slot) && items.none { it.reason == SignInBook.Reason.REJECTED_SIGN_IN && it.slot == slot }) {
                items.add(SignInBook.WarningItem(SignInBook.Reason.REJECTED_SIGN_IN, slot, null, at))
            }
        }
        items.removeAll { it.reason == SignInBook.Reason.REJECTED_SIGN_IN && !it.seen && it.slot !in standing }
        items.removeAll { it.reason == SignInBook.Reason.FOREIGN_KEY_PACKAGE && it.seen && now - it.occurredAt > FOUND_KEY_PACKAGE_KEPT_SECS }
        val trimmed = if (items.size > MAX_WARNING_ITEMS) items.filter { !it.seen } + items.filter { it.seen }.takeLast(MAX_WARNING_ITEMS) else items
        return book.copy(warning = trimmed.take(MAX_WARNING_ITEMS * 2), baselineGroup = baseline)
    }

    @OptIn(ExperimentalEncodingApi::class)
    private fun signatureKeyOf(event: KeyPackageEvent): ByteArray? =
        try {
            KeyPackageUtils.decodeKeyPackage(Base64.decode(event.content)).leafNode.signatureKey
        } catch (_: Throwable) {
            null
        }

    companion object {
        private const val TAG = "DeviceGroupSignIns"

        /** `own_slot.rs` `SLOT_REFILL_MIN_AGE_SECS`: an emptied slot is refilled at most once a day. */
        const val SLOT_REFILL_MIN_AGE_SECS = 24 * 3600L

        /** `The warning`: a seen KeyPackage from this device's slot is kept this long, the longest a KeyPackage can be valid. */
        const val FOUND_KEY_PACKAGE_KEPT_SECS = 7_261_200L

        /** A signature key this device held stays this device's for as long. */
        const val HELD_KEY_KEPT_SECS = FOUND_KEY_PACKAGE_KEPT_SECS

        const val MAX_ENTRIES = 256
        const val MAX_WARNING_ITEMS = 256
        const val MAX_HELD_KEYS = 1024
        const val MAX_CLIENT_CHARS = 64

        /** A slot the roster can name: 32 bytes of lowercase hex. */
        fun isSlot(slot: String): Boolean = slot.length == 64 && slot.all { it in '0'..'9' || it in 'a'..'f' }
    }
}
