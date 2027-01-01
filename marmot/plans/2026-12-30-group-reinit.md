# Group reinit (`0x8010`), as MDK 0.24.0 runs it

MDK 0.24.0 (White Noise 2026.12.18) upgrades classical (`0x0001`) chats to `0x0020` by ReInit,
automatically, once every leaf advertises `marmot.group.reinit.v1` (`0x8010`). Until this change
marmot-kmp advertised no `0x8010`, so such a group stayed classical (the 0.24 review, "v0.24.0 as
White Noise ships it"). Spec: `protocol-core/reinit.md`, `features/group-reinit.md`,
`app-components/group-reinit-v1.md`, `features/device-group.md` "Upgrading a chat group with linked
siblings (ReInit)". MDK: `cgka-engine/src/reinit.rs`, `marmot-app` auto upgrade.

## What landed

- **mls-kmp** (needs a release before this one): `commit(pathWhenOptional = false)` (a ReInit
  commit carries no UpdatePath; MDK refuses one with a path), `reinit(..., SuccessorCreator)` (the
  successor's creator leaf is the key the ReInit named, of the new suite), `stageSuccessorWelcome`
  (look at the successor before installing it), `signWithOwnLeafKey`, the policy's
  `authorizeCommit(..., hasUpdatePath)`, and `GroupView.groupId`/`epoch`.
- **Codecs**: `GroupReInitV1` (the GroupContext origin and the LeafNode leaf proof,
  `MarmotReInitLeafV1`), `ReInitKeyPackageRequestV1` (kind 462, canonical JSON) and
  `ReInitKeyPackageOfferV1` (kind 463, padded binary, base64). Mirrored MDK codec tests, and since
  the second pass MDK-run vectors both ways (below).
- **Rules** (`GroupReInitRules`, MDK's names in the failure messages): allowed upgrades (strictly up:
  `0x0001` to `0x0020`), readiness, `validate_reinit_proposal_against_parent` (carried components
  byte-equal, `0x8004` with a rotated `nostr_group_id` and relays an admin may change, `0x8010`
  required, the origin's epoch, every leaf ready), the request and offer checks, the successor's
  leaf bijection. `MarmotGroupPolicy` runs them on every commit: a ReInit is the sole pathless
  proposal of an active admin, outside a device group; the GroupContext origin never changes; a leaf
  proof enters a tree only through the successor's creation.
- **Flow** (`MarmotGroupReInit`, `MarmotManager.reInit`, its state in encrypted records,
  `MarmotReInitStore`: one per predecessor plus a `global` one, each a `ReInitStoreState` in layout
  `marmot-reinit-v3`; a single blob of layout 1, 2 or 3 from an older version moves into records
  on first read):
  - a member answers a 462 with a 463 (a retained offer while it has a week left, else a fresh
    single-use KeyPackage whose leaf carries the proof, `0x8014` when this client advertises it),
    at most 64 answered request ids per offer;
  - an admin records offers, commits Phase 1 once every other leaf offered, and runs Phase 2 once
    the predecessor is `Stable` and frozen on its own ReInit: the successor, one Welcome per leaf
    (kind 442 `delivery_kind = 2`, or kind 444 with an `i` tag), kept until the app reports each
    delivered (`pendingWelcomes`, `welcomeDelivered`, `onWelcomes`);
  - a member joins from that Welcome (442 by trial decryption with its offers' wrap keys, 444 by
    the `i` tag), deferred while the predecessor has no ReInit or has not settled, then checked
    (epoch 1, the group the ReInit named, the same origin, the bijection) and auto-accepted. Lineage
    `predecessor -> successor` is kept on both sides (`successorOf`, `predecessorOf`, `lineage`,
    and `lineageState`, a `StateFlow` a front end follows to show one conversation);
  - the predecessor gets MDK's kind 1210 `group_reinitialized` row (`MarmotSystemType.GROUP_REINITIALIZED`,
    `new_group_id`, `new_ciphersuite`, the committer as `actor`) when the ReInit commit applies, on
    the committer and on every member;
  - `advance(now)` drives it all, with MDK's auto-upgrade tiers (`ReInitAutoUpgradeTiers`, both on);
  - a successor leaf drops its proof on its first refresh from epoch 2 (`refreshStaleLeaves`).
- **Advertising**: `0x8010` is in `SUPPORTED_COMPONENTS`, and a device advertises it only while it
  runs a suite a ReInit could move a group to (`withReInitAdvertisement`): one configured for
  `0x0001` alone advertises nothing and upgrades nothing, as MDK.

## Second pass: the simplifications removed (2026-12-31)

Each place the first pass differed from MDK 0.24.0, and what it does now:

| Topic | MDK 0.24.0 | Now |
|---|---|---|
| Who may send a 462 / commit | active admin, `Stable` group | the same (`upgradeBlockerNow` adds the lifecycle rule) |
| Answering a 462 | jitter `[5, min(60, delay_max)]` s, one owed answer per group, in memory; kept owed while not `Stable` | the same, but the owed answer is in the store (layout 2), so a one-shot `amy` that exits inside the jitter still answers on its next run (`autoUpgradeDelayMaxSecs = 0` answers at once, as `MaintenanceTiming::immediate()`) |
| Recording a 463 | no week-left rule on receipt; newest per leaf by `sending_epoch` | the same |
| Selecting offers | every other leaf needs a valid offer with 7 days left, under its current leaf key | `missingOffers(now)` validates each against the leaf as it is now |
| Auto-upgrade delays | `rand[0, 900]` s before the 462 and again before the commit; 1 send per pass | the same (`PHASE_SCHEDULED`, `dueAt`) |
| Re-requests | every 24 h; a fresh request after an epoch change or a lapsed offer during the countdown | the same |
| Failure retry | `rand[0, delay_max]` s, at least 1 s | the same |
| Successor group id | 16 random bytes | the same (was 32) |
| Account-proof transition | `RequireV3Only` when the creator, every leaf and every offer carry `0x8011` | the same |
| After the commit | a forced convergence pass (`Recovering`), then `Reinitialized` | `admitReInitForSelection` opens one; Phase 2 and joins wait for it to settle |
| Lost to an ordinary commit | the request and candidate are cleared, the schedule starts over | the upgrade is dropped once the group moved past the commit epoch |
| Successor Welcomes | `deliver_until = min(+7 d, KeyPackage not_after)` | the same |
| Deferred Welcomes | durable, 8 per predecessor, 64 in all, no eviction | the same (in the store) |
| Accepted Welcomes | `accepted_reinit_welcomes` digest set | the same |
| Ordinary Welcome guards | no `0x8010` origin at epoch 1, no known successor or reinitialized id | `admitOrdinaryWelcome` |
| Join checks | GroupContext extensions TLS-equal to the ReInit's | the same |
| Abandonment | deadline `min(settled + 84 d 1 h, staged offers' not_after)` (committer) or the latest own offer's (member); PSK and offers erased | the same; the PSK is wiped from the predecessor's MLS state (`MlsGroup.wipeResumptionPsks`) and the wiped state saved, and every later ReInit Welcome is refused (see below) |
| Successor notice | `Awaiting` -> `NotReceived` after a day (or the deadline), `Dismissed` | `successorStatus`, `dismissSuccessorNotice` |
| Old-group traffic | dropped once settled (`Ignored{UnknownGroup}`) | dropped with a terminal marker (`RETIRED`) |
| 462/463 delivery | the normal durable outbox | a durable outbox in the ReInit store (layout `marmot-reinit-v2`), flushed by `advance`; one sealed for an older epoch is dropped |
| Continuity edges | `AppReInitContinuityEdge` (predecessor and successor MLS ids, `old_group_epoch`, new suite), which backups list and a restore checks against the successor's origin | `ReInitLineageLink` in the store (both ids of both groups, the origin's epoch and creator key, the suite), `reInitLinks()`; a pair stored without one is read off the successor's origin |
| A one-shot client | n/a (MDK runs in a long-lived process) | `sendOwed()` sends the outbox and the answers due without the admin timer; `amy` calls it after every sync |

MDK vectors (`marmot/tools/mdk-vector-gen/reinit`): `mdk-reinit-gen` runs three MDK clients through
a ReInit and `MdkReInitVectorTest` follows it (request and offers byte for byte, offer validation,
the proposal's origin, the successor's extensions, rotated routing, tree bijection and leaf
proofs). `verify-amethyst-reinit` has MDK's codecs and OpenMLS check one of ours
(`GroupReInitMdkParityTest.writesOurReInitForMdkToVerify`). MDK's Welcome validation is
crate-private, so a full MDK join of our successor is left to the interop cells (154).

Still different, on purpose:

- **The tree always goes inline.** MDK sends it by reference only when every offer supports
  `0xF2E1`, a Blossom endpoint exists *and* the inline Welcome does not fit the relays. The spec
  allows inline whenever it fits; uploading is the app's (it has the Blossom client). A member
  follows a Welcome whose tree is by reference.
- **The predecessor's MLS state stays.** MDK drops the OpenMLS group at settlement and keeps the
  resumption PSK in a tombstone; we keep the frozen group (the chat's history and the successor's
  checks read it) and erase the PSK: after the deadline, the successor joining or a dismissal, its
  resumption PSKs are zeroed in the MLS state and the wiped state saved, and no ReInit Welcome
  joins it. The state is in the app's encrypted store.
- **Offers are recorded only while this device runs an upgrade.** MDK records every valid offer in
  the engine; ours would only ever be read by our own upgrade, and a member re-sends the same
  retained KeyPackage when asked again.
- **The schedule is checked on every `advance`**, not on MDK's 600 s component-migration recheck.
- **Offer lifetime:** the engine's 84 days backdated an hour, inside MDK's 84 d 1 h range.
- **The incarnation lower bound** (`incarnation_start <= sending_epoch`) is not tracked: the leaf
  proof is checked under the leaf's current key, so an offer from an earlier incarnation fails anyway.
- **A second copy of a used ReInit Welcome** is not a ReInit Welcome any more (its offer is erased),
  as on MDK, where it no longer matches a local offer.
