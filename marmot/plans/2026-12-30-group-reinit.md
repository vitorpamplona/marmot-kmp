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
  `ReInitKeyPackageOfferV1` (kind 463, padded binary, base64). Mirrored MDK codec tests; no MDK
  vectors (none are published, and this machine has no Rust toolchain to make some).
- **Rules** (`GroupReInitRules`, MDK's names in the failure messages): allowed upgrades (strictly up:
  `0x0001` to `0x0020`), readiness, `validate_reinit_proposal_against_parent` (carried components
  byte-equal, `0x8004` with a rotated `nostr_group_id` and relays an admin may change, `0x8010`
  required, the origin's epoch, every leaf ready), the request and offer checks, the successor's
  leaf bijection. `MarmotGroupPolicy` runs them on every commit: a ReInit is the sole pathless
  proposal of an active admin, outside a device group; the GroupContext origin never changes; a leaf
  proof enters a tree only through the successor's creation.
- **Flow** (`MarmotGroupReInit`, `MarmotManager.reInit`, its state in one encrypted blob,
  `MarmotReInitStore`, layout `marmot-reinit-v1`):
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

## Simplified against MDK (fail closed), still to do

- The ReInit commit does not force a `Recovering` pass; Phase 2 and the member's join wait for a
  `Stable` predecessor instead. A competing commit that arrives after the predecessor settled is
  not compared against the ReInit.
- No abandonment deadline: the resumption PSK and unused offers live until the group is deleted;
  no "successor group not received" notice, no dismissal.
- No `accepted_reinit_welcomes` digest set (a second copy of the Welcome answers `AlreadyInGroup`),
  and no guard refusing a non-ReInit Welcome into a successor id or naming a reinitialized origin.
- The creator always sends the tree inline (a member follows one by reference).
- Deferred Welcomes are held in memory; after a restart they wait for the relay to serve them again.
- Admin requests are not re-sent; a member that never answers stalls the upgrade (as MDK's 100 %
  readiness does).
- Not yet run against White Noise (cell H with `WN_REINIT_AUTO_UPGRADE=1`).
