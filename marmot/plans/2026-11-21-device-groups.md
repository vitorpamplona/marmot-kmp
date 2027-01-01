# Device groups: interop with White Noise's linked devices, then linking our own (2026-11-21)

MDK turned device groups on by default (`136811c7`, #3519, shipped in 0.18.0 `34646a57`). Every White Noise build
now links devices, keeps a hidden per-account device group, adds siblings to chats with private KeyPackages and
advertises `0x800e` in its KeyPackages. This plan says what Amethyst and marmot-kmp need to (1) keep working with
White Noise accounts that have linked devices and (2) let an Amethyst device and a White Noise device be one linked
account.

## Baselines

| Thing | Head read |
|---|---|
| Spec `marmot-protocol/marmot` | `04fbdf8` (#512, version-3 sibling Welcome), on top of `71a388f` (#511, post-link chat inventory). The device-group documents are **drafts**: their encodings can change under the same ids. |
| MDK | `origin/master` `bf4778a3` (0.19.0-dev); 0.18.0 is `34646a57`. The 0.18.0 upgrade guide (`docs/integration/0.18.0.md`, "Device groups on by default") is the summary of what changed for hosts. |
| marmot-kmp | `origin/main` `7f0139e` (2.4.1). Builds against quartz 2.20.0, mls-kmp 1.4.1. |
| Previous review | `2026-11-18-mdk-0.17-resync.md`: `0x800d` rules, one Commit removes every leaf of an account, invite every device, `0x800f` entries carried as unknown data, pairing kinds 452-456 dropped by Amethyst. All done. |

Spec documents read: `features/device-group.md`, `features/device-pairing.md`, `features/account-sync.md` (sections
the device group cites), `app-components/device-roster-v1.md`, `device-tag-v1.md`, `account-devices-v1.md`,
`foundation/key-packages.md` ("Devices and publication slots", "Selection and lifecycle"), `foundation/registries.md`,
`foundation/canonical-encoding.md`, `changes.md` back to 2026-11-05.

## What a White Noise account with linked devices looks like from outside

- Each linked device publishes its own KeyPackage slot (kind 30443, its own `d`), so inviters still see one slot per
  device and still select every fresh one (`foundation/key-packages.md` "Selection and lifecycle": SHOULD select
  every valid fresh candidate, at most 20). Nothing about inviting changed.
- Each device's leaves and KeyPackages carry a `0x800f` device tag (opaque bytes to other accounts) and advertise
  `0x800d`, `0x800e`, `0x800f`.
- In a chat that requires `0x800d`, siblings add each other with **same-account Adds** of private KeyPackages and
  remove a gone sibling's leaves with **same-account Removes**. The Welcome of such an Add travels inside the device
  group (kind 461), not as a kind 444.
- A device that signs out through its siblings is removed by a sibling's same-account Remove instead of its own
  SelfRemove.
- A non-last admin's Leave is an admin-policy step-down then a SelfRemove.
- A White Noise device never puts its **own** account's published KeyPackages in a founding Add or a later Add
  (device-group.md "Private sibling Add admission", "Creating a chat"). It adds only siblings in its device group.

The consequence for a user who runs Amethyst and White Noise with the same key, without linking them: chats a White
Noise device of that account creates, and chats it is added to by a sibling, never include the Amethyst device. Chats
other accounts invite the account into still include every device. That is the reason for P1.

## Table

Status columns: **lib** = marmot-kmp, **app** = Amethyst (commons/commonsUI/amethyst/cli). "done" means verified in
code or by a test named in the 0.17 review.

### P0: interop breaks without it

| # | Behaviour | Spec / MDK | lib | app | Where |
|---|---|---|---|---|---|
| 0.1 | Same-account Adds and Removes in `0x800d` chats are valid from a non-admin; at most 20 leaves per account; same-account Commits score `ordinary`. | `account-devices-v1.md`; MDK `cgka-engine/src/own_account_devices.rs`, vectors `account-devices-*.v1.json` | done (0.17 #1) | n/a | lib |
| 0.2 | Leaves and KeyPackages with a `0x800f` entry are never rejected; a GroupContext that **requires** `0x800f` is rejected. | `device-tag-v1.md` "Registry", "Validity" | done (0.17 #5; rejection because we do not advertise `0x800f`) | n/a | lib. Must stay true once we advertise `0x800f` (P1 3.4): then add an explicit rule. |
| 0.3 | Groups that require `0x800e` are never joined except through a confirmed link. | `device-group.md` "Trust" | done implicitly: our KeyPackages do not advertise `0x800e`, so the engine refuses the Welcome. | n/a | lib. Becomes an explicit trust gate before we advertise `0x800e` (P1 1.6). |
| 0.4 | **Device-group app-event kinds (457 heartbeat, 458 gap-fill claim, 459/460 private KeyPackage request/hand-off, 461 sibling Welcome, 473 history delivery, 475/476 small state, 477 chat inventory) are ignored in any group but the trusted device group.** No chat projects one; a host does not send one as a custom event. | `device-group.md` "Surfaces", each kind's "Receiving"; `registries.md`; MDK `marmot-app/src/client/device_group/messages.rs:57` `is_device_group_kind` | **done this branch** (`aa73032`): ingest returns `Ignored` without persisting; `buildGroupMessage` refuses them. Was: every decrypted inner event stored and surfaced. | Amethyst indexes whatever `MarmotIngestResult.Message` carries, so nothing more to do. | lib. app: nothing once the library drops them; never offer these kinds to `sendCustomEvent`-style paths. |
| 0.5 | A Welcome rumor that names a sibling's KeyPackage (every device of the account gets one gift wrap per added KeyPackage) is "not addressed to this device", not a failure. | `protocol-core/joining.md` "Delivery"; MDK `5e25d953` | partial: terminal, but reported as `MarmotIngestResult.Failure` ("No matching KeyPackageBundle"). | logs a WARN per sibling Welcome. | lib: cosmetic, kept P2 (a new `WelcomeResult` subtype is source-breaking for exhaustive `when`s). |
| 0.6 | Removing an account removes every leaf; members and counts are per account. | `member-departure.md` | done (0.17 #2) | done (`37e15bcc42`) | — |
| 0.7 | Admin Leave as step-down then SelfRemove is accepted. | `member-departure.md` "Behavior" (marmot#502) | done (0.17 #5) | n/a | — |
| 0.8 | Live check with `wn` 0.18+: a linked White Noise pair in a chat Amethyst creates and in one it joins. | — | — | — | coordinator, see "Live test". |

### P1: an Amethyst device links with the account's other devices

Ordered by dependency. Every row is library work unless the Where column says app.

| # | Behaviour | Spec / MDK | lib | Where |
|---|---|---|---|---|
| 1.1 | `marmot.account.device-roster.v1` (`0x800e`): state and update codecs (canonical), validation, apply-a-diff, sorted ops, the never-added / never-removed requirement, one account per device group. | `device-roster-v1.md` (with byte vectors); MDK `traits/src/app_components/device_roster.rs:45-505` | **done**: codec (`b0812eb`); requirement rules in `DeviceRosterRules` via `MarmotGroupPolicy` (never added or dropped after creation, valid roster while required, one credential identity, no `0x800f` requirement anywhere), refusals tested by reason | lib |
| 1.2 | **AppDataUpdate diff semantics for `0x800e`.** Members apply the update as a diff to the parent's roster, not as a replacement. | `device-roster-v1.md` "Update" | **done**: mls-kmp `MlsGroupPolicy.resolveAppDataUpdate` (wt/appdata-update-hook `a859377`, unreleased); `MarmotGroupPolicy` applies the roster diff only while the parent requires `0x800e` | **mls-kmp**: a policy hook `resolveAppDataUpdate(componentId, parentBytes?, updateBytes): ByteArray` (identity by default) called there and wherever GroupContext extensions are recomputed for staging. marmot-kmp then plugs `DeviceRosterV1.applyUpdate`. Without it our device-group commits and MDK's diverge on the GroupContext and the device group forks. |
| 1.3 | `marmot.member.device-tag.v1` (`0x800f`): seal (ChaCha20-Poly1305 under `leaf_tag_key`, aad = leaf signature key), sign (`SignWithLabel "Marmot DeviceTag"`), open and verify against a roster (device, removed slot, unclaimed). | `device-tag-v1.md` (vectors); MDK `traits/src/app_components/device_tag.rs`, `cgka-engine/src/device_tag.rs`, `roster_tag_keys.rs` | **this branch**: `DeviceTagV1` codec, `produce`, `read`, vectors. | lib |
| 1.4 | Produce tags: every KeyPackage and every own LeafNode carries a tag once the device can tag; advertise `0x800f`; never require it. | `device-tag-v1.md` "Producing tags" | **done**: published KeyPackages (rotation manager hook), private KeyPackages, the creator leaf of chats and of the device group, and the new device's first-Commit leaf carry the tag once the device can tag. Not yet: retagging an older untagged chat leaf through a later UpdatePath (a SHOULD) | lib (`CurrentProfileGroupFactory`, `MlsGroupManager`) |
| 1.5 | Device pairing (kinds 452-456): strict JSON messages, commitment, SAS (seven emoji, Matrix table), MACs, the two state machines (first answer wins, one decision, confirm order, competing requests, 10 answers/hour, 600 s expiries, cancel semantics). Transport-neutral; secrets in memory only. | `device-pairing.md` (two vectors); MDK `crates/marmot-pairing` (all of it), `testdata/pairing-v1.json` | **this branch**: messages, derivations, emoji table, both sessions, spec + MDK vectors. | lib |
| 1.6 | Pairing over Nostr: rumor from the account to itself, NIP-59 gift wrap to own inbox relays; drop own Confirm echoes. | `transports/nostr.md` "Pairing delivery"; MDK `transport-nostr-adapter` `pairing` | **this branch**: `PairingDelivery.wrap/unwrap` | lib done; app: which relays (own 10050), subscribe to own wraps; today Amethyst drops 452-456 in `MarmotDevicePairing`: route them to `PairingDelivery.unwrap` instead |
| 1.7 | Device-group trust store: the trusted group id (set on create or on joining the link's Welcome only), the pending link record (session, `KeyPackageRef`, group id, sender signature key, wait end), reserved group id and KeyPackage, 600 s wait. Explicit local reset. | `device-group.md` "Trust", "Joining", "Explicit local reset" | **done** (lib): `DeviceGroupTrust` v1 (now also unlinked flag, linked ref, removal decisions, heartbeat times, removed slots, first-check slots, own rejections), stores, `DeviceGroupLinkJoinPolicy`; `resetLocalCopy` (explicit local reset) | lib (interface + in-memory), app (persisted, encrypted store). **New persisted format.** |
| 1.8 | Create the device group on approve (founding Add of exactly the confirmed KeyPackage, roster with both entries, account as sole admin, `0x800d` + `0x800e` required); or one Commit adding the confirmed KeyPackage and its `set_device`. Link made on the new device's first Commit; failed after 3600 s and undone with `remove_device`. | "Creating the device group", "Approving", "A link that is not taken up" | **done** (lib, in-process): create/approve/first Commit, link made; `checkLinkDeadlines` fails a link 3600 s after `linked_at` and undoes it (leaf + `remove_device`); the new device tells a failed link from an unlink | lib (`MarmotDeviceGroupManager`) |
| 1.9 | New device: join only the link's Welcome (group, signer leaf key, KeyPackage, `0x800e`), first Commit sets `tag_signature_key` and tags its leaf. | "Joining", "Matching leaves to devices" | **done** (lib, in-process): `joinLinkWelcome` (link's group id, signer leaf key, KeyPackage, `0x800e`, 600 s wait) and `stageFirstCommit` (tag key + tagged UpdatePath leaf) | lib |
| 1.10 | Slot announcements: announce `announced_key_package` in the roster before every publish; do not publish unannounced. | "Slot announcements" | **done** as API: `announcementNeeded` / `stageAnnouncement`. The app calls them before publishing a KeyPackage; publishing is not gated inside the library yet | lib (`KeyPackageRotationManager` gate) |
| 1.11 | Private KeyPackages: issue (tagged, not last-resort, stock 5→10, cap ≥300), request (459) / hand-off (460) codecs and rules, consume only through a sibling Welcome. | "Private KeyPackages"; MDK `cgka-engine/src/private_key_packages.rs`, `marmot-app/src/client/private_key_packages.rs` | **done**: issue (tagged, not last-resort, stock 5→10, cap 300), 459 answered once per event id, 460 accepted only whole and tagged as the sender's, used refs kept to `not_after`; `PrivateKeyPackageStore` v1 | lib. **New persisted format** (issued and held private KeyPackages with their owners). |
| 1.12 | Sibling Welcome (461) v1/v2/v3: codec, send after the Add is canonical, receive checks (trusted group, `to`, `from` in roster, sender tag, KeyPackage issued to `from`), repair after heartbeat. v3 forwarded `inviter`/`confirmed`. | "Sibling Welcomes" (#512) | **done**: v3 (confirmed copy, no generation: this client keeps none) sent after the Add; received only from a tagged roster device for a KeyPackage issued to it, joining with that bundle. Forwarded `inviter`/`confirmed` are sent from and applied to the pending-invitation record ("Eighth pass"). Repair (resend after heartbeat) not done | lib |
| 1.13 | Adding the new device to chats (approver) and filling a missing chat (gap-fill claim 458: canonical JSON, 600 s, lowest slot wins), creating a chat with siblings' private KeyPackages, never with own published ones. | "Adding the new device to chats", "Filling a missing chat", "Creating a chat" | **done**: `createChat` includes siblings' private KeyPackages (never published own ones: `addMemberInvites` refuses own-account invites in device-group mode), `addNewDeviceToChats` (approver), `fillMissingChats` (claim first, lowest live claimant adds) | lib |
| 1.14 | Heartbeats (457 `{"v":1}`, hourly, tagged leaf only), last activity. | "Heartbeats"; MDK `device_heartbeats.rs` | **done**: `heartbeatDue`/`heartbeatSent`, counted only from a tagged leaf, last activity per roster entry. Inactive marking (30/90 days) not done | lib |
| 1.15 | Post-link chat inventory (477): tokens, pages of 128, revision. Optional. | "Post-link chat inventory" (#511) | **done**: approver `chatInventory`, new device `remainingExpectedChats` | lib; app shows "N chats left" |
| 1.16 | Remove a device (one Commit: remove leaf + `remove_device` + `set_rejected_slot removed`), delete its slot (kind 5), siblings remove its chat leaves (same-account Remove), delete exchanged private KeyPackages; the removed device's unlinked flow. | "Removing a device", "On the removed device" | **done**: `stageRemoveDevice` (leaf + `remove_device` + `removed` record), `removeGoneDevicesFromChats` (same-account Remove), private KeyPackages of gone slots dropped, the removed device marks itself unlinked and discards its copy; `expireRemovedRecords` (30 days). Slot deletion (kind 5) is the app's | lib; app: Devices screen "Remove", "This device was unlinked" notice |
| 1.17 | Sign out through siblings (`leaving`) or on its own. | "Signing out" | **done** through siblings: `stageSignOut` (`leaving`) and `pendingDepartures`. Signing out on its own is the app's existing leave path | lib; app: sign-out path calls it |
| 1.18 | New sign-ins: complete checks of own slots, first-check classification, Link / Not now / This wasn't me (`not_me`), warning; a KeyPackage in our own slot we did not make. | "New sign-ins", "Rejections" | **done** as classification: `recordFirstCheck`, `classifySignIns` (own, linked, rejected, removed incl. after the record expires per MDK 2d509151, already signed in, new), `rejectSignIn` (`not_me`). Reading the account's publications and the warning UI are the app's | lib (classification, store interface), app (prompts, warning). **New persisted format** (sign-in list, answers). |
| 1.19 | Devices screen: list, rename (`rename_id`), the three settings, client/platform. | "Devices", "Labels, clients and platforms" | missing | app (UI, strings), lib (roster edits) |

### P2

| # | Behaviour | Where |
|---|---|---|
| 2.1 | Account sync: small-state updates/broadcast requests (475/476), invitation decisions by admission generation, history deliveries (473, Blossom), backups and the recovery key. White Noise's linked devices use these to agree on accepted/declined invitations and to bring history. Without them a linked Amethyst device asks its user about each invitation itself. | lib + app |
| 2.2 | Inactive devices (30/90 days), moves between device groups, a previously-linked-slot context, compromise warning details. | lib + app |
| 2.3 | `WelcomeResult` "not addressed to this device" (row 0.5). | lib (next major or an `Ignored` reason) |

## Library vs app split

**marmot-kmp** (everything another Marmot client would need to agree with us): the two component codecs and their
receiver rules, the pairing protocol and its Nostr rumors, the device-group app-event codecs and rules, the trust,
link, private-KeyPackage, sign-in and removal state machines, and the **store interfaces** with in-memory versions:
`DeviceGroupTrustStore` (trusted group, pending link, removal decisions, unlinked marker), `PrivateKeyPackageStore`,
`SiblingWelcomeStore` (retained bodies for repair), `SignInStore`, `RosterTagKeyStore` (keys kept 30 days).

**Amethyst**: encrypted-at-rest implementations of those stores, which relays pairing traffic uses, the Devices
screen (link with seven emoji and their descriptions as `commonsUI` strings, rename, settings, remove), the sign-in
prompt and warning, the "unlinked" notice, notification suppression for the device group, `amy devices list|link|remove`
verbs (thin over the library), and keeping the device group out of `marmotGroupList`.

## Persisted formats (API)

**New in this branch, both unreleased (version 1 may still change before the first release):**

- `DeviceGroupTrust` v1 (`features/deviceGroup/DeviceGroupTrust.kt`), Marmot binary profile, in order:
  `uint8 version = 1; opaque own_slot[32]; optional<opaque<V>> trusted_mls_group_id;
  optional<opaque<V>> trusted_nostr_group_id; optional<opaque<V>> tag_signing_seed;
  optional<PendingLinkV1> pending_link; optional<opaque<V>> linked_key_package_ref; uint8 unlinked;
  ApprovalV1 approvals<V>; SlotTime removal_decisions<V>; uint64 last_heartbeat_sent;
  ActivityV1 activity<V>; SlotTime removed_slots<V>; optional<SlotId first_check_slots<V>>;
  SlotTime own_rejections<V>`, with `PendingLinkV1 = session, key_package_event, key_package_ref,
  device_group_id, welcome_sender_key, existing_device_slot (each opaque<V>), uint64 wait_until`,
  `ApprovalV1 = opaque slot[32]; uint64 linked_at; uint8 outcome (0 pending, 1 made, 2 failed);
  opaque leaf_signature_key<V>`, `SlotTime = opaque slot[32]; uint64 time`,
  `ActivityV1 = opaque slot[32]; uint64 linked_at; uint64 last_activity`. Holds the tag signing seed:
  encrypt at rest.
- `PrivateKeyPackages` v1 (`features/deviceGroup/PrivateKeyPackages.kt`): `uint8 version = 1;
  IssuedV1 issued<V>; HeldV1 held<V>; RefV1 used<V>; opaque answered_request_id[32]<V>`, with
  `IssuedV1 = opaque to_slot[32]; opaque ref<V>; uint64 not_before; uint64 not_after; uint64 handed_at;
  opaque bundle<V>` (mls-kmp `KeyPackageBundleCodec`, private keys), `HeldV1 = opaque from_slot[32];
  opaque ref<V>; uint64 not_before; uint64 not_after; opaque key_package_mls_message<V>`,
  `RefV1 = opaque ref<V>; uint64 not_after`. Holds private keys: encrypt at rest.
- `MarmotInvitationState` v1 (`client/MarmotInvitations.kt`): `uint8 version = 1; Entry entries<V>`, entries in
  group-id order, `Entry = opaque nostr_group_id<V>; OptionalBytes32 inviter; OptionalBytes32 welcome_id;
  uint64 received_at; uint8 state (0 pending, 1 accepted); uint8 accepted_on_other_device`. Frozen by
  `MarmotInvitationsTest.version1BytesAreFrozen`. Names who invited the account where: encrypt at rest.
- Kept in memory only, by design or for now: the founding device's material between its Confirm and
  the founding Add (a restart abandons that link), live gap-fill claims (the spec allows forgetting
  them), and the post-link inventory pages (a lost inventory only hides progress).


Nothing in this branch changes a store's bytes: the new code is codecs and in-memory state machines. The pairing
sessions keep their secrets in memory only, as the spec requires. These will be new persisted formats when they land,
and each needs a versioned encoding from the start: the pending link record (1.7), trusted-group id and removal
decisions (1.7, 1.16), issued/held private KeyPackages (1.11), retained sibling Welcome bodies (1.12), sign-in list and
answers (1.18), kept tag keys (1.3 cleanup). The `0x800e` roster and `0x800f` tag bytes are group state, frozen by the
spec vectors imported here.

## Library dependencies

- **mls-kmp** (blocks 1.8 onward): AppDataUpdate diff resolution hook (1.2). Probably also an accessor for a leaf's
  `leaf_node_source` (sibling Welcome repair checks `update`/`commit` vs `key_package`) — check before asking.
- **quartz**: none found. NIP-59 self-addressed gift wraps, kind 5 `a`-tag deletions and NIP-44 v2 extended length are
  already there (the 0.17 review relied on them).

## Live test (for the coordinator once Amethyst is wired)

With `wn`/`wnd` at `bf4778a3` (`cli/tests/marmot/state/mdk/target/release`) against `amy serve`:

1. P0, today: `wnd` twice with one nsec (A1, A2); `wn devices link` on A2, compare the seven emoji on A1, link. B is
   `amy`. `amy group create` with A's npub: both A1 and A2 get Welcomes (B invites every slot). A1 and A2 read B's
   message; B reads both. A2 sends; B sees one member A, not two. `amy group remove A`: one Commit removes both
   leaves; both A devices leave the chat. Repeat with A1 creating the chat and inviting B: A2 is added by A1's
   same-account Add after B joined; B must accept that Commit (non-admin, `0x800d`) and keep decrypting.
2. P0: grep `amy`'s stored messages for kinds 457-477: none.
3. P1, once wired: `amy devices link` as the new device against A1, then as the approving device for a fresh `wnd`.

## Done on this branch (`wt/device-groups`)

| Commit | What |
|---|---|
| `49a2c9d` | This plan. |
| `aa73032` | P0 0.4: device-group kinds ignored in chats, never sent to one. |
| `b0812eb` | 1.1: `DeviceRosterV1` codec, validation, diff apply; spec vectors + MDK invariant tests. |
| `3e582c1` | 1.3: `DeviceTagV1` produce/open/read; spec vector byte-exact. |
| `5bea577` | 1.5: pairing messages, derivations, emoji table, both state machines; MDK `pairing-v1.json` through both. |
| `a817aa7` | Codecs of 457, 458, 459, 460, 461 v1-v3, 477 (token vector). |
| `8709ffe` | 1.6 (library half): pairing over NIP-59 self-addressed gift wraps. |

Nothing here is wired into `MarmotManager` yet, and no KeyPackage advertises `0x800e`/`0x800f`, so
behaviour towards White Noise is unchanged except row 0.4.

## Second pass (on top of the table above)

| Repo | Commit | What |
|---|---|---|
| mls-kmp `wt/appdata-update-hook` | `a859377` | `MlsGroupPolicy.resolveAppDataUpdate` (identity default), applied for local, inbound and external commits; ABI dump; guide row. |
| marmot-kmp | `26b415c` | Roster diff and requirement rules in the policy; `DeviceGroupTrust` + store; `DeviceGroupLinkJoinPolicy`; `MarmotDeviceGroupManager`; `DeviceGroupLinkTest` (pairing over gift wraps, founding Add, link Welcome, first Commit, roster bytes equal on both devices, tags read on both). |

**The switch:** `MarmotManager(…, deviceGroupConfig = MarmotDeviceGroupConfig(trustStore,
privateKeyPackageStore, relays))`. Null, the default, keeps device groups off: `supportedComponents`
unchanged, every device-group app event ignored. Set, `MarmotManager.deviceGroups` runs everything above
and every KeyPackage and leaf advertises `0x800e`/`0x800f` (tagged once the device can tag).

(Earlier note:) The flag: `0x800e`/`0x800f` are OFF by default. `SUPPORTED_COMPONENTS` (what KeyPackages and leaves
advertise unless told otherwise) is unchanged; only callers that pass
`DEVICE_GROUP_SUPPORTED_COMPONENTS` advertise them, and nothing in the library or Amethyst does yet.

## Next library steps, in order

1. mls-kmp hook for AppDataUpdate resolution (1.2), released.
2. `MarmotGroupPolicy`: the `0x800e` requirement rules (never added or removed after creation, one
   credential identity, roster valid after every Commit, no `remove`), and the explicit "no group
   requires `0x800f`" rule. Only then advertise `0x800e`/`0x800f` and tag KeyPackages/leaves (1.4).
3. `DeviceGroupTrustStore` + `MarmotDeviceGroupManager`: create/approve/join (1.7-1.9) with an
   in-process end-to-end test: pairing over `PairingDelivery`, the founding Add, the new device's
   tagging first Commit, link made. MDK's `cgka-engine/tests/account_devices/link_device.rs` and
   `device_group_welcome.rs` are the cases to port.
4. Slot announcements (1.10), private KeyPackages + sibling Welcomes (1.11-1.12), gap filling and
   chat creation with siblings (1.13), heartbeats (1.14), removal and sign-out (1.16-1.17), sign-ins
   (1.18).

## Fourth pass: closing the library gaps

| Gap | Now | Where |
|---|---|---|
| Device-group Commits outside the publish gate and convergence | **done**. Every device-group Commit is published by `MarmotManager.commitAndPublish` (publish-before-apply, obligations) and inbound ones go through `MarmotManager.ingest` like any group's, so a fork settles by the same branch selection. MDK does the same: the device group runs through the one CGKA engine and is only hidden from the host (`marmot-app/src/client/device_group.rs` `host_may_see_group` ~L197), and a roster update is `privileged` because it is admin-required (`cgka-engine/src/commit_class.rs` `priority` ~L61-70, `convergence.rs` `tip_priority_str` ~L149), which `MarmotCommitClass` already scores. The device group is tracked, subscribed and gated like a chat (`MarmotManager.adoptCreatedDeviceGroup`/`adoptJoinedDeviceGroup`); its founding Add uses the empty-obligation exception; the new device's Welcome goes as a kind 444 to the account itself and `ingest` routes a Welcome naming the link's KeyPackage to `joinLinkWelcome`. `deviceGroups.refresh()` runs after every ingested group event. Test: `aForkedDeviceGroupSettlesOnOneBranchOnBothDevices`. | lib |
| App events from older epochs | **done**: sender claims are recorded per epoch (last 16) and an app event of an older epoch whose secrets the device still holds reads its sender from them; heartbeats stay current-epoch only, as the spec says. Duplicates are dropped by `processGroupEvent` as for chats. Claims persist since the timing pass (`DeviceGroupEpochClaims`, below). Test: `anOlderEpochsDeviceGroupMessageStillReadsItsSender`. | lib |
| Account sync (473/475/476) | **done for small state**: `InvitationGeneration` (spec vector), the 475/476 codecs, merge rules for `read`/`pin`/`mute`/`archive`/`invite`, `AccountSyncStore` v1. Generations are recorded at every join and founding (post-founding context), inherited through version-2 sibling Welcomes, never derived from a sibling Add; a founder holds an implicit accept. `recordLeave` records a decline before the user's Leave; a winning decline for a copy's generation makes its siblings leave and holds automatic sibling Adds. Broadcast on start (with a request), daily, and once an hour in answer. **Not done**: resending items of a withdrawn update (MAY send everything again; a daily broadcast covers it), history (473: keys, bundles, deliveries via Blossom) and backups (recovery key, archives, pointer). Accepts are now user decisions on a pending invitation ("Eighth pass"). Tests: `AccountSyncTest`, `aDeclineOnOneDeviceTakesTheOtherOutOfThatInvitation`, `settingsAndReadPositionsReachTheSiblingAndARequestGetsABroadcast`. | lib; app owns read/pin/mute/archive values |
| Sibling Welcome repair | **done**: sent bodies retained to the private KeyPackage's `not_after` (`PrivateKeyPackages.repairs`), resent in a fresh carrier once the target's last activity is 600 s past the carrier, unless the chat tree shows its leaf past `key_package`. Since the timing pass the time is when a relay accepted the carrier (below). Test: `aLostSiblingWelcomeIsSentAgainAfterTheTargetRuns`. | lib |
| Inactive marking | **done**: the spec's "caught up" clocks since the timing pass (below). | lib |
| Re-tagging old leaves | **done**: `retagOwnLeaves` self-updates each chat whose own leaf reads untagged; the app spreads the calls out. Test: `oldLeavesAreRetaggedAndQuietSiblingsGoInactiveThenOut`. | lib |
| Moves between device groups | **not done (big)**: a second pending link while trusting a group, Made with its atomic trust switch, carrying `not_me`/`removed` records, `moved` status and the old siblings' cleanup, old-group work isolation. Until then a device that trusts a group refuses to pair as a new device; the user resets (`resetLocalCopy`) and links fresh. | lib |

**Persisted formats added this pass (unreleased, version 1):**
- `AccountSyncState` v1 (`features/accountSync/AccountSync.kt`): `uint8 version = 1; opaque
  item_json<V> items<V>; Generation generations<V>; uint64 last_broadcast; uint64
  last_request_answered`, `Generation = opaque mls_group_id<V>; opaque generation[32]`; each item is its
  canonical 475 item object as UTF-8 JSON.
- `PrivateKeyPackages` v1 gains `RepairV1 repairs<V>`, `RepairV1 = opaque to_slot[32]; opaque
  chat_nostr_id<V>; opaque ref<V>; uint64 not_after; uint64 published_at; opaque content<V>`.

## Ready for default-on?

Not yet, but close. What is left is bounded and listed above: moves, history deliveries and backups,
and the withdrawn-update resend (the inactivity clocks and per-epoch claims are done, timing pass). None of
it is needed for interop with White Noise's linking, chats, sibling adds and invitation decisions, so
the switch can go on for real users once Amethyst wires the checklist in the report and a live test
with `wn` passes; a default-on release should wait for history deliveries (a newly linked device
otherwise shows chats without their history) and moves.

## Third pass: what flipping the switch still needs

Library, before an app turns `deviceGroupConfig` on for users:

- Device-group Commits go through `MarmotDeviceGroupManager`'s staging, not `MarmotManager`'s
  publish gate and convergence engine: inbound device-group Commits must be routed to
  `deviceGroups.processCommit` (today `MarmotManager.ingest` treats them like any group's), and a fork
  of the device group is not resolved by convergence yet.
- Device-group app events are accepted only from the epoch the receiver holds (the spec reads the
  sender's tag in the epoch the message was sent in); older ones are dropped.
- Sibling Welcome repair (resend after a heartbeat), inactive marking (30/90 days), moves between
  device groups, account sync (475/476/473: invitation decisions, history) and retagging old untagged
  chat leaves are not done. Without account sync a linked device answers invitations on its own.
- Publishing a KeyPackage is not gated on its announcement inside the library: the app must call
  `announcementNeeded`/`stageAnnouncement` first.

So the library is ready for an opt-in, test-account rollout behind the switch, not for a default-on
release.

## Fifth pass: rebase onto the stream retirement, MDK 0.19.0, and the first live link (2026-11-22)

Rebased onto `753239d` (agent text stream retired). The device group is built through
`MarmotGroupState.buildDictionary`, which refuses `0x8006`, so it never includes it; the
leaf-component `createGroup` overload lost its unused `agentTextStream` input. Ingest checks the
trusted device group first, then the retired kind 1200, then device-group kinds elsewhere.

MDK `bf4778a3`..0.19.0 (`3fce9546`), device-group changes:

| MDK | What | Here |
|---|---|---|
| `0b223879` (mdk#3594) | A withdrawn device-group commit owes the small state again | **ported**: `onDeviceGroupRewound`, called when convergence rewinds the trusted device group, queues every item on `drainOutbox` |
| `2346c6a8` | One check decides whether maintenance runs (unlinked, sign-out held, frozen) | scheduling, no wire change: the app's tick skips the passes once `trust().unlinked` |
| `ff5320a8`, `f170e0cc` | Stream retirement | already `753239d` |
| `470d4b4d`, `0e22bcd5` | Due times; sender-side Welcome audit rows | before `bf4778a3`; scheduling and local audit only, skipped |
| `46d29b19`, `1ad676ac` | Tagged local sends, draft attachments | not device groups |

Spec #511/#512 were already in (rows 1.12, 1.15).

**Interop fix found live against `wn devices link`:** MDK takes a link as made only when the new
device's first Commit sets `tag_signature_key` to the signature key of the leaf the link added
(`marmot-app` `device_pairing/live.rs` `link_verdict`), and finds a device's pre-link leaves by that
key. The spec only says "each device makes its own tag signature key pair". With a fresh pair the
White Noise approver kept the link `linking` and never added the Amethyst device to its chats. The
new device now uses the confirmed KeyPackage's leaf key as its tag key (`linkTagSeed`). Our own
approver still accepts any key, as the spec allows.

## Sixth pass: own roster fields, renames, relay moves and history deliveries (2026-11-23)

| Gap | Now |
|---|---|
| 1.19 labels, clients, platforms | **done**: `MarmotDeviceGroupConfig.client`/`platform` go in this device's founding entry, its first Commit, its slot announcements and `stageOwnEntryRefresh` (only its own entry); `approve(…, ownLabel)` names the founding entry; `stageRename(slot, label)` writes the label and a fresh `rename_id`, every other field kept. Not done: the user-edit recovery (kept written/replaced `rename_id`s re-applied after a lost fork); a rename that loses a fork is lost and the user renames again. |
| The device group's relays | **done**: `relayProvider` is read when the group is founded (an app whose lists load late no longer founds it on its defaults); `stageRelays` moves the routing of an existing one, `nostr_group_id` kept. |
| History deliveries (473) | **done, inline**: history keys derived from the tag signing seed (labelled HKDF, then HPKE `DeriveKeyPair`; no store layout change), written in the founding entry, the first Commit and own-entry updates. A same-account Add whose publication succeeded owes the chat's history; `historyDeliveries(now)` seals each bundle (ChaCha20-Poly1305, zero nonce) to the sibling's key, at most 8 inline bundles, newest kept. Receiving checks the exact encoding, `to`, `from` = the sending tag, opens `sealed`, checks the hash, imports events it does not hold (`persistDecryptedMessage`) and reports them (`drainImportedHistory`); a delivery for a chat not held yet is kept until its sibling Welcome joins. Blossom: received through an app's `historyBlobFetcher`; never sent. Not done: attachment keys and moderation grants (both optional, not sent), owed histories and kept deliveries across a restart (memory only), re-owing a withdrawn delivery. Tests: `DeviceGroupHistoryTest`. |

## Seventh pass: the gaps after the sixth (2026-11-23)

| Gap | Now |
|---|---|
| A rename that loses a fork | **done**: `stageRename` keeps the edit (`DeviceGroupWork.KeptEdit`: the label, the `rename_id`s it wrote and the ones it replaced, from before its Commit goes out); `stageEditRecovery` reads its standing while the device group is `Stable` (`MarmotManager.lifecycle`) and makes it again with a fresh `rename_id` when the roster holds a replaced id, keeps it when it holds a written one, and drops it when another edit stands or the device left. Label-only: this client makes no settings edits, so recovery never invents settings. A rename to the label the roster already shows cancels a lost edit. Tests: `aRenameWhoseCommitWasLostIsMadeAgain`, `aRenameThatLosesARealForkComesBack`. |
| Owed histories and kept deliveries across a restart | **done**: `DeviceGroupWork` v1 (below) in a new `DeviceGroupWorkStore` (`MarmotDeviceGroupConfig.workStore`, in memory by default): owed histories, deliveries waiting for their chat or blob (their exact 473 content and the bundle key and hash they opened to; a fetched blob is fetched again), kept edits, imported attachment keys. Test: `owedHistoriesAndKeptDeliveriesSurviveARestart`, frozen bytes in `theWorkRecordRoundTripsAndKeepsItsLayout`. |
| History through Blossom | **done**: `historyBlobUploader` (the app's BUD-02 upload to its own servers, the account's kind 10063 in Amethyst). A history that fits `MAX_HISTORY_BUNDLES` inline bundles goes inline; a longer one goes as up to 8 bundles of up to 8 MiB through Blossom, each delivery naming the servers that took its blob; an upload that fails leaves the history owed. `HistoryBundles.split` now sizes bundles incrementally (it re-encoded the whole bundle per event, quadratic at 8 MiB). Receiving was already in (`historyBlobFetcher`). Test: `aLongHistoryGoesThroughBlossomAndImports`. |
| The app hears of imported history before it is stored | **done** (2026-11-24): `beforeHistoryImport(nostrGroupId, events)` runs with a bundle's fresh events before any of them is stored, so an app writes down durably that they are read (Amethyst: no notification, sound or badge for old messages) before a process death could restore them as unread. A throw refuses the bundle: nothing stored or drained, the delivery kept (with its ciphertext) for the next `importKeptHistory` pass until it expires. Tests: `theImportHookSeesTheFreshEventsBeforeTheStoreHoldsAnyOfThem`, `aThrowingImportHookLeavesTheStoreUntouchedAndTheDeliveryKept`. |
| Attachment keys and moderation grants | **done**, as `account-sync.md` "History bundles" defines them. Sending: each event's `grant` is the verdict this device recorded for a 1985 or 4891 (`MarmotManager.moderationVerdict`), and `keys` hold the `file_key` of each `encrypted-media-v2` reference, derived from the media secret of the event's epoch (`EncryptedMediaV2.fileKeyOf`) or an imported key it holds. Receiving: a key naming none of the event's references is dropped alone; kept keys go in `DeviceGroupWork` and `MarmotManager.mediaCipherForMessage` opens a file with one (`EncryptedMediaV2Cipher.withFileKey`) when the epoch's secret is not held; a `grant` becomes the event's recorded verdict before it is stored (`recordImportedModerationVerdict`; a verdict already held wins). Test: `historyCarriesAttachmentKeysAndModerationGrants`. |
| Moves between device groups | **done**, as `device-group.md` "Moving between device groups" defines them. A linked device pairs again as the new device; `joinLinkWelcome` records the destination (`DeviceGroupTrust.move`: its ids, the destination tag seed, the link's ref) without changing trust; `stageFirstCommit` targets the destination; once the roster there lists this device with its tag key and the destination is `Stable`, `refresh` makes the move in one trust write: destination ids and seed, the old roster's rejected slots to carry, the group left (`movedFrom`); owed histories and kept edits of the old group are dropped (old-group work). `stageMoveFollowUp` then imports the carried `not_me`/`removed` records the destination neither lists as a device nor rejects, and commits the old entry as `moved` in the old group (every other field kept), discarding the old copy once `moved` stands or that branch no longer includes it. An old sibling's `stageMovedCleanup` removes a `moved` device's leaf and entry in one Commit, with no rejection, no chat removal and no slot deletion. Removed from the destination before Made: the move failed and the original trust stays. While moving, the device answers no pairing Request and `approve` refuses. `isOwnDeviceGroup` hides the destination, the group left and any group carrying a roster. Not done: the old-sibling "guidance" hints and the suppression of Link/This wasn't me questions about old siblings (UI hints, no protocol effect). Tests: `aDeviceMovesToAnotherDeviceGroup`, `aMoveTheDestinationUndoesLeavesTheOriginalTrust`. |

**Persisted formats added or changed this pass:**

- `DeviceGroupTrust` **version 2**: version 1's fields, then `optional<MoveV1> move; optional<MovedFromV1>
  moved_from; CarriedV1 carried<V>`, with `MoveV1 = opaque group_id<V>; opaque nostr_group_id<V>; opaque
  tag_signing_seed<V>; opaque linked_key_package_ref<V>`, `MovedFromV1 = opaque group_id<V>; opaque
  nostr_group_id<V>`, `CarriedV1 = opaque slot[32]; uint8 reason; uint64 rejected_at; optional<opaque<V>>
  tag_signature_key`. A record with no move fields is still written as version 1, so a library that reads
  only version 1 keeps reading it; version 1 still decodes.
- `DeviceGroupWork` version 1 (`features/deviceGroup/DeviceGroupWork.kt`): `uint8 version = 1; OwedV1 owed<V>;
  KeptV1 kept<V>; EditV1 edits<V>; KeyV1 keys<V>`, with `OwedV1 = opaque chat<V>; opaque slot[32]; uint64
  owed_at`, `KeptV1 = opaque content<V>; opaque key[32]; opaque ciphertext_sha256[32]; uint64 read_at`,
  `EditV1 = opaque slot[32]; opaque label<V>; optional<uint32> settings; opaque written<V>; opaque
  replaced<V>` (runs of 16-byte `rename_id`s), `KeyV1 = opaque chat<V>; opaque ciphertext_sha256[32]; opaque
  file_key[32]`. Holds bundle and attachment keys: encrypt at rest.

## Timing pass: caught-up clocks, persisted claims, acceptance-timed repair, MDK 0.24.0 jitter (2026-12-30)

Closes the three timing simplifications left by the fourth pass, against `device-group.md` and MDK 0.24.0
(`17ed8861`), and adopts the device-group jitter of MDK #4459 (`4a9236c0`).

| Gap | Now |
|---|---|
| Inactivity clocks | **done**, as "Marking and removing inactive devices" and MDK `device_inactivity.rs` keep them. `stageInactivity(now, fetched)`: the front end says whether it fetched every event of the device group its relays hold (Amethyst: a connected relay answered the device group's subscription with EOSE since it last connected); the library adds that the group is `Stable`. Only caught-up passes count: a gap of more than 24 h between two, or a clock that went back, restarts every sibling's clock at the second. A sibling's clock also restarts when this device first finds its entry (per slot and `linked_at`), when it reads a heartbeat that moves the sibling's last activity later (at the read, not the heartbeat's time), and when it sees the sibling clear its own mark; it runs from the latest of those, last activity and the last restart. Mark at 30 days (not `leaving`/`moved`, not a slot whose removal this device decided), remove at 90 while still `inactive` with "keep while inactive" off (no decision kept), clear its own mark once it sent a heartbeat no earlier than the last restart. A mark is noted as seen when staged, so a mark a fork drops reads as a clear and postpones the next (MDK does the same). `stageInactivity(now)` is `fetched = true`. Not done: MDK's "parked remainder" restart (history the retention floor overtook unproved): this client has no coverage ledger, so it cannot tell, and a device that gives up fetching never says so. Tests: `DeviceGroupTimingTest` (`aGapOfMoreThanADayBetweenCaughtUpPassesRestartsEveryClock`, `passesThatAreNotCaughtUpCountNothingAndAClockThatWentBackRestarts`, `aHeartbeatRestartsItsSendersClockWhenItIsRead`, `aDeviceClearsItsOwnMarkOnceItHasSentAHeartbeatSinceItsClocksRestarted`, …); `oldLeavesAreRetaggedAndQuietSiblingsGoInactiveThenOut` now runs daily passes. |
| Per-epoch sender claims | **persisted** in a new `DeviceGroupEpochClaimsStore` (`MarmotDeviceGroupConfig.epochClaimsStore`, in memory by default; Amethyst writes the blob `device_group_epoch_claims`, encrypted like the others). Saved when an epoch's claims are new, loaded at `start` for the trusted group only, cleared on a move, reset or removal. A separate small record, not `DeviceGroupWork`, which can hold 8 MiB of kept deliveries and would be rewritten every epoch. Test: `anOlderEpochsMessageStillReadsItsSenderAfterARestart` (failed before: 0 of 10 hand-offs read). |
| Sibling Welcome repair timing | **done**: `Repair.published_at` is when a relay last accepted a carrier, reported by the front end through `onDeviceGroupEventPublished(eventId, accepted, at)` (Amethyst's `publishAll` reports every device-group publish). A new Welcome records 0; a carrier no relay accepted records nothing, so a Welcome with 0 is still owed and goes again at once; no new carrier while an earlier one has no outcome (in memory; one with none after `CARRIER_OUTCOME_SECS`, 1 h, ended unaccepted, which also covers a restart). Tests: `aRepairIsTimedFromWhenARelayAcceptedTheCarrier`, `aCarrierNoRelayAcceptedLeavesTheInitialDeliveryOwed`. |
| Heartbeats | **done**: 61 to 75 min apart (an hour plus 1-15 min jitter sampled per heartbeat sent, in memory as MDK does); due at once when the clock went back. Tracked per device group: `lastHeartbeatGroup` names the group the last one went to, so after a move the destination gets one at once ("has sent none there"); `heartbeatSent(heartbeat, at)` counts it only for the group it went to (the old `heartbeatSent(at)` counts it for the group trusted now). Tests: `heartbeatsGoOutSixtyOneToSeventyFiveMinutesApart`, `aHeartbeatSentInAnotherDeviceGroupIsNoneSentHere`. MDK's `APPROVER_ACTIVE_SECS` (150 min) has no counterpart here: this client does not hold gap fills for an active approver. |
| Linked-device chat Adds | **done**: `pacedAddNewDeviceToChats` makes at most one Add per call, then a 2-10 s cooldown (`nextLinkedChatAddAt`), and a chat whose Add threw waits 60 s while the others go on. Amethyst's tick uses it and its timer comes back at the cooldown (`MarmotDevices.nextTickDelayMs`). `addNewDeviceToChats` (all at once) stays. Test: `aNewDeviceIsAddedToOneChatPerPassWithACooldown`. |
| Sign-in monitoring | **app**: Amethyst's first check waits 5-45 s after start, then every 15 min plus 0-2 min (MDK checks every 6 h plus 0-30 min, with live-KeyPackage nudges this client does not have, so the shorter period stays). |
| Post-Welcome KeyPackage replacement | **app**: Amethyst replaces a KeyPackage a Welcome consumed 5-25 s after the join (`publishMarmotKeyPackagesAfterWelcome`), joins inside the window sharing one; in memory, as MDK keeps it. |

Other MDK #4459 jitter is outside device groups (push announces and repairs, ReInit offers, recovery
retries, SelfRemove auto-commits) and not taken here.

**Persisted formats added or changed this pass:**

- `DeviceGroupTrust` **version 3**: version 2's fields (the move block always present), then `ClockV3
  sibling_clocks<V>; optional<InactivityClockV3> inactivity_clock; optional<opaque<V>> last_heartbeat_group`,
  `ClockV3 = opaque slot[32]; uint64 linked_at; uint64 first_seen_at; uint64 clock_from (0 = none); uint8
  marked_inactive`, `InactivityClockV3 = uint64 caught_up_at; uint64 restarted_at`. Written only when one of
  those is set, else as version 2 or 1 as before; versions 1 and 2 still decode (no clocks: the first
  caught-up pass starts them, as MDK's migration does). The caught-up time is written at most every 10
  minutes when nothing else changed. Frozen in `theTrustRecordsClocksKeepTheirLayout`.
- `DeviceGroupEpochClaims` version 1 (`features/deviceGroup/DeviceGroupEpochClaims.kt`): `uint8 version = 1;
  opaque nostr_group_id<V>; EpochV1 epochs<V>`, `EpochV1 = uint64 epoch; ClaimV1 claims<V>`, `ClaimV1 = uint32
  leaf_index; opaque slot[32]`. Frozen in `theEpochClaimsRecordKeepsItsLayout`.
- `PrivateKeyPackages` v1: layout unchanged; `RepairV1.published_at` now means the latest relay acceptance
  of a carrier, 0 for none. Records written before hold the first carrier's build time and read as an
  acceptance then, which repairs as the old code did; a reader of the old meaning takes 0 as "long ago",
  which only repairs sooner.

## Eighth pass: pending invitations (2026-12-30)

Before this, Amethyst joined every Welcome and showed the chat as an ordinary one; the account-sync `invite` items
were merged and a decline made siblings leave, but an accept had no user action behind it and v3 forwarded fields were
read and dropped. Now the chat is still joined natively on arrival (spec: "a pending invitation means a client-local
request for confirmation of an already natively joined copy"), and the user is asked about it, as in White Noise.

- **Model** (`client/MarmotInvitations.kt`): `MarmotInvitation` (group, inviter, Welcome id, received at, `PENDING` or
  `ACCEPTED`, `acceptedOnOtherDevice`), `MarmotInvitationState` v1 codec, `MarmotInvitationStore` (one blob) with
  `InMemoryMarmotInvitationStore`, and an internal book that reads the store once and never overwrites it before a good
  read. A chat with no record is confirmed: founded here, joined before this record existed, or from a Welcome this
  account wrote itself.
- **MarmotManager**: `invitationStore`, `invitationHeldPending` (local policy, e.g. a blocked inviter, keeps a copy
  asking; it never filters replication), `invitations: StateFlow`, `restoreInvitations` (also run by `restoreAll`),
  `invitation`, `pendingInvitations`, `acceptInvitation(now)` (returns the device-group updates to publish),
  `acknowledgeInvitation`. Declining is leaving: `recordLeave` then `leave`, unchanged. `forgetGroup` drops the record,
  `resetAllState` clears them.
- **Who invited**: the identity of the leaf that signed the Welcome's GroupInfo, captured by a delegating
  `MlsGroupPolicy` in `MlsGroupManager.processWelcome(onWelcomeAuthor)` and carried as `WelcomeResult.Joined.welcomeAuthor`
  (a kind 442 rumor's author is ephemeral, so the rumor pubkey is no answer there).
- **Admission** (`noteInvitation`): pending unless the copy's generation already holds the account's accept, or (copy
  with no generation) a sibling forwarded `confirmed`; local policy overrides both. A held decline has already taken
  the copy out, so it gets no record. `acceptedOnOtherDevice` only when there is an inviter: a chat the account founded
  on a sibling is no invitation to tell about.
- **Decisions**: `MarmotDeviceGroupManager.recordAccept` takes one version above the held one (none for a copy with no
  generation or an accept already held). A winning accept from a sibling (`onSmallStateUpdate`, and the start-up
  reconcile) resolves only a pending copy of exactly that generation.
- **Sibling Adds** (`siblingWelcomes`): forward the copy's `inviter`, and `confirmed` only for a copy with no generation
  that is not pending; a confirmed copy with a generation but no decision takes the founder's implicit accept first; the
  held decision goes out in an update ahead of the Welcomes, so a sibling installs settled instead of asking. (The
  spec's stronger rule, wait until the last broadcast was made for that sibling, is approximated by that ordering.)
- **Receiving forwarded fields** (`onSiblingWelcome`): the inviter is kept only when it is a valid x-only key of
  another account (`AccountIdentityProofV3.isValidAccountKey`).
- **Accounts without device groups** are gated too: White Noise (MDK `pending_confirmation`) asks for every Welcome on
  every account, and the spec's pending state is client-local, not a device-group feature. Their accepts are recorded
  against the copy's generation anyway and go out with the first broadcast once a device group is trusted.
- **Not done**: the library does not refuse sends to a pending chat (the apps replace the composer; MDK refuses in its
  capability layer); notifications and unread counts are the app's; no MDK cross-vector for the stored record (it is
  local state).
- Tests: `MarmotInvitationsTest` (frozen v1 bytes, round trip, a failed read never overwritten),
  `DeviceGroupChatsTest.anInviteWaitsForTheUserAndAnAcceptOnOneDeviceSettlesTheOther`,
  `aSiblingAddForwardsTheInviterAndTheDecision`, `withoutADeviceGroupAnInviteStillAsksAndAFoundedChatDoesNot`, and
  assertions added to the decline and founded-chat tests.

## Membership pass: chat membership against MDK 0.24.0 (2026-12-30)

Closes the chat-membership differences found against MDK 0.24.0 and White Noise (`linked_device_chats.rs`,
`sibling_chat_gaps.rs`, `private_key_packages.rs`, cgka-engine `private_key_packages.rs`,
`account_devices_activation.rs`). Tests: `DeviceGroupMembershipTest`, `DeviceGroupMembershipRecordTest`,
`DeviceGroupMessagesTest.aVersion4SiblingWelcomeIsMdksBytes`.

| Gap | Now |
|---|---|
| Already holds the sibling | **done**: a chat holds a sibling when an own-account leaf's tag reads as its slot, or its signature key is the roster entry's `tag_signature_key` or that of a private KeyPackage held from it (MDK `stock_signature_keys`). `addSiblingToChat`, gap filling, post-link Adds and the inventory all ask `leavesOfDevice`. Not covered by its own test: this client's chat leaves never share the tag key, so the case needs an MDK-made leaf. |
| Inventory `link` | **done**: the inventory names the KeyPackageRef the pairing confirmed (kept in the membership record at `approve`), not the entry's latest announcement. `inventoriesDue(now)` builds the pages, a new revision when the chats change, the same one again after 1 h, doubling to 24 h, durable across restarts. Amethyst's memory-only `inventorySent` goes. |
| Sibling Welcome v4 | **done**: parse and send `SiblingWelcomeV4`, byte for byte MDK's (version 4, the v3 fields with "nothing forwarded" allowed, then `RatchetTreeReferenceV1`). A founding Add whose tree went by reference sends each sibling a v4 with only its own Welcome secrets (`WelcomeInspection.splitPerRecipient`); joining fetches the tree through `MarmotManager.joinSiblingWelcome(welcome, bundle, ratchetTree)`. A repair past `available_until` is not resent. Private KeyPackages now advertise the tree-reference marker when this client fetches trees. |
| Private KeyPackage requests | **done**: `keyPackageRequestsDue(now)` asks each linked sibling per tracked suite when no usable stock is held (or fewer than the chats waiting on it), at most hourly per (sibling, suite) (`RETRY_SECS`, persisted); gap filling and post-link Adds that lack stock register their chat as waiting. The issuer counts only what it handed over since the sibling's latest answered request, and nothing minted before a capability change. Amethyst's unconditional request after a sibling Add goes. |
| Post-link Add pacing | **done**, on top of the timing pass's `pacedAddNewDeviceToChats`: only by the approver (`linked_by`), for 7 days after the link was made, chats in the order the front end passes (its chat list), never into a chat with this device's own Commit queued or settling, and never where another linked device holds a live gap-fill claim. In gap filling, other siblings defer to the approver while it is active (150 min) and the link is under 7 days; a never-used Add leaf whose KeyPackage expired is retired once its sibling has been active for an hour after (mdk#3042), one Add or removal a pass. |
| Sibling's own SelfRemove | **done**: an own-account leaf that left a chat by its own SelfRemove is recorded per (chat, slot); no automatic Add brings that sibling back until it is in the chat again. |
| Link checks before answering | **done**: `linkRefusal(suite, keyPackage, slot)` also refuses (`cannot_link`) a full roster, this device's own slot, a slot already listed, one rejected `not_me`/`removed` in the roster or this device's records, and a KeyPackage that fails the device group's requirements. |
| Retag spread | **done**: `retagOwnLeaves(now)` gives each chat needing a retag its own random 0-15 min due time and retags one a call. |
| `0x800d` activation | **done**: `accountDevicesActivationsDue(now)` turns the requirement on in a chat this device administers and could, after a random 0-15 min, one a call (memory only, as MDK). No banner. |
| Sibling Welcome into a chat still held | **done**: held in the membership record and joined once this device's copy is gone; dropped when its KeyPackage is used or expires or its sender leaves the roster. No end-to-end test yet. |

**Persisted format added this pass:** `DeviceGroupMembership` version 1
(`features/deviceGroup/DeviceGroupMembership.kt`, `MarmotDeviceGroupConfig.membershipStore`, in memory by
default; Amethyst writes the blob `device_group_membership`, encrypted like the others). A separate record so
`DeviceGroupTrust` keeps its own versions. `uint8 version = 1; LinkV1 links<V>; InventoryV1 inventories<V>;
RequestV1 requests_sent<V>; RequestV1 requests_answered<V>; SelfRemovedV1 self_removed<V>; StashedV1 stashed<V>`,
`LinkV1 = opaque slot[32]; opaque key_package_ref<V>; uint64 made_at`, `InventoryV1 = opaque slot[32]; opaque
link<V>; uint64 revision; opaque digest[32]; uint64 sent_at; uint64 interval`, `RequestV1 = opaque slot[32];
uint16 ciphersuite; uint64 at`, `SelfRemovedV1 = opaque mls_group_id<V>; opaque slot[32]`, `StashedV1 = opaque
from_slot[32]; opaque nostr_group_id<V>; opaque key_package_ref<V>; uint64 not_after; opaque content<V>` (the
kind 461 content as received). Frozen in `version1sLayoutIsFrozen`. Memory only, as MDK: gap-fill claims,
cooldowns, stock waits, retag and activation due times, unused-Add observations.

## Lifecycle pass: unlinked devices, removal, sign-out, slot deletion, rejections, links (2026-12-30)

Brings the device lifecycle in line with `device-group.md` ("Removing a device", "Signing out", "Answers",
"Joining") and MDK 0.24.0. The library is in `MarmotDeviceGroupManager` (a section of its own above the
companion) and the new `DeviceGroupLifecycle.kt`; Amethyst's `MarmotDevices` drives it on every tick.
Tests: `DeviceGroupLifecycleTest` (marmot-kmp) and the lifecycle cases of Amethyst's `MarmotDevicesTest`.

| Gap | Now |
|---|---|
| An unlinked device kept acting for the account | **done**: `MarmotManager.isUnlinkedDevice()` gates every send, Commit, leave and KeyPackage (`MarmotDeviceUnlinkedException`); a Welcome is refused (`WelcomeResult.Error(UNLINKED_WELCOME)`); rotation, stale replacement and suite KeyPackages return nothing; the outbox stays shut; `recordLink`/`joinLinkWelcome` refuse, so it links again only as a new sign-in. Amethyst's KeyPackage upkeep and `AccountMarmotActions` publish nothing while unlinked, and the link flow refuses to start. Unlinking also clears the epoch claims (`discard`). |
| Removal decisions not kept or driven again | **done**: decisions stay in the trust record (no layout change); `eligibleSiblings` leaves a slot with a decision out of sibling Adds; `stageRemovalRedrive(now)` removes it again while the roster still lists it, or records `removed` alone (no key) while the decision is under 30 days old, a tag key is kept and no state held the record before. |
| Only the decider removed a gone device from chats, once | **done**: `removeGoneDevicesFromChats` runs on every device on every pass. It finds the device's leaves by a `RemovedSlot` claim or by a tag that verifies under a key kept for a slot the roster no longer lists (`DeviceGroupLifecycle.keptKeys`: up to 4 keys per slot for 30 days, touched daily while in use), skipping chats that are not `Stable`. |
| Sign-out only set `leaving` | **done**: `stageSignOut` needs another active device (`hasActiveSibling`); `signOutRoute()` says whether siblings remove it, it leaves on its own, or it is unlinked; `chatsLeftToSiblings()` lists the chats a sibling can take it out of. Amethyst's `MarmotDevices.signOut()` publishes `leaving`, waits up to 30 s for a relay, leaves every other chat itself (all of them if no relay confirmed), and deletes its own slots; a removal while signing out does not mark it unlinked. Siblings remove a `leaving` device after 0-30 s jitter (`LEAVING_JITTER_SECS`). `amy logoff` and the app's sign-out call it (90 s budget). It still runs only for a linked device. |
| Slot deletion of a removed device incomplete | **done**: `removedSlotDeletionsDue(now)` builds a NIP-09 deletion for the primary slot and every derived suite slot (`KeyPackageSlots.deriveSuiteSlotHex`), stamped `MAX_FUTURE_SKEW_SECONDS` ahead; it is due for every `removed` record and every `leaving` sibling until `removedSlotDeleted(slot, now)` records a relay's acceptance (`DeviceGroupLifecycle.withdrawnSlots`), and again after a dropped removal. |
| A "not me" rejection committed once | **done**: `stageRejectionRedrive()` commits it again whenever the roster lacks it; `create` keeps `ownRejections`. |
| New-device link | **done**: the link KeyPackage carries no device tag (`generateLinkKeyPackageEvent`, `untagged`); a Cancel after a restart ends the pending link (Amethyst `endPendingLink`); a second confirmed link replaces the first, as the spec says, now logged; an unlinked device cannot link again on its old slot. |
| Renames | **partly**: a rename waits while the device group cannot take a Commit (`DeviceGroupBusyException`, Amethyst's `renameDevice` returns false). MDK's recover-first is covered by the existing `stageEditRecovery`, so nothing was added. |

Not done: kept keys are observed on refresh and tick, not at every roster state in between, so a device
listed and removed between two passes leaves no key (its `RemovedSlot` claims still find it).

**Persisted formats added this pass:**

- `DeviceGroupLifecycle` version 1 (`features/deviceGroup/DeviceGroupLifecycle.kt`, `DeviceGroupLifecycleStore`,
  in memory by default; Amethyst writes the blob `device_group_lifecycle`, encrypted like the others): `uint8
  version = 1; KeptKeyV1 kept<V>; SlotTimeV1 withdrawn<V>`, `KeptKeyV1 = opaque slot[32]; opaque key<V>; uint64
  last_seen; uint8 held_as_removed`, `SlotTimeV1 = opaque slot[32]; uint64 at`. Reset on a move, a reset or a
  removal. Frozen in `theLifecycleRecordRoundTripsAndKeepsItsLayout`. `DeviceGroupTrust` is unchanged (still
  version 3).

## Sign-in monitoring, the compromise warning, device settings (MDK 0.24.0 gap, 2026-12-30)

Against MDK 0.24.0 (`marmot-app/src/client/sign_ins.rs`, `compromise_warning.rs`, `device_renames.rs`,
`marmot-session/src/runtime/own_slot.rs`) and `device-group.md` "New sign-ins", "A KeyPackage the device did
not make", "Rejections", "Device settings".

| Gap | Now |
|---|---|
| Sign-in evidence read only `d` and `created_at`, ignored kind 5s | **done**: `DeviceGroupSignIns.check(Read, now)` takes every kind 30443 and kind 5 the read returned. Evidence is each slot's newest publication that is valid, current profile and not deleted (`KeyPackageUtils.rankedCandidates`, deletions by `e` and by `a`, secondary slots covered by their primary's `a`), grouped into logical devices (`logicalDevices`, plus a secondary slot pairing with an already listed sign-in), and it counts only when one of its publications is fresh (30 days). The first check still records every slot of the read, valid or not. |
| Secondary-slot suppression ignored the leaf's ciphersuites | **done**: a `cs != 0x0001` slot derived from a roster device's slot counts as that device only when its device-group leaf lists `cs` (`leafCiphersuites`, now `internal`); one derived from a rejected slot (roster or own) counts as rejected. |
| The list lived in memory and was replaced by each check | **done**: `SignInBook` v1 (below) in a `DeviceGroupSignInStore`. Entries keep client, appeared-at, last-seen, before-this-device, Not now, dismissed, and the signed-in mark, which only a complete read (`Read.complete`) changes. `Listed.state`: `PROMPT`, `NOT_NOW`, `LINKED_ELSEWHERE`, `REJECTED_ELSEWHERE` (dismissable; listed again once the roster drops the answer), `REJECTED`; a slot this device linked is never listed; `previouslyLinkedHere` from a made approval the roster no longer lists. |
| Checks every 15 min, no jitter, no nudges | **done**: `SignInCheckSchedule`: 5–45 s after start, then 6 h + 0–30 min; 10 min + 0–2 after a read no relay answered; 1 h + 0–10 min after an incomplete one; `nudge` at most once a minute, nothing before the first check. Memory only, as MDK. |
| A KeyPackage this device did not make (`OWN` whatever the slot held) | **done**: a publication in this device's primary slot, or a secondary slot derived from it, is this device's when its leaf signs with a key the device holds or held (`KeyPackageRotationManager.heldSignatureKeys`, remembered by SHA-256 for 7,261,200 s in the book). Otherwise `OwnSlotAction.republish` names the suites to publish anew (announced first, as any), `deleteById` the ones dated past `MAX_FUTURE_SKEW_SECONDS`, and, if it is a valid current-profile KeyPackage, the compromise warning gains a `FOREIGN_KEY_PACKAGE` item (by `KeyPackageRef`). A copy of this device's own KeyPackage never warns. An emptied slot (a complete read finds no current KeyPackage of this device there) is refilled at most once a day (`SLOT_REFILL_MIN_AGE_SECS`), and with a device group only while its roster lists this device; a new book waits a day first. Merged across relays: MDK reads the own slot per relay; this reads the account's KeyPackages once, so a relay that alone lost the slot is not noticed. |
| No compromise warning | **done**: `compromiseWarning(now)` gathers every `not_me` rejection (this device's and its trusted roster's) and every foreign KeyPackage found; `dismissCompromiseWarning` marks all as seen on this device only. The first roster a device trusts counts its rejections as seen when they were made no later than the device's own `linked_at` (read from the roster, so a gather after a later rejection still tells them apart; a founder's roster has only its own); its own rejections always warn. An unseen rejection that no longer stands leaves; a seen foreign KeyPackage is kept 7,261,200 s. |
| Settings could not be edited | **done**: `stageDeviceSettings(slot, addToAllChats?, bringHistory?, keepWhileInactive?)`: each given bit, the rest as the roster holds them under the lock; kept and recovered exactly like a rename (`KeptEdit.settings`, which `stageEditRecovery` now re-applies). A label-only rename still keeps no settings. |
| The received inventory was memory only | **done**: `ReceivedInventory` v1 in `MarmotDeviceGroupManager.inventoryStore` (set before `start`), saved on every change and cleared on reset and move. |

Tests: `DeviceGroupSignInsTest` (evidence, first check, deletions/stale/invalid, signed-out marks and restart,
the planted KeyPackage, refill, the warning and its baseline, linked elsewhere, leaf-suite suppression,
settings, the schedule, frozen bytes). Amethyst wires it in `MarmotDevices` (see its plan).

**Persisted formats added this pass:**

- `SignInBook` version 1 (`features/deviceGroup/DeviceGroupSignIns.kt`): `uint8 version = 1; EntryV1 entries<V>;
  WarningV1 warning<V>; optional<opaque<V>> baseline_group; HeldV1 held_keys<V>; uint64 last_refill`, with
  `EntryV1 = opaque slot[32]; opaque client<V>; uint64 appeared_at; uint64 last_seen_at; uint8 flags` (0x01
  before this device, 0x02 signed in, 0x04 not now, 0x08 dismissed), `WarningV1 = uint8 reason (1 rejected
  sign-in, 2 foreign KeyPackage); opaque slot[32]; optional<opaque<V>> key_package_ref; uint64 occurred_at;
  uint64 seen_at` (0 unseen), `HeldV1 = opaque sha256[32]; uint64 seen_at`. Lists the account's devices:
  encrypt at rest. Frozen in `theSignInBookKeepsItsLayout`.
- `ReceivedInventory` version 1 (`features/deviceGroup/ReceivedInventory.kt`): `uint8 version = 1; uint64
  revision; uint64 total; uint64 closed; uint64 expires_at; opaque tokens<V>` (each `opaque token<V>`). Frozen in
  `theReceivedInventoryKeepsItsLayout`.

Not done: the per-relay own-slot read (above); a Welcome naming another KeyPackage of the account is only a
nudge where the app calls `nudge` (Amethyst does not see those Welcomes yet).

## Backups pass: recovery key, archives and the pointer (2026-12-30, branch `agent/mdgap-backups`)

`features/account-sync.md` "Backups", `transports/nostr.md` "Backup pointer" and the account entry of
`app-components/device-roster-v1.md`, in `features/accountSync/`:

| Piece | Now |
|---|---|
| Recovery keys | **done** (`RecoveryKeys.kt`): v2 (24 BIP-39 words, HKDF-SHA384, X-Wing through mls-kmp suite `0x0020`'s `deriveHpkeKeyPair`, the 1223-byte tagged public key) and v1 (12 words, HKDF-SHA256, DHKEM X25519, raw key; read and restored, never made). Sealing is `EncryptWithLabel("Marmot Backup", BackupKeyContextV1)`. Words, entropy and private halves are never stored or logged; `RecoveryKeyPair.wipe`. |
| Archives | **done** (`BackupArchives.kt`): archive, blob, small-state, index and pointer keys; the head, index and pointer JSON with the canonical writer and the strict reader (duplicate members, sizes, the 16-entry and 57,344-byte caps); bundles sealed with the per-blob key and checked against their locator, chat and range on open; retention (newest two, unread heads, the last holder of an older unexpired stretch). |
| Writer and restore | **done** (`MarmotBackups.kt`, `BackupLedger.kt`): the writer steps in order (pointer fetch, uploads, pointer, condemned blobs, still-the-writer check, publish newer than the fetched one), deletes one hour after condemning with backoff for up to seven days and never of a blob a listed backup still names, takeover when the writer is gone or leaving or after seven quiet days (pointer fetched at most daily), a kept key on a device that trusts no device group. Restore opens every listed backup the words open, imports bundles only into chats this device is a member of (`BackupHost.importBundle` checks again under the manager's lock), reports partial restores. |
| Nostr pointer | **done** (`NostrBackupPointerTransport.kt`): kind 30078 with exactly one `d` tag on the account's write relays (the reader ignores other tags a signer adds; Amethyst signs it without its client tag); complete only when a relay sent EOSE; the standing event is the newest, then the lowest id. |
| Device group | **done**: `MarmotDeviceGroupManager.accountEntry`, `stageAccountEntry` (compare-and-set through `SetAccount`), `backupChats`, `importBackupBundle`; `DeviceGroupBackupHost` adapts it. |
| Vectors | the spec's v1/v2 key, archive key, index, address and pointer-key vectors (`BackupVectorsTest`); frozen ledger bytes (`BackupArchiveTest`). End to end with real MLS: `DeviceGroupHistoryTest.aDeviceThatMissedTheHistoryRestoresItFromTheAccountsBackup`. |

**Persisted format added:** `BackupLedger` version 1 (`features/accountSync/BackupLedger.kt`):
`uint8 version = 1; optional<opaque<V>> kept_recovery_key; optional<PendingV1> pending; CondemnedV1 condemned<V>;
optional<WriterSeenV1> writer_seen; uint64 last_pointer_fetch`, with `PendingV1 = opaque recovery_key<V>; opaque id[16];
uint64 written_at; optional<LocatorV1> head; LocatorV1 blobs<V>`, `CondemnedV1 = opaque recovery_key_sha256[32];
LocatorV1 blob; uint64 condemned_at; uint64 next_try; uint32 attempts`, `WriterSeenV1 = opaque writer[32]; opaque
recovery_key_sha256[32]; uint64 first_seen`, `LocatorV1 = opaque sha256[32]; uint64 size; opaque server<V>`. No
secrets, but it names the account's blobs: encrypt at rest (Amethyst keeps it in `DeviceGroupBlobs`, encrypted).
Version 2 (written since the backup audit, version 1 still reads) adds `optional<opaque backup_id[16]>` to each
condemned entry (`CondemnedV2`), so a blob is spared while a pointer lists its backup by id, whether or not the
backup's head reads on that pass (MDK `delete_condemned`). The audit also brought the writer in line with MDK: it
acts only on a pointer every relay served in full (`PointerFetch.Complete.everyRelay`), refuses a replacement dated
more than five minutes ahead, writes an empty backup when there is nothing to back up, records each blob before it
uploads when `BackupBlobs` names the server, and reads chats one at a time (`BackupHost.forEachBackupChat`). A
restore skips a blob whose stretch a newer backup by the same writer already imported.

**Not done:**

- MDK's index v2 with ReInit lineage (mdk#3976) is not in the spec; such an index is refused, not read.
  (Done in the second backups pass, below.)
- Small state is written into the backup but not applied on restore (the spec leaves its merge to the
  account-sync small-state rules, which restore does not run yet). MDK 0.24.0 does the same: see the
  second backups pass.
- Each blob is recorded in the ledger once its upload lands (and a pending backup is abandoned, its blobs condemned,
  when its head never uploaded or no relay took it within 24 hours), so only a process death between an upload
  landing and that ledger write leaves an orphan blob on the server that nothing deletes.
- No archive produced by MDK has been opened here: only the spec's key and codec vectors are imported. A
  cross-implementation archive vector from `mdk-vector-gen` is the next interop step. (Done in the second
  backups pass, below.)
- The UI hint that a backup may hold history this device has not seen (before a restore) is not shown.
- What the archive carries is the spec's: chat bundles and the `read`, `pin`, `mute` and `archive` items. Invitation
  decisions (`MarmotInvitationState`) are excluded by the spec, and `DeviceGroupTrust`, `DeviceGroupEpochClaims` and
  `DeviceGroupMembership` are this device's own records, not account state a backup restores; so are
  `DeviceGroupLifecycle`, the `MarmotReInitStore` state, `SignInBook`, `ReceivedInventory` and `DeviceNotices`. Archives hold no secrets beyond the bundles, so no erased
  `resumption_psk_secret` enters one (`account-sync.md` "Continuity across ReInit").
- ReInit: a backup holds only active chats, and restore imports only into chats this device is a member of, so the
  history of a `Reinitialized` predecessor (`old_group_id`) is neither written nor restored. The spec allows (MAY)
  restoring it beside `new_group_id` through the retained `ReInitInfo`; not done.


## Second backups pass: MDK archive vectors and ReInit lineage (2026-12-31, branch `agent/mdgap-backups2`)

| Piece | Now |
|---|---|
| MDK vectors | **done** (`marmot/tools/mdk-vector-gen/backup/`, `MdkBackupVectorsTest`): MDK 0.24.0's own `backup_archive.rs` writer and its restore planner (`plan_blobs`, `lineage_to_member`), run as a test module in a scratch clone at the tag, write two real backups under 24 v2 words (the newer one a `v: 2` index with a `ReInit`, a blob whose events all expired, a chat the reader is not in) and one under 12 v1 words: words, blobs, pointer `d` tag and content, and what MDK reads and restores. marmot-kmp must read every pointer, index, bundle and small-state blob byte for byte as MDK does and import what MDK imports. The other way, `OursBackupVectorWriter` has `MarmotBackups.writeIfDue` write the same shapes and MDK reads them (`ours-read-by-mdk-0.24.0.json`). |
| Index v2 | **done** (`BackupArchives.kt`): `ReInitLink`, `BackupIndex.lineage`; `v: 2` exactly when the index carries a non-empty `lineage` that forms chains (MDK `links_form_chains`), `v: 1` with none. The writer lists the `ReInit`s `BackupHost.reInitLinks` holds between the chats it backs up (MDK `backup_lineage`). |
| Restore through a ReInit | **done** in the library: a chat this device does not belong to restores into the first chat after it on the `ReInit`s it holds, then the index's for groups it holds no link of (MDK `accept_restore_head`), through `BackupHost.importBundle(chat, bundle, lineage)`, which must check the last link against the group's own origin. A blob whose events all expired is not fetched (MDK `plan_blobs`). |
| Blossom server form | **fixed**: the writer named a server without its trailing `/` (`https://cdn.example`); MDK checks the WHATWG form (`https://cdn.example/`) and refused the whole pointer (`backup_format`). `BackupArchives.normalizeServer`. The reader still takes both forms. |
| Small state on restore | **unchanged, as MDK**: MDK 0.24.0 keeps the optional small-state blob unused on restore (`backup_restore.rs`, its `AGENTS.md`: "Keep the optional small-state archive unused"; `open_backup_small_state` is test-only) and its restore test checks the reader's small state is untouched. `aRestoreLeavesTheSmallStateBlobUnread` pins that here. |

**Not done:**

- `DeviceGroupBackupHost` holds no `ReInit` links (`MarmotGroupReInit` keeps its lineage by Nostr group id,
  without the old epoch or the successor's origin), so in Amethyst a restore through a `ReInit` is refused and
  the writer lists no lineage; wiring it needs that record (a store change in the ReInit pass).
- MDK also backs up a held predecessor of a chat (`backup_chats` adds them); `MarmotDeviceGroupManager.backupChats`
  lists active groups only.
- History deliveries name Blossom servers the same way (`HistoryDelivery` `blossom`), unchecked against MDK's form here.

## Delivery pass: durable sends, link follow-up, KeyPackage publishing (2026-12-30)

Against MDK 0.24.0 and White Noise, on top of the timing pass. Tests: `DeviceGroupDeliveryTest`.

| Gap | Now |
|---|---|
| #9 Device-group sends fire and forget | **done**: every device-group message the library builds goes into the durable outbox (`peekOutbox`/`ackOutbox`) and stays owed until a relay took it: small-state changes (`recordLeave`, `recordAccept`, `changeSetting`, `markRead`), broadcasts, KeyPackage requests (`requestKeyPackages`, `keyPackageRequestsDue`), hand-offs (`topUpSiblings`), gap-fill claims, inventory pages (`chatInventory`, `inventoriesDue`), sibling Welcomes with the decision updates ahead of them, repairs, history deliveries. `keyPackageRequestsDue` and `inventoriesDue` record a request or an inventory as sent only once it is queued. A history the full outbox has no room for stays owed. A small-state change whose outbox lock is busy (a store callback under it) sets the persisted "everything owed again" flag instead of deadlocking. Amethyst's `publishAll` sends only what the outbox does not hold, publishes the outbox, acknowledges what a relay took and reports each outcome to `onDeviceGroupEventPublished` (the timing pass's hook). The outbox layout is unchanged. |
| #18 Small state from an untagged leaf | **done**: nothing is encrypted while this device's leaf is untagged (siblings refuse it, mdk#3680); the change is owed and goes out with the first refresh or ack that finds the tag. A start broadcast waits for the tag. |
| #17 Broadcast triggers | **done**: `broadcastDue` also fires when the roster lists a device the last broadcast was not made for, when the tip moved more than `BROADCAST_TIP_WINDOW` (5, MDK `V1_APP_MESSAGE_PAST_EPOCH_LIMIT`) epochs past the last broadcast, and when a request that came within the hour is owed (`answer_owed`, answered once the hour is over instead of dropped). The new device asks for a broadcast after its first Commit (Amethyst). An Add of a linked device to a chat holding an invitation decision (`addNewDeviceToChats`, `pacedAddNewDeviceToChats`) waits until a broadcast queued for that device was acknowledged (mdk#3556). Which devices a broadcast reached is in memory: after a restart the stored `lastBroadcast` counts, until this process broadcasts. |
| #5 "Linked" before anything was committed | **done**: `approve` keeps the link's inputs; `linkWelcomesDue(now)` follows it: while the Add has not landed it retries the publish gate (`retryPendingPublishObligations`) or re-approves, for `LINK_RETRY_SECS` (540 s, MDK), then fails the approval; once the Add landed it republishes the Welcome every `WELCOME_REDELIVER_SECS` (5 s) until the front end says a relay took it (`linkWelcomeDelivered`). Only the new device's first Commit makes the link. Amethyst shows "Linking" until then (`MADE` → Linked, `FAILED` → link failed) and follows every 5 s. In memory: a restart drops the follow-up, and the approval then ends as before. |
| #10 KeyPackages published unannounced | **done**: `keyPackageGate(ref, dTag, suite, now)` says whether a KeyPackage may be published: a primary slot's only once the roster entry announces it (else `ANNOUNCE`: Amethyst stages and applies the announcement, then asks again), a secondary slot's only once the leaf advertises its suite (`ADVERTISE`: `stageCiphersuiteAdvertisement`) and `SECONDARY_ADVERTISEMENT_DWELL_SECS` (15 min) after this process first saw it advertised, and never by overwriting `announced_key_package`. Amethyst holds every publication until the gate says `PUBLISH`, retrying with backoff while the KeyPackage is still its slot's, and shows "key refresh overdue" (White Noise's `KeyRefreshChatNotice`) while one is held and the last publication it saw is older than 7 days. The dwell is approximate: it starts when this process saw the suite unadvertised, so after a restart an already-advertised suite publishes at once. |
| #27 Founding entry | **done**: the founding roster entry's `announced_key_package` is the creator's last primary KeyPackage. |
| #18 History | **done**: a chat with an event too large for an inline bundle goes through Blossom (`HistoryBundles.leftOut`), which may use 16 bundles (`MAX_BLOSSOM_HISTORY_BUNDLES`) against 8 inline; a failed blob fetch backs off 60 s doubling to 1 h (`blobRetryDelay`, in memory). |
| #28 KeyPackage timing | **done**: each KeyPackage is refreshed at its own point 6 to 7 days after its `not_before` (`refreshDueAt`, drawn from its KeyPackageRef, so no stored field; `refreshAgedKeyPackages`, `nextKeyPackageRefreshAt`; Amethyst's `runMarmotKeyPackageRefresher`). The 5-25 s post-Welcome replacement is the timing pass's (`publishMarmotKeyPackagesAfterWelcome`); `rotateConsumedKeyPackages` stays immediate for amy and `MarmotSyncPolicy`. |

No persisted format changed in this pass.

## Devices pass two: retirement, chat order, Welcome nudges, durable broadcast state (2026-12-31, branch `agent/mdgap-devices2`)

Against MDK 0.24.0 (`sibling_chat_gaps.rs`, `small_state.rs`, `sign_in_checks.rs`, its storage schema).
Tests: `DeviceGroupMembershipTest`, `MarmotWelcomeNotAddressedTest`, `DeviceGroupDeliveryTest`,
`DeviceGroupWorkTest`, `AccountSyncTest`; in Amethyst `MarmotDevicesTest`.

| Gap | MDK | Now |
|---|---|---|
| Unused-leaf retirement | A sibling's leaves in a chat (by device tag or `tag_signature_key`, stock KeyPackage keys only when nothing matched) are retired only when every one is KeyPackage-sourced, a heartbeat after their latest `not_after` was seen and the sibling was active an hour (`UNUSED_ADD_ACTIVITY_SECS`) later; the person's own leaves and other accounts' never; under a 458 claim, one Commit a pass. MDK rotates the leaf a join installed (post-join maintenance, 30 s jitter, 3 s a member above 10, at most 15 min). | The predicate already matched; `leavesOfDevice` now takes stock keys only as a fallback and never counts this device's leaf, and a retire needs a valid relay to send a sibling Welcome to. The real gap: we never rotated after a join, so after KeyPackage expiry plus an hour MDK siblings (and ours) retired a working leaf. `refreshStaleLeaves` now rotates a leaf still KeyPackage-sourced in every chat that requires account devices, at a random point in the post-join window (`postJoinRotationWindowSecs`). |
| Chat-list order | Only the `pin` flag syncs (versioned LWW); the pin order is device-local and a received pin goes to the top; 477 tokens are sorted, so no order travels. Chat order matters only for the approver's post-link Adds ("in chat-list order"). | `pin` already synced both ways. Amethyst has no manual pin order, so nothing more travels; `MarmotDevices` now hands the chat list's order (`marmotRooms`) to `pacedAddNewDeviceToChats`. |
| Sign-in nudge on a Welcome | `NotAddressedToThisDevice` (a 444 naming a KeyPackage not held, an unknown `i` ref, a 442 no key opens, an already-joined Welcome naming another KeyPackage) and a live account 30443 nudge the check: due = min(due, last + 60 s). | `MarmotManager.onWelcomeNotAddressedToThisDevice` fires on each of those ingests; `MarmotDevices` nudges `SignInCheckSchedule` once per locked step. Not done: the live 30443 nudge for another device's KeyPackage, since Amethyst does not subscribe to its account's KeyPackages from other devices (only its own publications nudge). |
| Blossom server form in a 473 | `blossom_server_is_valid`: a server must equal its WHATWG serialization (`validate_and_normalize_blob_endpoint_url_v2`), so `https://blossom.example` makes the whole delivery refused; backup pointers use the same check. | Uploads name servers through `HistoryDelivery.normalizeServer` (`EncryptedMediaPolicyV2.normalizeBaseUrl`, trimmed), a built delivery holds only that form, and a delivery naming the old form still reads (normalized). Backup pointers on this branch keep reading either form; their writing is the backups branch's. |
| Delivery state in memory | Persisted: `small_state_sync` (broadcast time, tip, request/answer owed), `small_state_broadcast_devices`, the parked history delivery's `fetch_due_at`/`fetch_attempts` and the owed one's upload backoff. In memory: the link follow-up timers, the secondary-KeyPackage dwell, the sibling-Welcome carrier in-flight set, heartbeat jitter. | The last broadcast (devices made for and reached, tip, ids in flight, answer and start owed) is in `AccountSyncState` v2; a failed blob fetch's backoff is in `DeviceGroupWork` v3. The in-memory items stay in memory, as MDK's. Not done: an upload backoff, which we do not have at all (a failed upload is tried again each pass). |

New persisted formats (frozen by `AccountSyncTest.versionTwoLayoutIsFrozen` and
`DeviceGroupWorkTest.aWorkRecordWithABlobFetchBackingOffUsesVersionThree`; older versions still read):

- `AccountSyncState` v2: v1's fields, then `uint8 flags` (0x01 answer owed, 0x02 start broadcast owed,
  0x04 tip known, 0x08 made-for known, 0x10 reached known); `uint64 tip`; `Device made_for<V>;
  Device reached<V>` (`Device = opaque slot[32]; uint64 linked_at`, by slot); `opaque in_flight<V>`
  (sorted 32-byte event ids). Always written as v2; a v1 record reads as nothing known.
- `DeviceGroupWork` v3: v2's fields, then `FetchV3 fetches<V>`, `FetchV3 = opaque
  ciphertext_sha256[32]; uint16 attempts; uint64 due_at`. Written only while a fetch backs off;
  otherwise v1 or v2 as before. Amethyst's `DeviceGroupWorkBlobStore` keeps it in its whole record.
