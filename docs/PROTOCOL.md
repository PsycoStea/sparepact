# Sparepact Coordinator Protocol (v0)

> Status: **v0**, alpha, as served on 2026-12-26 (with the security-audit fixes). This is the published spec referred to in DESIGN.md §8: the coordinator's code is separate, but anything that speaks this protocol can talk to it. The [`sparepact-protocol`](../crates/sparepact-protocol) crate is normative for every request and response body: its types list the fields, and this document names only the ones that change behaviour. `DESIGN.md` and the files in `docs/research/` that it mentions are private design notes, which aren't published.

The coordinator only handles **metadata**: accounts, devices, where pieces are, and snapshot pointers. File data never passes through it. Pieces travel device-to-device over iroh (see "Piece protocol").

## Conventions

- HTTP + JSON. All API paths start with `/v0`. Agent releases are served under `/download` (see "Self-update downloads").
- **IDs are lowercase hex:**
  - device ID: the 32-byte ed25519 public key. It's the same key as the device's iroh endpoint, so a device ID is also how other devices dial it.
  - block ID: 16 bytes.
  - piece hash: the 32-byte BLAKE3 of the piece payload. This is also its storage-check root (DESIGN.md §5).
- Times are Unix seconds.
- A request body is at most **1 MiB** (400 above it).
- Errors are any non-2xx status with body `{"error": "..."}`, a reason in plain words:
  - 400 malformed request; 401 signature, clock, nonce, or unknown/removed device;
  - 403 refused (the reason says why); 404 not found or not this account's;
  - 409 conflict with the current state; 429 too many requests; 503 not enough donors to place pieces.
- **Transport:** the coordinator is public at `https://sparepact.psyconet.co.za`, behind Cloudflare and a reverse proxy, which end TLS.
- **Client address:** the coordinator works out each request's public address, which placement and the per-address limits use. It is returned to the device as `CheckinResponse.observed_ip`.
  - A request from a trusted reverse proxy: `X-Real-IP` is the address that reached the proxy. If that address is in a Cloudflare range, the client is Cloudflare's `CF-Connecting-IP`.
  - Any other request is its own TCP address, whatever headers it sends.
  - The address is unknown (never the proxy's own) when the proxy sends no `X-Real-IP`, or when `X-Real-IP` is a local address but the request also has a `CF-Connecting-IP`.
  - If `X-Real-IP` is in a Cloudflare range but `CF-Connecting-IP` is missing or a local address, the client is the Cloudflare address.
- **Names:** a device's name and platform can't contain control or text-direction characters (400). A `client_version` that isn't plain letters, digits, `.`, `-`, `+` and `_` is stored as empty; the check-in still counts.

## Authentication: signed requests, no passwords

Every request except `GET /v0/health` and `/download` carries four headers:

| Header | Value |
|---|---|
| `x-sparepact-device` | device ID |
| `x-sparepact-timestamp` | Unix seconds |
| `x-sparepact-nonce` | 16 random bytes, hex |
| `x-sparepact-signature` | ed25519 signature (hex) of the message below |

```
sparepact-v0-request
{METHOD}
{path including query string}
{timestamp}
{nonce}
{BLAKE3 of the request body, hex}
```

The coordinator rejects, with 401:
- timestamps more than **300 s** from its clock;
- a nonce it has already seen from that device, so a captured request can't be replayed;
- signatures that don't verify.

Creating an account, linking a device and recovering are signed by a key that isn't registered yet. Every other call needs a registered device that hasn't been removed (401 otherwise).

A device ID can be registered once: registering a key that is already known, removed or not, is 409. The exception is housekeeping's purge of accounts nobody can use again: every device removed more than a day ago, no recovery code, nothing stored or held, no penalty history and nothing pending. Such an account is deleted with its device rows, after which those keys could register again. An account deleted with `DELETE /v0/account` is kept as a record without personal data, so its keys stay used.

### Signed replies (from agent 0.2.42)

The coordinator signs its reply to every signed request (whatever the status, refusals included) with its own key (see "Tickets"), in `x-sparepact-response-signature`:

```
sparepact-v0-response
{device_id from the request}
{nonce from the request}
{METHOD}
{path including query string}
{status}
{BLAKE3 of the reply body, hex}
```

- The nonce binds the reply to one request, so a recorded reply can't answer another.
- Agents from 0.2.42 use nothing from a reply that doesn't verify against the pinned key: no data, no refusal. Until the key is pinned (setup), they learn it from `GET /v0/health`, the one reply taken on trust.
- Replies under `/v0/` carry `Cache-Control: no-store`.
- Agents from 0.2.42 also send `x-sparepact-version` (not signed).

**Removed devices.** A registered device that was removed by someone else (another device, an admin, a penalty, recovery) or whose account was deleted, and that sends `x-sparepact-version` ≥ 0.2.42, gets **410** with `{"error": "...", "removal": RemovalInstruction}`. `RemovalInstruction` = `{device_id, kind, removed_at, signature}`, where `kind` is `removed` or `account_deleted` and `signature` is over:

```
sparepact-removal-v1
{device_id}
{kind}
{removed_at}
```

The device checks it against the pinned key and its own ID, deletes the pieces it holds for others, and acknowledges with `POST /v0/removal/ack` (204; the only call a removed device may make). On `account_deleted` it then also deletes the account's keys. Older agents, devices that removed themselves and devices that left properly get the plain 401 as before; no agent deletes anything on a plain 401.

**Uninstalling (agents from 0.2.44, installer installs).** Once acknowledged, an agent started with `SPAREPACT_UNINSTALL_HELPER=1` (set by the Windows service, the deb unit and the Mac LaunchAgent) writes the instruction to `uninstall.request` in its state folder and exits with code 76 (macOS: stays idle; a LaunchDaemon watches the file). The privileged helper (the Windows service, `removed-helper` as root) checks it again against the coordinator key built into it, or an override only root or an administrator can write, never the key in `config.json`, then deletes the user's own Sparepact folders as that user and uninstalls (keeping the package or app if another user of the computer runs Sparepact). A device whose account is being deleted and that empties itself by leaving stays registered until the deletion is due, so it hears `account_deleted` too.

### Piece receipts

When a donor accepts a piece, it signs a receipt with its device key. The owner sends these to the coordinator when it commits the block, so the coordinator never takes the owner's word for where a piece went.

```
sparepact-v0-receipt
{block_id}
{index}
{piece_hash}
{piece_len}
```

**Bound to one transfer (agents from 0.2.50).** A store ticket may carry a `nonce`; the donor then signs its receipt over that too, and the form above isn't given:

```
sparepact-v0-bound-receipt
{block_id}
{index}
{piece_hash}
{piece_len}
{nonce}
```

- The nonce is random for each placed piece; for a move it is the move job's ID. The coordinator checks a receipt against the nonce it stored, so a receipt for one placement or move is worthless for any other, however often the same piece goes to the same donor.
- `CommittedPiece.nonce` repeats it in a commit. The coordinator doesn't use it there; it is for the owner's journal, so a recovery claim can still show what the receipt was signed over.
- **While older agents are about**, the coordinator accepts either form. Once the network's minimum version is 0.2.50 or higher it accepts only the bound form (a placement from before nonces existed keeps the old one). Devices still older then aren't given pieces, moves or repairs, and their placements answer 403.

### Tickets

Donors serve and accept pieces only with the coordinator's permission, a **ticket**: `{"expires": <unix>, "signature": "<hex>"}`, an ed25519 signature by the coordinator's own key. The receiving donor knows the rest of what is signed from the request, and refuses a ticket after `expires`.

- **The coordinator's key** is `coordinator_key` in `GET /v0/health`. Agents pin it when they are set up (or, failing that, as soon as the service reaches the coordinator), and keep the pinned key even if the coordinator later presents another.
- A donor refuses every STORE, FETCH and FETCH_RANGE until it knows the key.

```
sparepact-v0-store-ticket
{block_id}
{index}
{device_id of the donor}
{piece_hash}
{piece_len}
{expires}

sparepact-v0-bound-store-ticket
{block_id}
{index}
{device_id of the donor}
{piece_hash}
{piece_len}
{expires}
{nonce}

sparepact-v0-fetch-ticket
{block_id}
{index}
{holder device_id}
{fetcher endpoint id}
{expires}

sparepact-v0-fetch-range-ticket
{block_id}
{index}
{holder device_id}
{fetcher endpoint id}
{start}
{end}
{expires}
```

- **Store tickets** come in `PieceTarget.ticket`: in placements, repair placements and `MoveJob.target`. The donor checks the ticket against its own device ID and the STORE header's hash and length, so it accepts exactly the piece the coordinator placed there.
- **Fetch and range tickets** come in `PieceLocation.fetch_ticket` / `range_ticket` (see "Restoring a block"). The holder checks them against its own device ID and the iroh endpoint actually connected, which iroh authenticates. A range ticket never allows the whole piece.
- **Lifetime:** tickets from placements and `GET /v0/blocks/{id}` last **1 hour**. A move's ticket lasts as long as the move's lease.

## Endpoints

"Owner device" means any device of the block's or snapshot's account. A device can only see and change its own account's blocks, snapshots and devices.

| Method & path | Signed by | Body → response | Purpose |
|---|---|---|---|
| `GET /v0/health` | none | → `Health` | Liveness, the coordinator's key, and `recovery_until` while recovery mode is on. **503** with `status` "database unavailable" when its database doesn't answer within 3 s |
| `POST /v0/accounts` | the new account's first device | `CreateAccountRequest` → 201 `AccountCreated` | New account, with its recovery code and invite (see "Signing up"). The email address is stored and can then be confirmed with a code (see "Email address") |
| `POST /v0/share-preview` | any account device | `SharePreviewRequest` → `SharePreview` | Would the backup still fit if a device shared this much, or went? Asked before the user confirms (see "Sharing less than the backup needs") |
| `POST /v0/shortfalls/{id}/keep` | any account device | `KeepLast` → 204 | Which folders to delete last. Voids any plan, approval or order that hasn't been started |
| `POST /v0/shortfalls/{id}/dispute` | any account device but the one that caused it | → `Shortfall` | "It wasn't me": more time, once per case |
| `POST /v0/shortfalls/{id}/plan` | backup device with `trim_ready` | `TrimPlan` → 204 | What would be deleted. 409 if no plan is wanted now, or `kept_at` isn't the case's |
| `POST /v0/shortfalls/{id}/start` | the device the order is for | `TrimStart` → 200 `TrimOrder` | May this order be carried out now? 409 when it is void |
| `POST /v0/shortfalls/{id}/done` | the device the order was for | `TrimDone` → 204 | The order was carried out, or refused and why |
| `POST /v0/link-codes` | an existing device | → `LinkCode` | Approve one new device: a 6-digit code, valid 10 minutes. 403 from a device that is being removed or was brought in by one (see "Account security"), and from a moved-in device |
| `POST /v0/devices/link` | the new device | `LinkDeviceRequest` → 201 `AccountCreated` | Join the account using the code. 403 for a wrong or used code, a code whose device has since been removed, is being removed or was brought in by one being removed, or when a backup device would go over the account's backup-device limit |
| `GET /v0/devices` | any account device | → `DeviceList` | List the account's devices |
| `DELETE /v0/devices/{device_id}` | any account device | → 204, or 202 `PendingChange` | Remove a device ("leave now": its pieces are lost and repaired). Removing itself or a donate-only device is immediate; removing **another backup device** waits 24 h (see "Account security") |
| `GET /v0/account` | any account device | → `AccountStatus` | Whether a recovery code is set, pending changes, standing |
| `POST /v0/recovery-code` | a backup device; a donate-only device only when the account has no backup device | `SetRecoveryCode` → `RecoveryCodeSet` | Set the recovery code: the first at once, a replacement after 24 h |
| `POST /v0/recover` | the new device (an unregistered key) | `RecoverRequest` → 201 `Recovered` | Every device lost: join with the recovery code |
| `DELETE /v0/account` | backup device | → 202 `PendingChange` | Delete the account after 7 days |
| `DELETE /v0/pending/{id}` | any account device except the one being removed | → 204 | Cancel a pending change. 403 also for a device brought in by the one being removed, for a moved-in device, and for a change an admin started |
| `POST /v0/devices/{device_id}/leave` | the device itself; any account device for a donate-only device | → `LeaveStatus` | **Leave properly:** stop getting pieces and move the ones held to other donors first. Another backup device gets 403: remove it with `DELETE /v0/devices/{id}`, which waits 24 h |
| `GET /v0/devices/{device_id}/leave` | any account device | → `LeaveStatus` | How far a leave has got |
| `DELETE /v0/devices/{device_id}/leave` | any account device | → `LeaveStatus` | Cancel a leave; the device carries on as a donor. 403 while an admin's deletion of the account is pending |
| `POST /v0/checkin` | any device | `CheckinRequest` → `CheckinResponse` | Every few minutes (see "Check-in") |
| `POST /v0/wait` | any device | → 200 `WaitReply` or 204 | Held open until an admin changes something for the device, else empty after the hold time (see "Instant push") |
| `POST /v0/challenges/{id}` | the challenged device | `ChallengeAnswer` → `ChallengeResult` | Answer a storage check from `CheckinResponse.challenges` |
| `POST /v0/reconcile` | donor device | `ReconcileRequest` → `ReconcileResponse` | What the donor actually holds, one page of block IDs at a time; the reply says what to delete |
| `POST /v0/placements` | backup device | `PlacementRequest` → `Placement` | Choose 16 targets for a block, with store tickets. 403 from a donate-only device; 409 for a deleted block's ID |
| `POST /v0/blocks/{block_id}` | owner device | `CommitBlockRequest` → 201 `CommitBlockResponse` | Record where a block's pieces were stored (with receipts); see "Storing a block" |
| `GET /v0/blocks` | owner device | → `BlockList` | The account's blocks: ID, kind, commit time (prune uses it for its grace period), piece length |
| `GET /v0/blocks/{block_id}[?fetcher=…[&range=…]]` | owner device, or a peer holding an open repair job for this block | → `BlockLocation` | Where to fetch a block's pieces, with fetch tickets (see "Restoring a block") |
| `DELETE /v0/blocks/{block_id}` | owner device | → 204, or 200 `{"kept":"in use"}` | Delete a block; its donors are told at their next check-in. A pinned block is kept and nothing is deleted |
| `POST /v0/pins` | owner device | `PinRequest` → `PinResponse` | Keep blocks from being deleted for a while (see "Pins and snapshot swaps") |
| `POST /v0/blocks/{block_id}/repair-placement` | the device holding the repair job | `RepairPlacementRequest` → `Placement` | **Repair:** targets for the regenerated pieces only |
| `POST /v0/blocks/{block_id}/repair` | the device holding the repair job | `RepairCommitRequest` → 204 | **Repair:** record where the regenerated pieces went |
| `POST /v0/repairs/{job_id}/failed` | the device holding the repair job | `RepairFailedRequest` → 204 | **Repair** (agents from 0.2.49): give a job back before its lease runs out, and say why (see "Giving a job back") |
| `POST /v0/moves/{id}` | the device holding the move job | `MoveCommitRequest` → 204 | **Moves:** a piece is now on its new holder |
| `POST /v0/recovery/claim` | backup device | `ClaimRequest` → `ClaimResponse` | Replay commits the coordinator's restored database lacks (see "Recovery mode") |
| `POST /v0/snapshots` | owner device | `SnapshotRecord` → 201 | Record a snapshot pointer |
| `GET /v0/snapshots` | owner device | → `SnapshotList` | List the account's snapshots |
| `PUT /v0/snapshots/{id}` | owner device | `SnapshotSwap` → 204 | Point a snapshot at a rewritten header (see "Pins and snapshot swaps") |
| `DELETE /v0/snapshots/{id}` | owner device | → 204 | Remove a snapshot pointer |

Notable fields beyond the basics (the crate has the full lists):
- `DeviceSummary`: `leaving_since`, `limits` (bandwidth limits it last reported), `serve_kbps` (how fast it serves other accounts' devices), `client_version`.
- `BlockSummary.piece_len`, so repack can tell what deleting a block frees.
- `ChallengeResult`: `result` is `pass`, `fail` or `void`, and `class` is what counts (see "Storage checks").

## Flows

### Signing up

`POST /v0/accounts` creates an account with its first device.
- **Invite only:** `CreateAccountRequest.invite` must be a valid invite code from the operator. Without one the answer is 403 "sign-up is by invite only"; a wrong, used-up or expired code is 403 and counts as a failed attempt (see "Rate limits"). An invite may carry a starting bonus allowance.
- 409 if the device is already registered or the email already has an account.
- The optional `recovery_code` sets the account's first recovery code at once.

### Check-in

Every device checks in every `next_checkin_secs` (300 s). Placement only uses donors seen in the last two intervals.

- **The request** reports the device's free and offered space, how to dial it (`dial`), pieces deleted since `delete_pieces` asked (`deleted`), its agent version, whether it does repair duty (`peer_repair`), its bandwidth `limits` right now, measured piece `transfers` (at most 200 reports; more are ignored, and so is a report of more bytes than its transfers could carry: 1 GiB + 1 MiB each) and what it knows of its internet connection (`net`). From agent 0.2.51 also `share`, `trim_ready` and `trim_waits` (see "Sharing less than the backup needs").
- **Bounds on the request.** None refuses the check-in, so a device never looks offline for them:
  - at most **5,000** `deleted` acknowledgements are applied; the rest stay queued, are listed again and acknowledged again;
  - `dial` keeps at most **64** `ip:port` addresses (each a valid socket address of at most 64 characters) and a relay URL only if it is `http(s)://` and at most **256** bytes; the rest is dropped;
  - `offered_bytes` counts up to **64 TB**, and `free_bytes` up to `offered_bytes`;
  - at most **20** `trim_waits` are read, and entries that aren't well formed are skipped.
- **The response** carries:
  - `observed_ip`;
  - `delete_pieces` (at most 1,000 at a time). Never a piece the device is recorded as holding: such an order is stale (the piece came back to it by a move or repair) and is dropped;
  - `challenges`, `repairs`, `reconcile`, `moves`, `pending` and `standing` (see the flows below);
  - `shortfalls` and `trim`: open cases of sharing less than the backup needs, and this device's order, if there is one (see that section);
  - `min_agent_version`: the oldest agent version the coordinator wants. An older agent checks for an update now; it isn't enforced;
  - `relays`, Sparepact's own iroh relays to use next to iroh's, and `relay_token`, the token they want (sent only with relays);
  - `device` (`DeviceRoles`: `account_id`, `can_backup`, `can_donate`): the device as the coordinator has it. A device moved to another account by an admin learns it here. From agent 0.2.43 the agent then takes the new account and turns its own backups off (its backups are encrypted with the old account's key and stay there), and restarts on it;
  - `speed_cap` (`SpeedCap`: `up_kbps`, `down_kbps`, `until`, `reason`), only while an admin's cap runs. From agent 0.2.43 the device uses the lower of it and its user's own limit, never below the floor (2 Mbps while donating, 1 Mbps otherwise); its user's own restores stay uncapped. Its reported `limits` show the result.

  All of them are signed with the reply (see "Signed replies"). Older agents ignore fields they don't know.

### Instant push (from agent 0.2.45)

Between check-ins a device keeps one signed `POST /v0/wait` open, so an admin's change reaches it within seconds instead of at the next check-in.
- **The answer carries no instruction.** 200 `WaitReply { checkin: true }` only means "check in now"; the change itself comes in the signed check-in reply. A forged or replayed answer can at worst cause one extra check-in, and the agent leaves at least 10 s between an early check-in and the one before.
- **204** after the hold time (`SPAREPACT_WAIT_SECS`, default 50 s) with nothing new: the device opens the next wait at once.
- **No change is lost:** a change made while no wait is open is kept until the device's next check-in, and the next wait it opens answers 200 at once.
- **One wait per device:** a newer wait answers the older one **409**. A removed device's wait is refused like its check-in (401, or 410 with the signed removal).
- **A wait is not being online.** Only check-ins count for presence, stars and uptime.
- **What wakes it:** the admin changes that check-in replies carry (pauses, speed caps, update now, moves, removal, stars, allowances, grants, strikes, warnings, storage checks, suspension and deletion). An account-wide change wakes every device of the account.
- **Failures are harmless:** check-ins keep their own schedule. The agent backs off 5, 30, then 60 s (up to a fifth more), waits an hour after a 404 (a coordinator without `/v0/wait`), and logs failures only at debug level. Waits draw from their own rate budget.

### Storing a block

1. The owner encodes the block into 16 pieces (`sparepact-core`).
2. `POST /v0/placements` with the block ID, kind (`data` / `tree`), piece length (1 byte to 1 GiB), and `piece_hashes`: the 16 piece hashes in index order. The coordinator signs them into the store tickets, so donors accept only these pieces. Sent at all, they must be exactly 16 valid hashes (400 otherwise). Without them the targets carry no tickets and donors refuse the pieces.
   - The response gives 16 targets: device ID, dial info and ticket per piece index.
   - Refused: 403 from a donate-only device, while the account is frozen, while an admin paused this device's backups, or over the allowance (see "Standing"); 409 if the block is already committed, or if its ID belonged to a deleted block (IDs are never reused; agents always make a new random one); 503 if not enough donors are eligible.
   - `repack: true` marks a block written by repack, which frees older blocks soon after: it may take the account up to 80 MiB (`used` as counted under "Standing") over its allowance.
3. The owner sends each piece to its target over iroh (piece protocol STORE). The donor checks the ticket and the piece, stores it, and replies with a signed receipt.
   - **A target that can't be reached:** `POST /v0/placements` again with `replace` (the indices that couldn't be sent) and `exclude` (devices this run couldn't reach). Only those indices get new targets and tickets; the others keep theirs, and count against the placement limits. The allowance isn't checked again, but a freeze or an admin's pause of the device's backups refuses it (403), as for a new placement. 409 if the block has no current placement or is already committed, 400 for duplicate or out-of-range indices or all 16, 503 if no eligible donor is left. `exclude` (at most 256 devices) also works on a block's first placement.
4. `POST /v0/blocks/{id}` with all 16 `{index, device_id, piece_hash, receipt, nonce}` and the block's `footer_digest`. The coordinator checks every receipt against its donor's key and that the donor is the one placement chose. An unused placement expires after an hour.
   - `piece_len` must be from 1 byte to 1 GiB and the same as the placement was made for (400 otherwise).
   - When credit is enforced, the allowance is checked again, one commit per account at a time, so blocks placed together can't all commit past it: 403 "over your allowance…" (a repack block keeps its margin).
   - 409 for a deleted block's ID.
   - 400 if reconcile told one of the donors to delete that same piece in the last 7 days (see "Recent delete orders").
   - **`footer_digest`** (from 0.2.50; required once that is the minimum version) is what the 16 footers have in common: BLAKE3, in hex, of `sparepact-v0-footer-digest\n`, the magic, the format version, suite, data shards, parity shards and reserved byte (one byte each), then stripe length, block ID, nonce prefix, sealed length and payload length as the footer has them.
   - **201 `{"ownership": {committed_at, signature}}`:** the coordinator's signed word that this account committed this block. The agent keeps it in its journal, for a recovery claim (see "Recovery mode"). It is signed with the coordinator's key over the lines below, one per piece in index order at the end; `-` stands for a missing digest.

```
sparepact-v0-ownership
{account_id}
{block_id}
{committed_at}
{kind}
{piece_len}
{footer_digest or -}
{index} {device_id} {piece_hash}
```

### Restoring a block

`GET /v0/blocks/{id}?fetcher=<endpoint id>` returns each piece's holder, dial info, hash and a fetch ticket. The owner fetches any 10 valid pieces and rebuilds the block.

- **`fetcher`** is the iroh endpoint ID that will connect to the holders (64 hex characters, else 400). It need not be the device ID: a command-line restore may use a one-off endpoint.
- **`footer_digest`**, if the block has one: the agent refuses a piece whose footer doesn't match it, on arrival. Without it (blocks stored by older agents) nothing but agreement between the pieces shows that a holder changed the fields all footers share.
- **Agreement** (agents from 0.2.49): the agent rebuilds only from 10 pieces whose footers agree on the shared fields. A piece outside the largest agreeing group doesn't count towards the 10, and a spare is fetched for it.
- **Without `fetcher`** the reply has no tickets and nothing is charged. Agents use this to learn a block's piece length.
- **Ranged fetch:** `&range=<start>-<end>` asks for payload bytes `[start, end)` of every piece, with `start < end ≤ piece_len − 105` (400 otherwise, and 400 without `fetcher`). Each piece then carries a `range_ticket` instead of a `fetch_ticket`, and `BlockLocation.range` echoes the range.
- **Download cap:** a request with `fetcher` from the block's own account is charged to its download cap. A range is charged its share; one fetcher is charged for one block at most once per ticket lifetime. It's not charged while the device holds an open repair job for the block, and a peer repairing someone else's block is never charged. Over the cap the answer is **403** "download cap reached…", saying when file data can be downloaded again. Folder listings (`tree` blocks) still come from their own allowance, so backups and prune carry on. Fields in `Standing`:
  - `downloaded_bytes`, the last 30 days;
  - `download_cap_bytes`: 1.5 × `used_bytes`, at least 5 GB, plus `download_extra_bytes` granted by an admin;
  - `download_frees_at`, when the oldest counted download stops counting.
- **Speed hints:** each piece may carry `speed_kbps`, how fast its holder served the fetching device in the last 30 days (median of that device's own transfer reports), or, without those, the holder's typical serving speed. Absent when nothing was measured. The agent fetches the 10 it expects to arrive first, starts a spare from another holder when a piece fails or is late, and keeps the first 10 verified pieces.

### Who may change the backups

`POST /v0/blocks/{id}`, `DELETE /v0/blocks/{id}`, `POST /v0/pins` and `POST`/`PUT`/`DELETE` on `/v0/snapshots` answer **403** to a donate-only device (from coordinator `14652e6`, 2026-11-20). A donate-only device never holds the account's key, so it has no reason to, and a device moved between accounts can't touch the new account's backups. Reading (`GET /v0/blocks`, `GET /v0/blocks/{id}`, `GET /v0/snapshots`) stays open to the account's devices.

### Deleting

`DELETE /v0/blocks/{id}` deletes the block. Each holder gets the piece in `delete_pieces` at its next check-in, deletes it, and lists it in `deleted` on the following check-in. A block that is pinned answers 200 `{"kept":"in use"}` and nothing is deleted.

**A deleted block's ID is retired for good**, as are the IDs of every block of a deleted account. Placements (with or without `replace`), commits and recovery claims refuse it: 409 "this block ID belonged to a deleted block; use a new one". So a donor told to delete a piece can never be holding a new block's piece under the same ID.

### Pins and snapshot swaps

- **Pins:** a backup about to reuse blocks that only an older snapshot reaches pins them with `POST /v0/pins` (`block_ids`, `secs`), so no prune on any of the account's devices deletes them before its own snapshot is saved.
  - Limits: at most 1,000 blocks, for 1 s to 7 days; 400 outside them or for a malformed block ID.
  - The reply lists `pinned` (the account's blocks, pinned until at least now + `secs`) and `missing` (not stored for the account).
  - Pinning and deleting a block take the same lock: a block is either pinned or reported missing, never deleted after the answer.
- **Snapshot swap:** repack points a snapshot at a rewritten header with `PUT /v0/snapshots/{id}` and `SnapshotSwap {expected, header}`. It succeeds (204) only if the snapshot still points at `expected`; its ID, time and folder tag stay.
  - 409 if it points elsewhere now, 404 if the snapshot is gone, 400 if the new header's block isn't stored for the account or the header is malformed.

### What a snapshot header proves

A snapshot record names a place in a block, and the header there is encrypted. That alone doesn't show who wrote it: a backed-up file's bytes are encrypted with keys from the same master key, so a coordinator could point a snapshot at a file made to look like a header.
- **`proof`** (agents from 0.2.51) is a field in the header: a keyed BLAKE3, with a key derived from the master key, over all its other fields. The header names the top folder by its hash, and every folder names its files and folders by theirs, so the proof covers the whole backup.
- **A wrong proof,** or a right one listed under another time or folder tag: the agent shows the snapshot as not genuine. It is never restored, never used as the base of a new backup, and while it is listed nothing of its folder is deleted.
- **No proof** (made by an older agent, or rewritten by one): listed, and restoring it asks first, because it can't be confirmed. Once a folder has a backup with a proof, newer ones without count for nothing: no new backup is based on them and they replace nothing. They aren't deleted for it either, since they can be the real work of an agent that went back to an older version: they go when a later backup with a proof is complete and has replaced them for as long as versions are kept.
- Older agents ignore the field.

**A folder is a path on one device.** Two devices of an account that back up the same path have the same folder tag. The agent keeps their histories apart by the device named in the header: each device's newest backup and newest complete backup of a folder are kept, whatever the other one does. A snapshot that names no device (agents before 0.2.25) is kept, and holds back no other. One whose header can't be read is kept too, and then no block of the account is deleted, unless the agent read it before and a later complete backup of the same device that can be read has replaced it. One that can't be read never replaces another: an older one may be the last that can be restored.

**A restore pins the blocks it reads** (`POST /v0/pins`, for an hour, renewed every 15 minutes while it runs, and tried again within seconds if that fails), so it can finish even if the backup is deleted meanwhile. If the device sleeps for longer than that and a pinned block comes back as `missing`, a restore that fails says that the backup was deleted meanwhile. There is no call to end a pin early.

### Sharing less than the backup needs

From agent 0.2.51 (docs/research/storage-rules.md). An account that shares less space than its backup needs gets time to share more. After that, what doesn't fit is deleted, once a person at Sparepact has approved exactly what goes. The coordinator doesn't know folder names or which blocks belong to which backup, so a device of the account works out the plan and does the deleting.

**What a device reports** at check-in:
- `share` (`ShareReport`): `set_bytes`, the space set on all its drives; `away_bytes`, how much of that is on drives that are offline; `lost_bytes`, a running total of space given up on a drive while it was offline. So the coordinator can tell a choice from a broken drive. Without it (older agents) every drop counts as a fault, which gets the longer time. The first report only sets the starting point.
  - `drives` lists every drive (`ShareDrive`): `id`, 16 hex characters that stay the same for as long as the device shares the drive, also at another path; `set_bytes`; and `away`, whether it is offline. So a drive that is lost and another that is added at the same time don't cancel out. The ID is a hash of a random one the device keeps, never made from a path or a name.
  - The totals stay, and must be the sums of the list. A list that doesn't add up, has more than 64 drives, or names one twice counts as no list (`ShareReport::listed`). A device with more than 64 drives sends none. Without a list, every drop counts as a fault.
  - `set_bytes` 0 without a list, from a device that sent one before, means that all its drives are gone.
- `trim_ready`: it has the account's key and can carry out an order.
- `trim_waits`: for each open case, what stops it from planning or deleting for now, as a code (`why`), and until when if it knows.

**A case** (`Shortfall`, in every check-in reply and `GET /v0/account`) says why (`cause`: `choice` or `fault`), how far it is (`state`), that nothing is deleted before `not_before`, and how much the account keeps in any case (`keep_bytes`). `waiting_for` is a code for what it waits for. A code or state a device doesn't know gets a general text. With `practice: true` the rule is only tried out: devices plan and report, but show the user nothing, and there is never an order.

**The steps:**
1. **Before the user shares less,** the app asks `share-preview`. `set_bytes` is the space on all the device's drives after the change (none: the device goes), and `lost_bytes` how much of what is given up is on drives that are offline. If the backup won't fit, the app says so and does nothing until the user confirms.
2. **While the time runs,** any device can share more, say which folders to keep (`keep`), or say it wasn't them (`dispute`).
3. **The plan.** When a case has `plan_wanted`, the device sends a `TrimPlan`: snapshot IDs only.
   - `versions`: old versions, oldest first. The device that sends the plan deletes all of them.
   - `folders`: then whole folders, the largest first and the ones to keep last, each with the device that has to delete it.
   - It stops at the first point where what stays fits `keep_bytes`, give or take 80 MiB or 1%, whichever is more. What stays is counted from the blocks the remaining snapshots need, because folders share blocks.
   - `kept_at` is the case's value from when planning started. `keep` changes it, so a plan made before the user's choice is refused.
   - An account can have several open cases, each with its own plan. The app sends `keep` to all of them.
   - Limits: 10,000 snapshots and 2,000 folders. A device that can't read a backup, or can't tell whose it is, sends no plan and says why.
4. **The order.** After the approval each device gets its own part as a signed `TrimOrder`. `snapshots` is exactly what may go. `whole_folders` names each folder that goes entirely, by its newest snapshot in the plan. The devices can do their parts in any order.
5. **Start.** Just before deleting, the device asks `start`. The coordinator checks everything again and answers with the same order, or 409: then nothing is deleted. For a day after a start it gives the same answer, so a device that was interrupted can go on.
6. **Done.** The device reports how many it deleted, or `refused` with a code. It repeats this until the coordinator has it, and never carries out the same order twice.

**The device's own checks.** It carries out an order only if all of these hold:
- the signature, account and device are right and the order hasn't expired;
- it has known about the case for at least 3 days, or 30 for a fault, by its own clock and the coordinator's;
- it planned this list, or would plan it now. No folder in it belongs to another device of the account, and no folder that stays loses its newest backup;
- no folder that goes was backed up since the plan;
- leaving the last thing on the list in place wouldn't fit;
- the coordinator still lists this device's own newest backups (if not, its database looks restored from an old copy);
- recovery mode is off and has been for 7 days, `credit_enforced` is true, and for a choice this device is said to have made, it knows of one;
- no backup, cleanup or app task is running on it, and no other order was carried out in the last day;
- its own notes are whole. If they are damaged or gone, it waits: up to a week for the notes about orders, and until the folders' next backup for the notes about those.

What passes by itself is waited out and reported in `trim_waits`. Anything else is refused. Only snapshots are deleted, never files on the device. A folder that goes entirely isn't backed up again until the user says so. If an order ends early, a folder that still has its newest backup is backed up again at once. While a case is open, old versions aren't trimmed for being over the allowance.

`trim_waits` can also hold the code `cleaning`: what is too much is only left over from deleted versions, and the daily cleanup takes it within a day or two. No plan is needed then.

**What the signature doesn't do.** It doesn't protect against a hacked coordinator, which has the key that signs. Such a coordinator could destroy backups without this feature too: it can tell donors to delete pieces, or drop its records. The checks above protect against mistakes, old plans and restored databases, and keep an order from being a quick way to delete. The signature is over these lines:

```text
sparepact-v0-trim
{id}
{shortfall_id}
{account_id}
{device_id}
{cause}
{keep_bytes}
{issued_at}
{expires_at}
{list(snapshots)}
{list(whole_folders)}
```

joined with `\n`, without one at the end. The five texts are written as `{length in bytes}:{text}`. `list` is the BLAKE3 (hex) of the number of entries, `\n`, and then each entry written the same way.

### Storage checks

At a check-in, the coordinator may include challenges. Each names a piece the device holds and a byte range of its **payload** (the piece file minus its 105-byte footer). The device returns those bytes with their BLAKE3 tree path (a `bao` slice), and the coordinator verifies them against the piece hash recorded at commit. Answers are never rate-limited.

Each result has a **class** (`ChallengeResult.class`), which is what counts (docs/research/stars-and-penalties.md):

| Class | When | Effect |
|---|---|---|
| **pass** | The proof verifies | |
| **availability** | No answer or late; or the answer has `unavailable: true` (the piece's storage location is offline, e.g. an unplugged drive); or the device reports the piece unavailable or missing (reconcile) after the check was issued | Never a star. The same piece is re-checked: at the next check-in after a late or missing answer, and once the piece is available again after it was reported unavailable or missing. Many in a day pause new pieces for the device. An offline drive's piece is marked unavailable, and the device is asked to reconcile |
| **durability** | The device says it doesn't hold the piece, or the proof doesn't verify; or a re-check is late again, or is reported unavailable or missing again ("…, twice") | The piece is lost (repair starts) and a **burst** of extra checks follows (`CheckinResponse.challenges` may hold several) |
| **void** | The block was deleted, or the piece stopped being the device's to prove for another reason (e.g. moved or repaired elsewhere) | None |

**Reporting a piece away doesn't void its check.** Reconcile settles every open check on a piece it marks unavailable or missing at once, on the coordinator's clock, as above. Answering such a check afterwards gets **409** "challenge already answered or expired". A drive that was unplugged and comes back, and stays back, costs no star: the pieces whose checks it missed are re-checked once and pass. A drive that is offline again at that re-check gets durability for the piece (lost and repaired, with a burst on the rest). If a plain page (no `offline_since`) leaves out a piece whose regular check is open, the piece is a self-reported loss and a burst starts.

**Which piece is checked.** A random one the device holds, but pieces listed again after being unavailable and not proven since come first, in random order (see "The offline grace").

**A burst** is judged when its checks are done. While pieces it hasn't checked yet are only unavailable, it waits for them (or for the offline grace) instead of being judged early. A burst check settled as availability is not a check done: its re-check belongs to the same burst and counts there, and is durability if it is late or unavailable again. If the piece is lost before the re-check (reported missing, or away past the grace), it counts as missing in the burst, once. If the device leaves or is removed first, every unchecked one counts as missing; so does an unanswered burst check.
- **Minor** (few missing): no strike.
- **Strike:** more than minor.
- **Removal:** half or more missing, or a strike while one is active. The device loses its donor role: a donate-only device is removed; a device that also backs up keeps backing up but never donates again.

**Standing** (`CheckinResponse.standing`, `GET /v0/account`):
- **Stars:** earned from days donating and 30-day uptime, minus active strikes, minimum ★1.
- **Strikes** wear off together after a clean period.
- **Warnings:** a star doesn't drop for low uptime until a warning period has passed. `source` says where a warning comes from: `uptime` (absent from older coordinators, and meaning the same), `sparepact` (given by an admin: it becomes a strike when due, whatever the uptime, unless an admin clears it) or `both`.
- **Pinned:** `pinned` (`{until}`) while an admin has set the stars by hand; `stars` and `earned` are that level, and the automatic rules don't move it until then.
- **Frozen:** a strike with no star left to take refuses new placements (403). Restores, repair and donating carry on.
- **Paused devices** get no new pieces, either for missed checks (until they're answered again), for self-reported losses (for a while), or because an admin paused their donating (`reason` starts "paused by Sparepact:", and `by_sparepact: true` from coordinators with P3). An admin's pause has an `until`, or none ("until Sparepact lifts it") only when every device of the account reports 0.2.44 or later.
- **Backups paused:** `backups_paused` lists the account's devices whose new backups an admin paused (`device_id`, `until`, the admin's `reason`); their placements answer 403 until then.
- **Unlocks:** the backup-device limit (enforced when linking) and the ratio.
- **Credit** (docs/research/credit.md):
  - `used_bytes` is the download size of the account's backups (piece length × 10 per block);
  - `allowance_bytes` = credited donated space ÷ the ratio + any admin bonus (`bonus_bytes`);
  - `credited_bytes` is, for each donating device: what it holds for others, plus its free space up to twice that (at least 1 GB) and never more than it still offers; × its uptime (nothing below the floor), × its 14-day ramp. Across the account, free space counts only up to twice what all its donating devices hold together (at least 1 GB, once for the account, not per device); the devices with the best uptime × ramp use that up first. Free space is self-reported, while held pieces are the coordinator's own storage-checked record, so space nobody has used yet earns little.
- **Placement over the allowance:** `POST /v0/placements` for a new block that doesn't fit is refused (403, "over your allowance…"), and so is its commit if the account no longer has room by then (see "Storing a block"). Repairs, moves, restores and deletions never are. This is the setting `credit_enforce`, on by default; an admin can turn it off.
- **The network is nearly full:** at 90 % (a setting; again below 2 points less) `POST /v0/placements` for a new block answers 503 ("the network is nearly full…") for every account, with credit on or off, and `network_full_since` is set. Finishing a block already admitted, repairs, moves, restores and deletions carry on; a repack's new blocks wait too. Full = pieces held ÷ (pieces held + free space); free space is claimed, so one account's counts up to 2 TB.
- **Over the allowance:** `over_since` and `grace_ends` are set; after the grace the agent prunes old versions and deleted files (never a folder's latest backup).
- **Download cap** fields: see "Restoring a block".

All thresholds and timings are coordinator settings.

### Email address

Only while the coordinator has a mail host; otherwise the three calls answer 503 and `GET /v0/account` has no `email`.

- **`email`** in `GET /v0/account`: `hint` ("m...@example.com", never the whole address), `confirmed`, and `required` (new blocks are refused with 403 "confirm your email address first…" until it is confirmed; restores and repairs never are). `required` is a coordinator setting, off for now.
- **`POST /v0/email/code`** emails a new six-digit code and answers `hint` and `expires_at`. It works for 30 minutes and 5 tries, and any older code stops working. At most one a minute and 5 a day per account, whatever address they go to (429). 409 once the address is confirmed.
- **`POST /v0/email/confirm`** (`code`): 204; 403 for a wrong, expired or used-up code. Every try counts.
- **`POST /v0/email`** (`email`) corrects an address that isn't confirmed yet, from a backup device if the account has one. A confirmed address is changed only by the operator (403): warnings about the account go there, so a stolen device mustn't redirect them.

### Reconcile

A donor tells the coordinator what it **actually** holds, so that lost pieces and leftover ones are found without waiting for a storage check to land on them. It does this at startup, when a storage location goes offline or comes back, and whenever a check-in response sets `reconcile`. The coordinator sets it once per reconcile interval (a setting, hourly by default) and when pieces of the device were marked lost for being away since its last reconcile.

- **Size:** a page may list at most **10,000** pieces (400 above it); agents send about 5,000, well inside the 1 MiB body limit.
- **Pages:** each `ReconcileRequest` covers the block IDs in `(after, through]` (open at either end when null) and lists every held piece in that range with when it was stored. Pages split only between blocks and together cover every block ID, so the coordinator compares each page on its own. A donor holding nothing still sends one open page. `reconcile_pages` in the protocol crate builds them. Block IDs compare as plain byte strings (lowercase hex, so byte order is numeric order); a coordinator storing them in SQL must compare with byte-order collation (Postgres: `COLLATE "C"`), or it may disagree with the device about which page a block is in.
- **Comparing one page:**

| Coordinator expects it here | Device lists it | Result |
|---|---|---|
| yes | yes | nothing. A piece only marked unavailable counts again (but isn't proven by it, see "The offline grace"), and so does one lost for a reason a listing can undo: the device was away, its drive was offline, it reported the piece missing, or it wasn't seen at recovery. A piece lost to a failed check, a penalty or the device's removal stays lost: listing it proves nothing. If it was lost because the device was away, a `returned` event is recorded |
| yes, not yet lost | no | **lost** (self-reported: no strike under the penalty policy). With `offline_since` set, **unavailable** from that time instead, and lost after the offline grace (see "The offline grace") |
| yes, already lost | no | stays lost for repair; no self-reported loss |
| no: the block exists but this piece now belongs to another device | yes, old, and no open placement for it | in `delete` (already rebuilt or moved elsewhere) |
| no | yes, but its upload is still open (a placement for it exists) or it's younger than the orphan window | left alone (`kept`): its block's commit may still be on its way |
| no, and the coordinator has no record of the block | yes, old | in `delete`, but only up to a safety limit per reconcile; the rest are `kept` and shown on the status page. Guards against mass deletion if the coordinator's database were ever restored from an older copy |

The device deletes what's in `delete` and frees the space, except (from 0.2.50) a piece it has stored or signed for again since it listed it. Nothing is acknowledged: if a deletion fails, the next reconcile lists the piece again.

- **Only an active donor's listing changes piece state.** A device that doesn't donate, or whose donor role was removed, gets only the `delete` advice; nothing it lists or leaves out marks a piece found, lost or unavailable.
- **Open storage checks** on a piece it leaves out or reports offline are settled first (see "Storage checks").

**The offline grace** (24 h by default, counted only while the coordinator runs) decides when an unavailable piece is lost, as `drive offline`.
- It runs from when the piece was first unavailable **since it was last proven**. Listing the piece again makes it count again but doesn't restart the grace. If a page hides it again after the grace has run out, it is lost at once.
- A piece is proven by a passed storage check. It also counts as proven after staying listed for an hour (12 check-ins' worth of coordinator uptime) with no check open or owed on it. Its next unavailability then gets a fresh grace, so a drive that is unplugged every night costs nothing.
- A `drive offline` loss counts as a self-reported loss once until the piece is proven again, however often it is listed and hidden in between.

**Recent delete orders.** For 7 days after reconcile puts a piece in `delete`, the coordinator won't record that device as its holder again: an old receipt could otherwise stand in for a copy that is gone.
- Placement, repair and moves don't choose the device for that piece. For a new block, a device with an order for any of its pieces is left out altogether.
- A commit that names it anyway is refused: 400 for a new block, 409 for a repair (ask for a new placement). A move is refused (409) if the order came after the move job was issued; the job closes and a new one follows.
- In a small network this can leave too few donors for a piece for up to 7 days (503).

**A device back from being away:** after the offline grace its pieces were marked lost. Check-in doesn't count them again; it sets `reconcile`. The reconcile counts the listed ones again and leaves the rest lost for repair, without a self-reported loss.

### Repair

When a block's pieces that aren't lost drop to 12 of 16 or fewer, the coordinator gives a `RepairJob` to one of the owner's **backup** devices at check-in (`CheckinResponse.repairs`).
- Only when at least 10 of its pieces can be fetched right now: online holder, not lost, not on an offline drive.
- At most 2 open jobs per device, each leased for 1 hour.

The device:

1. fetches any 10 available pieces (`GET /v0/blocks/{id}?fetcher=…`), checking each against its recorded hash;
2. regenerates the `missing` indices with `sparepact_core::regenerate_pieces`. Nothing is decrypted, so no key is needed, and each regenerated piece is byte-identical to the one that was lost;
3. asks `POST /v0/blocks/{id}/repair-placement` where they go. Placement counts the surviving pieces against its limits, and never picks the repairer, a device that lost one of the block's pieces, or one still told to delete one of them (it can be picked again once it has confirmed the delete). The store tickets carry the hashes recorded at the first commit;
4. uploads them with the piece protocol, as for a new block, collecting receipts;
5. commits with `POST /v0/blocks/{id}/repair`. The coordinator checks each receipt and that each piece's hash equals the one recorded at the first commit, then moves those pieces to their new holders and drops any delete order a new holder still had for its piece.

**Giving a job back** (agents from 0.2.49): `POST /v0/repairs/{job_id}/failed` closes the job at once, so another device can take it without waiting for the lease. 404 if it isn't this device's job, 409 if it is closed or its lease ran out.
- `cause` is `block` (the pieces themselves don't make a valid block), `donors` (too few holders served a good piece), `local` (this device's own trouble) or `other`.
- `devices` names the holders whose pieces were refused, at most 16. It is only shown to the operator and never held against them: a block forged by its owner would name every honest holder.
- What it means for peer repair is under "Peer repair".

If the lease runs out first, the job is offered again, possibly to another device. A device that still holds an old copy of a repaired piece gets it in `delete_pieces` at its next check-in; reconcile is the backstop.

### Moves

A `MoveJob` (`CheckinResponse.moves`) asks the device holding a piece to copy it, as it is, to `target` (piece protocol STORE, with `target.ticket`) and then commit with `POST /v0/moves/{id}` and the target's receipt. The coordinator checks the receipt against the recorded hash and length, moves the piece to the target, puts the old copy in the holder's `delete_pieces`, and drops any delete order the target still had for that piece.
- Jobs come in batches and are leased; an expired one is offered again, possibly with another target. 409 if the job is closed, its lease ran out, or the piece no longer belongs to the device.
- Targets are chosen by placement, counting the block's other holders, never the device the piece leaves, one that lost the block's pieces, or one still told to delete one of them. A piece with no room anywhere waits for a later batch.

Moves come for two reasons:
- **Leaving properly** (below).
- **Spreading:** a device that isn't leaving gets moves for pieces that break the per-device, per-connection or per-account limit (see "Placement"), such as blocks stored when there was no room elsewhere. A piece over the device limit moves now, within the home if need be; a piece over the connection limit moves only to another connection, and one over the account limit only to another account. The owner's own account has no account limit.

### Leaving properly

A donor that wants to stop donating moves its pieces to other donors first (docs/research/leave-and-peer-repair.md), instead of being removed and leaving owners to rebuild them.

1. `POST /v0/devices/{id}/leave` marks it leaving. It comes from the device itself or, for a donate-only device, from another of its account's devices. Another backup device can't be made to leave (403): it is removed with `DELETE /v0/devices/{id}`, which waits 24 h, so leaving can't skip that wait. The leaving device gets no new pieces. Its pieces still count toward block health, so nothing is repaired, and storage checks continue.
2. At each check-in the leaving device gets move jobs for the pieces it still holds.
3. When it holds no pieces and has acknowledged every pending delete, the device is removed with a `left` event, which isn't held against the account.

If the device goes away partway (offline past the grace), its remaining pieces are lost and repaired as usual and the leave counts as `disappeared`. If it comes back still leaving, it carries on. `DELETE .../leave` cancels. Neither works while the account is suspended (403).

### Account security

(docs/research/account-features.md)

- **Recovery code:** 16 random bytes, sent as hex. The coordinator stores only its BLAKE3 hash. Agents give it to the user inside a **recovery kit** (one line, `SPR1-…`), together with the master key, which never leaves the user's hands. A donate-only device may set it only when the account has no backup device.
- **Recovering:** `POST /v0/recover` with the code joins a new device, past the backup-device cap. Unless `keep_devices`, every other device is removed at once. The code is replaced by `new_recovery_code`, and changes requested by removed devices are cancelled.
  - 403 if the code fits no account (it counts as a failed attempt), 400 for a malformed code or a new code equal to the old, 409 if the key is already registered.
- **Pending changes:** removing another backup device (24 h), replacing the recovery code (24 h) and deleting the account (7 days) wait out a delay as a `PendingChange`.
  - Every device of the account sees them in `CheckinResponse.pending` and `GET /v0/account`.
  - Any of those devices except the one being removed can cancel: `DELETE /v0/pending/{id}`.
  - A device that is removed, or leaves, takes its own requests with it.
  - The device being removed can't make link codes (403), and codes it made before stop working, so it can't add a device to cancel its own removal. A removed device's unused codes stop working too.
  - The same goes for devices it **brought in**: linked with its code, or with a code of a device it linked, and so on. What counts is when the device being removed made the first link of that chain: at most 14 days before the removal was requested, or since. They can't cancel the removal or add devices, and their unused codes are deleted. Devices linked before 2026-12-23 have no such record and aren't held back.
  - A change an admin started can only be cancelled by an admin (403).
- **Moved-in devices:** a device an admin moved into an account stores other people's pieces there and nothing more. It gets 403 when it makes a link code, cancels a change, removes another device or makes it leave, sets the recovery code, or lists the account's blocks or snapshots, and 404 when it asks for one of its blocks. It can still remove itself or leave. Moving it back to the account it first came from lifts this. The move cancels open changes about the device or requested by it, and deletes its unused link codes.
- **Deleting an account:**
  - During the 7 days the account works normally, and its donating devices leave properly. A backup device stays even once empty. A cancel stops the leaves. If an admin started the deletion, neither it nor any device's leave can be cancelled by the account (403).
  - Then its blocks are deleted (holders are told at check-in), along with its snapshots and recovery code. Its devices are removed, and other people's pieces still on them are repaired.
  - Email, device names and addresses are cleared.
- **Suspended account:** the operator can suspend an account. Its backups, restores (including listing and fetching its own blocks and snapshots) and account changes then answer 403 with the reason: link codes, device removal, the recovery code, account deletion, cancelling pending changes, leaving and cancelling a leave, recovery claims. Its devices keep checking in, answering storage checks and storing other people's pieces.

### Recovery mode

After an admin restores the coordinator's database from an older dump, they switch on recovery mode (docs/research/piece-map-recovery.md). `Health.recovery_until` says until when.

- **Starting it** asks every donor to reconcile at its next check-in.
- **While it is on**, reconcile:
  - keeps held pieces of blocks the database doesn't know, instead of deleting them, and records who holds them and since when. Only an active donor's listing is recorded;
  - does the same for blocks stored or adopted since the recovery began: a surplus piece of one may be the real piece of another account's block;
  - counts no self-reported loss for expected pieces that aren't listed, since the donor may have deleted them on the coordinator's own orders since the dump.
- **Claims:** an owner's backup device replays what it committed since, from its own journal, with `POST /v0/recovery/claim`: blocks (the commit as sent, receipts included) and snapshots, at most 100 of each per request.
  - A block is adopted only if all its receipts verify, every donor is known, donors were seen holding at least 10 of its pieces, and its ID wasn't retired (a deleted block isn't adopted again). Pieces nobody was seen holding are marked lost, for repair. A snapshot is adopted only if its header's block is the account's, so blocks are claimed first.
  - **Whose block it is.** `ClaimedBlock.ownership`, the token from the original commit, settles it: if it was signed before the recovery began and matches the account and the claimed commit, the block goes to that account, even if another one claimed, stored or deleted it earlier in this recovery. Blocks committed by agents before 0.2.50 have no token, and then the donors' reports have to carry the claim:
    - pieces on the claimant's own devices don't count where placement wouldn't put them there, and pieces on one other account count only up to placement's limit per account;
    - a claim that rests on the claimant's own devices waits if other donors hold 10 or more different pieces of that block;
    - a block that a second account claims too is **contested**: it answers `wait: another account claims this block too…` until the operator decides (`recovery contested`, `recovery give <block> <account>`).
  - A block adopted without a token can't be deleted while the recovery runs: `DELETE` answers 200 `{"kept":"recovery mode"}`.
  - Adopted blocks count toward the account's allowance at once. A claim over it isn't refused, but its pieces aren't spread to more devices while the account is over.
  - The reply counts what was adopted or already present and lists what wasn't, with a reason.
  - 403 when recovery mode is off, for a donate-only device, for an account created after recovery began, or while the account is suspended (the operator lifts the suspension first if its blocks should be kept).
- **Block IDs donors hold older pieces of** can't be taken by a new backup: placements answer 409, and a commit whose donors reported such pieces since its placement answers 400. Agents always make a new random ID, so this never meets an honest backup.

### Rate limits

Every call by a registered device draws from a per-device budget for its kind: check-ins, waits, placements, commits, reconcile, deletes, snapshots, link codes, account changes, reads.
- Pins, recovery claims, snapshot swaps, and a shortfall's `plan`, `start` and `done` count as commits. Its other calls and `share-preview` count as account changes.
- Storage-check answers are never limited.
- Sign-up, linking and recovery draw from a per-address budget.
- Over budget, the answer is **429** with `Retry-After` (seconds); agents wait and retry. Budgets are coordinator settings and generous by design.

**Failed attempts:** 10 wrong link codes, invite codes or recovery codes from one address within 10 minutes make further attempts from it answer **429**, without `Retry-After`, until the window passes.

### Peer repair

When a block is due for repair and **none of its owner's backup devices has been online for the offline grace**, the coordinator gives the job to an eligible donor of another account instead (`RepairJob.peer = true`). A backup device that never checked in counts as away from when it was added. It's the same flow as owner repair: regeneration needs no key, and the commit requires each rebuilt piece to have the original hash.

- **Eligible:** the device sends `peer_repair: true` in its check-ins, donates, isn't leaving or paused from peer jobs, and has had no storage check fail for missing or bad data in 30 days. And either:
  - its account is ★3 or more; or
  - while fewer than a set number (default 5) of ★3+ devices are online for repair duty: past the minimum age and with high 30-day uptime (settings).
- **Limits:**
  - a device gets a peer job only when it has no open job;
  - the repairer may `GET` only the block of an open job it holds, and is never charged for it;
  - placement never puts the rebuilt pieces on the repairer;
  - three failed jobs in a row pause it for 24 h. A job fails when its lease runs out, when a rebuilt piece doesn't match its recorded hash, or when it is given back for `local` or `other`. Giving one back for `block` or `donors` isn't a failure for the first 3 in 24 h; after that it is;
  - a device that gave a block back isn't offered it again as a peer job until the block's live pieces change.
  - The work is recorded for future credit.
- **Quarantine:** when devices of 3 different accounts have given a block back for `block` since its live pieces last changed, peer repair stops for that block. Its owner's devices still get jobs for it. It ends when the block's live pieces change (a repair, a move, a loss or a return) or an admin lifts it. Leases that ran out don't count towards it.
- **Handover:** there is never more than one open job per block, so an owner coming back takes over at the next job.

## Placement (DESIGN.md §4)

Placement, repair placement and moves pick from donors that:
- donate, aren't removed or leaving, and were seen in the last two check-in intervals;
- aren't paused;
- have a 30-day uptime of at least the credit floor (a setting, 50 % by default);
- have room for the piece;
- for a placement, aren't in its `exclude`.

**A connection** is the device's check-in address if that is public. Otherwise it is the smallest public address among its `dial.direct_addrs` (IPv4 first), else the check-in address. IPv6 counts by /64. **An area** is the connection's IPv4 /16 or IPv6 /32.

**Production profile:**
- never on the owner's own devices;
- at most 1 piece of a block per device, 1 per connection and 3 per area;
- at most 2 per account other than the owner's, so destroying a block (7 of 16 pieces) takes at least 4 accounts working together;
- at most 3 on devices below 80 % uptime;
- at most 2 on devices in probation (their first 14 days);
- among the donors these allow, a weighted random choice by free space × uptime × measured speed. Free space is self-reported, so it counts only from 1 GB up to 2 TB: a device claiming more gets no more pieces than a large honest drive. The speed weight comes from the owner's own transfers to that donor, against the owner's median; it is 1 without data and between 0.5 and 2 otherwise.

**Dev profile:** pieces may go on the owner's own devices, and only a per-device cap, an optional per-connection cap and a per-account cap (other accounts only) apply. When the donors can't meet the connection cap, placement goes ahead without it, and spreading moves fix it once there is room. The per-account cap is 6 unless set lower (`SPAREPACT_MAX_PIECES_PER_ACCOUNT`, 1 to 6): with 7 of 16 pieces, one account could destroy another's block. The coordinator refuses to start with 7 or more; `off` removes the cap, for a lab with one owner. The live alpha runs the dev profile with at most 6 pieces of a block per device, per connection and per other account.

## Piece protocol (device to device, over iroh)

ALPN `sparepact/piece/0`, one bidirectional stream per request. iroh authenticates both ends: a device's endpoint ID is its device ID, and a fetcher may also be a one-off endpoint.

```
request:  op (1 byte) | header length (u32 LE) | header JSON | [piece bytes, STORE only]
reply:    reply length (u32 LE) | reply JSON {error, receipt, len} | [bytes, FETCH and FETCH_RANGE only]
```

A header or reply is at most **64 KiB** of JSON, and a piece at most **1 GiB**. Every header carries the coordinator's `ticket` (see "Tickets"); without a valid one the donor answers `{"error": …}` and sends nothing more.

| Op | Header | Reply |
|---|---|---|
| `1` STORE | `block_id`, `index`, `piece_hash`, `piece_len` (whole file), `ticket` (store), then exactly `piece_len` bytes | `{"receipt": …}` |
| `2` FETCH | `block_id`, `index`, `ticket` (fetch) | `{"len": n}`, then the whole piece file |
| `3` FETCH_RANGE | `block_id`, `index`, `start`, `end`, `ticket` (range) | `{"len": 105 + end − start}`, then the 105-byte footer, then payload bytes `start..end` |

- **STORE:** the donor streams the piece to a temporary file and checks it completely before keeping it and signing a receipt: footer intact, block ID and index as announced, payload hash equal to `piece_hash`, exact length. Storing a piece it already holds intact signs for it again, and (from 0.2.50) makes its file time now.
- **FETCH / FETCH_RANGE:** the fetcher checks what it gets against the hash recorded at commit (for a range, the footer against the coordinator's record). An unknown op is answered with an error.
- **Errors name no folder.** An `error` a device sends, here or for a storage check, never holds a path on it (from agent 0.2.51). A piece on an unplugged drive is "the storage location holding this piece is offline".

**Donor rules for STORE** (from 0.2.49):
- **Stripe length:** a piece whose footer says anything but 64 KiB (65,536 bytes) is refused. Fetchers refuse such pieces too.
- **Already held:** if the donor holds exactly this piece, it stops the stream and still replies with a receipt, so an owner must read the reply after a stopped send. If it holds a different, intact piece at the same block ID and index, it refuses. A damaged copy is replaced once the new one is complete.
- **One upload per piece at a time:** a second one from the same device replaces the first; one from another device is refused while the first runs.
- **Speed:** an upload is dropped when nothing arrives for 5 minutes, or when it averages under 128 bytes per second after 5 minutes of waiting for data.

**Donor limits on connections** (from 0.2.49; an agent's defaults, not something the coordinator checks):
- a request's op and header must arrive within 30 s of the stream opening;
- at most 32 connections per device and 1,024 in all. When all are taken, the oldest connection that has not yet made a request with a valid ticket is closed to make room; if every one has, the new connection is refused.

**Piece file:** `payload || footer`. The 105-byte footer holds, in order:

| Bytes | Field |
|---|---|
| 4 | magic `SPPF` |
| 1 each | format version (1), algorithm suite, piece index, data shards (10), parity shards (6), reserved |
| 4 | stripe length (u32 LE) |
| 16 | block ID |
| 19 | STREAM nonce prefix |
| 8 + 8 | sealed length, payload length (u64 LE) |
| 32 | BLAKE3 of the payload (the piece hash) |
| 8 | first 8 bytes of BLAKE3 of the footer's first 97 bytes |

Every piece records its suite, so the algorithms can change without breaking pieces already stored. Suite 1 is zstd, XChaCha20-Poly1305 (STREAM), Reed-Solomon 10 + 6 and BLAKE3.

## Self-update downloads

Agents update themselves from the coordinator's `/download/`, with unsigned requests (no `x-sparepact-*` headers):

- `GET /download/manifest.json`: `{version, published_at, files}`, where `files` maps a platform (`x86_64-linux`, `aarch64-macos`, `x86_64-windows`, …) to `{name, size, blake3}`.
- `GET /download/manifest.json.minisig`: its minisign signature. Agents accept the manifest only if it verifies against a release key built into them, and never move to the same or an older version.
- `GET /download/{name}`: the file. The agent checks its size and BLAKE3, and that it reports the manifest's version, before installing it. It may resume with a `Range` request; a whole-file 200 is also fine.
- Names are letters, digits, `.`, `-` and `_`, not starting with `.`; anything else is 404, as is a missing file.
- Files whose name stays the same across releases (`manifest.*`, `SHA256SUMS*`, `index.html`) are served `no-cache`. Versioned files never change and are cached for a year.
- `/download` and `/download/` serve the download page.

Agents check once a day, and sooner while they are older than `min_agent_version`.

## Not in v0 (planned)

Requiring a confirmed email address for new backups, before sign-up opens to the public. The coordinator can already do it, but the setting is off for now (see `required` under "Email address").
