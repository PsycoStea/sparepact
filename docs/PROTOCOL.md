# Sparepact Coordinator Protocol (v0)

> Status: **draft v0** (2026-10-04; reconcile and repair added and served 2026-10-05; leave and peer repair types added 2026-10-05, not yet served), alpha only. This is the published spec referred to in DESIGN.md §8: the coordinator's code is separate, but anything that speaks this protocol can talk to it. The machine-readable version is the [`sparepact-protocol`](../crates/sparepact-protocol) crate.

The coordinator only handles **metadata**: accounts, devices, where pieces are, and snapshot pointers. File data never passes through it. Pieces travel device-to-device over iroh.

## Conventions

- HTTP + JSON. All paths start with `/v0`.
- **IDs are lowercase hex:**
  - device ID: the 32-byte ed25519 public key. It's the same key as the device's iroh endpoint, so a device ID is also how other devices dial it.
  - block ID: 16 bytes.
  - piece hash: the 32-byte BLAKE3 of the piece payload. This is also its storage-check root (DESIGN.md §5).
- Times are Unix seconds.
- Errors are any non-2xx status with body `{"error": "..."}`.
- **Alpha transport:** plain HTTP on the LAN. TLS is added via a reverse proxy before anything is exposed beyond it.

## Authentication: signed requests, no passwords

Every request except `GET /v0/health` carries four headers:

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

The coordinator rejects:
- timestamps more than **300 s** from its clock;
- a nonce it has already seen from that device, so a captured request can't be replayed;
- signatures that don't verify.

Apart from creating an account or linking a new device, the device must also be registered and not removed.

A removed device's key can never be registered again. A machine that is re-added after removal needs a new key, and therefore gets a new device ID and a new iroh identity.

### Piece receipts

When a donor accepts a piece, it signs a receipt. The owner sends these to the coordinator when it commits the block, so the coordinator never takes the owner's word for where a piece went.

```
sparepact-v0-receipt
{block_id}
{index}
{piece_hash}
{piece_len}
```

## Endpoints

| Method & path | Signed by | Body → response | Purpose |
|---|---|---|---|
| `GET /v0/health` | none | → `{"status":"ok"}` | Liveness |
| `POST /v0/accounts` | the new account's first device | `CreateAccountRequest` → `AccountCreated` | New account, with its recovery code. **Alpha:** the email is stored but not verified |
| `POST /v0/link-codes` | an existing device | → `LinkCode` | Approve one new device: a 6-digit code, valid 10 minutes |
| `POST /v0/devices/link` | the new device | `LinkDeviceRequest` → `AccountCreated` | Join the account using the code. After 10 failed codes from one address within 10 minutes, the response is **429** until the window passes |
| `GET /v0/devices` | any account device | → `DeviceList` | List the account's devices |
| `DELETE /v0/devices/{device_id}` | any account device | → 204, or 202 `PendingChange` | Remove a device ("leave now": its pieces are lost and repaired). Removing **another backup device** waits 24 h (see "Account security") |
| `GET /v0/account` | any account device | → `AccountStatus` | Whether a recovery code is set, and pending changes |
| `POST /v0/recovery-code` | backup device | `SetRecoveryCode` → `RecoveryCodeSet` | Set the recovery code: the first at once, a replacement after 24 h |
| `POST /v0/recover` | the new device | `RecoverRequest` → `Recovered` | Every device lost: join with the recovery code. Wrong codes count like wrong link codes |
| `DELETE /v0/account` | backup device | → 202 `PendingChange` | Delete the account after 7 days |
| `DELETE /v0/pending/{id}` | any account device except the one being removed | → 204 | Cancel a pending change |
| `POST /v0/devices/{device_id}/leave` | any account device | → `LeaveStatus` | **Leave properly:** stop getting pieces and move the ones held to other donors first |
| `GET /v0/devices/{device_id}/leave` | any account device | → `LeaveStatus` | How far a leave has got |
| `DELETE /v0/devices/{device_id}/leave` | any account device | → `LeaveStatus` | Cancel a leave; the device carries on as a donor |
| `POST /v0/checkin` | any device | `CheckinRequest` → `CheckinResponse` | Every few minutes: free space, how to dial it, and acknowledgement of deleted pieces |
| `POST /v0/challenges/{id}` | the challenged device | `ChallengeAnswer` → `ChallengeResult` | Answer a storage check from `CheckinResponse.challenges` |
| `POST /v0/reconcile` | donor device | `ReconcileRequest` → `ReconcileResponse` | **Repair:** what the donor actually holds, one page of block IDs at a time; the reply says what to delete |
| `POST /v0/placements` | owner device | `PlacementRequest` → `Placement` | Choose 16 target devices for a block |
| `POST /v0/blocks/{block_id}` | owner device | `CommitBlockRequest` → 201 | Record where a block's pieces were stored (with receipts) |
| `GET /v0/blocks` | owner device | → `BlockList` | The account's blocks: ID, kind, commit time (prune uses the time for its grace period) |
| `GET /v0/blocks/{block_id}` | owner device, or a peer holding an open repair job for this block | → `BlockLocation` | Where to fetch a block's pieces |
| `DELETE /v0/blocks/{block_id}` | owner device | → 204 | Delete a block. Its donors are told at their next check-in |
| `POST /v0/blocks/{block_id}/repair-placement` | the device holding the repair job | `RepairPlacementRequest` → `Placement` | **Repair:** targets for the regenerated pieces only |
| `POST /v0/blocks/{block_id}/repair` | the device holding the repair job | `RepairCommitRequest` → 204 | **Repair:** record where the regenerated pieces went |
| `POST /v0/moves/{id}` | the leaving device holding the move job | `MoveCommitRequest` → 204 | **Leave:** a piece is now on its new holder |
| `POST /v0/snapshots` | owner device | `SnapshotRecord` → 201 | Record a snapshot pointer |
| `GET /v0/snapshots` | owner device | → `SnapshotList` | List the account's snapshots |
| `DELETE /v0/snapshots/{id}` | owner device | → 204 | Remove a snapshot pointer |

A device can only see and change its own account's blocks, snapshots and devices.

## Flows

### Storing a block

1. The owner encodes the block into 16 pieces (`sparepact-core`).
2. `POST /v0/placements` with the block ID, kind (`data` / `tree`) and piece length. The response gives 16 targets: device ID and dial info per piece index.
3. The owner sends each piece to its target over iroh. The donor stores it and replies with a signed receipt.
   - **A target that can't be reached** (since 0.2.9, research/unreachable-donor.md): `POST /v0/placements` again with `replace` (the indices that couldn't be sent) and `exclude` (devices this run couldn't reach). Only those indices get new targets and tickets; the others keep theirs, and count against the placement limits. 409 if the block has no current placement or is already committed, 400 for duplicate or out-of-range indices or all 16, 503 if no eligible donor is left. `exclude` (at most 256 devices) also works on a block's first placement. Older coordinators ignore both fields and place all 16 anew; the agent then fails the block as before.
4. `POST /v0/blocks/{id}` with all 16 `{index, device_id, piece_hash, receipt}`. The coordinator checks every receipt against its donor's key and that the donor is the one placement chose.

### Restoring a block

`GET /v0/blocks/{id}` returns each piece's holder, dial info and hash. The owner fetches any 10 valid pieces and rebuilds the block.

- **Speed hints** (since coordinator 2026-10, research/fetch-fastest-10.md): each piece may carry `speed_kbps`, how fast its holder served the fetching device in the last 30 days (median of that device's own transfer reports), or, without those, the holder's typical serving speed. Absent when nothing was measured. The agent fetches the 10 it expects to arrive first, starts a spare from another holder when a piece fails or is late, and keeps the first 10 verified pieces.

### Deleting

`DELETE /v0/blocks/{id}` marks the block deleted. Each holder gets the piece in `delete_pieces` at its next check-in, deletes it, and lists it in `deleted` on the following check-in.

### Storage checks

At a check-in, the coordinator may include challenges. Each names a piece the device holds and a byte range of its **payload** (the piece file minus its 105-byte footer). The device returns those bytes with their BLAKE3 tree path (a `bao` slice), and the coordinator verifies them against the piece hash recorded at commit.

Each result has a **class** (`ChallengeResult.class`), which is what counts (docs/research/stars-and-penalties.md):

| Class | When | Effect |
|---|---|---|
| **pass** | The proof verifies | |
| **availability** | No answer or late; or the answer has `unavailable: true` (the piece's storage location is offline, e.g. an unplugged drive) | Never a star. A late or missing answer gets the same piece re-checked at the next check-in. Many in a day pause new pieces for the device. An offline drive's piece is marked unavailable, and the device is asked to reconcile |
| **durability** | The device says it doesn't hold the piece, or the proof doesn't verify; or a re-checked piece is late again | The piece is lost (repair starts) and a **burst** of extra checks follows (`CheckinResponse.challenges` may hold several) |
| **void** | The block was deleted, or the piece already reported lost or unavailable | None |

**A burst** is judged when its checks are done. If the device leaves or is removed first, every unchecked one counts as missing; so does an unanswered burst check.
- **Minor** (few missing): no strike.
- **Strike:** more than minor.
- **Removal:** half or more missing, or a strike while one is active. The device loses its donor role: a donate-only device is removed; a device that also backs up keeps backing up but never donates again.

**Standing** (`CheckinResponse.standing`, `GET /v0/account`):
- **Stars:** earned from days donating and 30-day uptime, minus active strikes, minimum ★1.
- **Strikes** wear off together after a clean period.
- **Warnings:** a star doesn't drop for low uptime until a warning period has passed.
- **Frozen:** a strike with no star left to take refuses new placements. Restores, repair and donating carry on.
- **Paused devices** get no new pieces, either for missed checks (until they're answered again) or for self-reported losses (for a while).
- **Unlocks:** the backup-device limit (enforced when linking) and the ratio.
- **Credit** (docs/research/credit.md):
  - `used_bytes` is the download size of the account's backups;
  - `allowance_bytes` = credited donated space ÷ the ratio + any admin bonus (`bonus_bytes`);
  - `credited_bytes` is each donating device's claimed space, capped at held + free, × its uptime (nothing below the floor), × its 14-day ramp.
- **Placement over the allowance:** `POST /v0/placements` for a new block that doesn't fit is refused (403, "over your allowance…"). Repairs, moves, restores and deletions never are.
- **Over the allowance:** `over_since` and `grace_ends` are set; after the grace the agent prunes old versions and deleted files (never a folder's latest backup).
- **Placement skips donors below the uptime floor.**

All thresholds and timings are coordinator settings.

### Reconcile

A donor tells the coordinator what it **actually** holds, so that lost pieces and leftover ones are found without waiting for a storage check to land on them. It does this at startup, when a storage location goes offline or comes back, and whenever a check-in response sets `reconcile`.

- **Size:** a request body is limited to 1 MiB, so a page should list at most about 5,000 pieces.
- **Pages:** each `ReconcileRequest` covers the block IDs in `(after, through]` (open at either end when null) and lists every held piece in that range with when it was stored. Pages split only between blocks and together cover every block ID, so the coordinator compares each page on its own. A donor holding nothing still sends one open page. `reconcile_pages` in the protocol crate builds them. Block IDs compare as plain byte strings (lowercase hex, so byte order is numeric order); a coordinator storing them in SQL must compare with byte-order collation (Postgres: `COLLATE "C"`), or it may disagree with the device about which page a block is in.
- **Comparing one page:**

| Coordinator expects it here | Device lists it | Result |
|---|---|---|
| yes | yes | nothing |
| yes | no | **lost** (self-reported: no strike under the penalty policy). With `offline_since` set, **unavailable** from that time instead, and lost after the offline grace |
| no: the block exists but this piece now belongs to another device | yes | in `delete` (already rebuilt elsewhere by repair) |
| no | yes, but its upload is still open (a placement for it exists) or it's younger than the orphan window | left alone (`kept`): its block's commit may still be on its way |
| no, and the coordinator has no record of the block | yes, old | in `delete`, but only up to a safety limit per reconcile; the rest are `kept` and shown on the status page. Guards against mass deletion if the coordinator's database were ever restored from an older copy |

The device deletes what's in `delete` and frees the space. Nothing is acknowledged: if a deletion fails, the next reconcile lists the piece again.

### Repair

When a block's pieces that aren't lost drop to 12 of 16, the coordinator gives one of the owner's devices a `RepairJob` at check-in (`CheckinResponse.repairs`), leased for a time. The device:

1. fetches any 10 available pieces (`GET /v0/blocks/{id}`), checking each against its recorded hash;
2. regenerates the `missing` indices with `sparepact_core::regenerate_pieces`. Nothing is decrypted, so no key is needed, and each regenerated piece is byte-identical to the one that was lost;
3. asks `POST /v0/blocks/{id}/repair-placement` where they go. Placement counts the surviving pieces against its limits;
4. uploads them with the piece protocol, as for a new block, collecting receipts;
5. commits with `POST /v0/blocks/{id}/repair`. The coordinator checks each receipt and that each piece's hash equals the one recorded at the first commit, then moves those pieces to their new holders.

If the lease runs out first, the job goes to another of the owner's devices. Devices that still hold an old copy of a repaired piece are told to delete it at their next reconcile.

### Leaving properly

A donor that wants to stop donating moves its pieces to other donors first (docs/research/leave-and-peer-repair.md), instead of being removed and leaving owners to rebuild them.

1. `POST /v0/devices/{id}/leave` (from the device or another of its account's devices) marks it leaving. It gets no new pieces. Its pieces still count toward block health, so nothing is repaired, and storage checks continue.
2. At each check-in the leaving device gets a batch of `MoveJob`s in `CheckinResponse.moves`: a piece, its hash and length, and a target chosen by placement (counting the block's other holders, never the leaving device). Jobs are leased; an expired one is offered again.
3. The device sends each piece file as it is to its target (piece protocol STORE) and commits it with `POST /v0/moves/{id}` and the target's receipt. The coordinator checks the receipt against the recorded hash and length, moves the piece to the target, and queues a delete of the leaving device's copy.
4. When it holds no pieces, the device is removed with a `left` event, which isn't held against the account.

If the device goes away partway (offline past the grace), its remaining pieces are lost and repaired as usual and the leave counts as `disappeared`. If it comes back still leaving, it carries on. `DELETE .../leave` cancels.

### Account security

(docs/research/account-features.md)

- **Recovery code:** 16 random bytes, sent as hex. The coordinator stores only its BLAKE3 hash. Agents give it to the user inside a **recovery kit** (one line, `SPR1-…`), together with the master key, which never leaves the user's hands.
- **Recovering:** `POST /v0/recover` with the code joins a new backup device, past the backup-device cap. Unless `keep_devices`, every other device is removed at once. The code is replaced by `new_recovery_code`, and changes requested by removed devices are cancelled.
- **Pending changes:** removing another backup device (24 h), replacing the recovery code (24 h) and deleting the account (7 days) wait out a delay as a `PendingChange`.
  - Every device of the account sees them in `CheckinResponse.pending` and `GET /v0/account`.
  - Any of those devices except the one being removed can cancel: `DELETE /v0/pending/{id}`.
  - A device that is removed, or leaves, takes its own requests with it.
- **Deleting an account:**
  - During the 7 days the account works normally, and its donating devices leave properly. A backup device stays even once empty. A cancel stops the leaves.
  - Then its blocks are deleted (holders are told at check-in), along with its snapshots and recovery code. Its devices are removed, and other people's pieces still on them are repaired.
  - Email, device names and addresses are cleared.

### Rate limits

Every call by a registered device draws from a per-device budget for its kind (check-ins, placements, commits, reconcile, deletes, snapshots, link codes, account changes, reads). Sign-up, linking and recovery draw from a per-address budget. Over budget, the answer is **429** with `Retry-After` (seconds); agents wait and retry. Budgets are coordinator settings and generous by design.

### Peer repair

When a block is due for repair and **none of its owner's backup devices has been online for the offline grace**, the coordinator gives the job to an eligible donor of another account instead (`RepairJob.peer = true`). It's the same flow as owner repair: regeneration needs no key, and the commit requires each rebuilt piece to have the original hash. Only devices that send `peer_repair: true` in their check-ins get peer jobs.

- **Eligible** (until stars exist): online, donating, another account, past probation, high 30-day uptime and no failed storage checks for missing or bad data in 30 days; thresholds are coordinator settings.
- **Limits:** one peer job per device at a time; the repairer may `GET` only the block of an open job it holds; placement never puts the rebuilt pieces on the repairer; three failed jobs in a row pause it for 24 h. The work is recorded for future credit.
- **Handover:** there is never more than one open job per block, so an owner coming back takes over at the next job.

## Placement (DESIGN.md §4)

The coordinator applies the production rules:
- never on the owner's own devices;
- at most 1 piece per public IP and 3 per area;
- at most 3 on devices below 80% uptime;
- at most 1–2 on devices in probation;
- weighted by free space × uptime.

**Alpha / dev profile:** home testing puts every device behind one public IP, which the production rules can never satisfy. The dev profile places pieces across whatever donor devices exist, allowing several pieces per device and the owner's own devices. It must never be enabled on the public network.

## Piece protocol (device to device, over iroh)

ALPN `sparepact/piece/0`, one bidirectional stream per request. STORE sends a header (`block_id`, `index`, `piece_hash`, `piece_len`) and then the piece. The donor verifies the piece completely before signing the receipt. FETCH returns a length followed by the piece. The details are in `crates/sparepact-agent/src/pieces.rs`.

**v0 limitation:** any peer may STORE within a donor's quota, or FETCH any piece it can name. This is acceptable on a LAN, since pieces are encrypted and block IDs are random. Before exposure, STORE must require a coordinator-signed placement ticket, and FETCH must require the owner's signature.

## Not in v0 (planned)

Credit (the allowance and ratio enforcement), email verification, and legal-order deletion tooling.
