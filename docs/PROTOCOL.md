# Sparepact Coordinator Protocol (v0)

> Status: **draft v0** (2026-10-04), alpha only. This is the published spec referred to in DESIGN.md §8: the coordinator's code is separate, but anything that speaks this protocol can talk to it. The machine-readable version is the [`sparepact-protocol`](../crates/sparepact-protocol) crate.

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
| `POST /v0/accounts` | the new account's first device | `CreateAccountRequest` → `AccountCreated` | New account. **Alpha:** the email is stored but not verified |
| `POST /v0/link-codes` | an existing device | → `LinkCode` | Approve one new device: a 6-digit code, valid 10 minutes |
| `POST /v0/devices/link` | the new device | `LinkDeviceRequest` → `AccountCreated` | Join the account using the code. After 10 failed codes from one address within 10 minutes, the response is **429** until the window passes |
| `GET /v0/devices` | any account device | → `DeviceList` | List the account's devices |
| `DELETE /v0/devices/{device_id}` | any account device | → 204 | Remove a device |
| `POST /v0/checkin` | any device | `CheckinRequest` → `CheckinResponse` | Every few minutes: free space, how to dial it, and acknowledgement of deleted pieces |
| `POST /v0/challenges/{id}` | the challenged device | `ChallengeAnswer` → `ChallengeResult` | Answer a storage check from `CheckinResponse.challenges` |
| `POST /v0/placements` | owner device | `PlacementRequest` → `Placement` | Choose 16 target devices for a block |
| `POST /v0/blocks/{block_id}` | owner device | `CommitBlockRequest` → 201 | Record where a block's pieces were stored (with receipts) |
| `GET /v0/blocks` | owner device | → `BlockList` | The account's blocks: ID, kind, commit time (prune uses the time for its grace period) |
| `GET /v0/blocks/{block_id}` | owner device | → `BlockLocation` | Where to fetch a block's pieces |
| `DELETE /v0/blocks/{block_id}` | owner device | → 204 | Delete a block. Its donors are told at their next check-in |
| `POST /v0/snapshots` | owner device | `SnapshotRecord` → 201 | Record a snapshot pointer |
| `GET /v0/snapshots` | owner device | → `SnapshotList` | List the account's snapshots |
| `DELETE /v0/snapshots/{id}` | owner device | → 204 | Remove a snapshot pointer |

A device can only see and change its own account's blocks, snapshots and devices.

## Flows

### Storing a block

1. The owner encodes the block into 16 pieces (`sparepact-core`).
2. `POST /v0/placements` with the block ID, kind (`data` / `tree`) and piece length. The response gives 16 targets: device ID and dial info per piece index.
3. The owner sends each piece to its target over iroh. The donor stores it and replies with a signed receipt.
4. `POST /v0/blocks/{id}` with all 16 `{index, device_id, piece_hash, receipt}`. The coordinator checks every receipt against its donor's key and that the donor is the one placement chose.

### Restoring a block

`GET /v0/blocks/{id}` returns each piece's holder, dial info and hash. The owner fetches any 10 valid pieces and rebuilds the block.

### Deleting

`DELETE /v0/blocks/{id}` marks the block deleted. Each holder gets the piece in `delete_pieces` at its next check-in, deletes it, and lists it in `deleted` on the following check-in.

### Storage checks

At a check-in, the coordinator may include challenges. Each names a piece the device holds and a byte range of its **payload** (the piece file minus its 105-byte footer). The device returns those bytes with their BLAKE3 tree path (a `bao` slice), and the coordinator verifies them against the piece hash recorded at commit.

| Result | When |
|---|---|
| **pass** | The proof verifies |
| **fail: missing** | The device reports it doesn't hold the piece. This is the signal for pieces deleted by hand |
| **fail: bad proof** | The proof doesn't verify |
| **fail: no answer** | No answer before the deadline |
| **void** | The owner deleted the block meanwhile; no penalty |

v0 records and displays results. Strikes and penalties come later.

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

Repair scheduling, storage-check penalties (strikes, stars), credit/stars/allowance enforcement, email verification, legal-order deletion tooling, and graceful device exit.
