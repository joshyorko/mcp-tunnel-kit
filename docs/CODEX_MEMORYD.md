# codex-memoryd MCP integration contract

Tracking issue: [#56](https://github.com/joshyorko/mcp-tunnel-kit/issues/56).
This document records the released runtime constraints for the isolated
codex-memoryd deployment and its read-only Executor app.

## Released runtime

The latest stable release checked for this integration is `v0.1.0`. Its
immutable GHCR image index is
`ghcr.io/joshyorko/codex-memoryd@sha256:70465d5250f693d15408fe904d30e3035360d8a46ac6f1caea8c3660eac09996`;
the Linux AMD64 image manifest is
`sha256:be1b593b6e541de84b990e376231f30f0d6088e15c4060f91af2f3ebd2dab975`.
The release image runs as UID 10001, persists `/data/memory.db`, and defaults
to `0.0.0.0:8787`.

The v0.1.0 HTTP router permits protected `/v1` routes only when its effective
bind is loopback or `declare_loopback_publish` asserts an external loopback
boundary (`src/server.rs`, `src/config.rs`). A health check on `/healthz` does
not prove that `/v1/status`, `/v1/recall`, or `/v1/search` is reachable. Keep
the database API private, do not publish its port, and verify the actual read
routes through the selected private network boundary.

The release exposes MCP over stdio. Its default tool catalog contains only
`memory_status`, `memory_recall`, and `memory_search`; write tools require the
explicit `--write_tools` flag (`src/mcp.rs`). Executor's imported-app flow
requires an MCP URL, so a network transport adapter is needed unless a
supported HTTP MCP transport is added upstream.

## Adapter runtime requirement

The opt-in Compose example pins the CAS image
`ghcr.io/joshyorko/codex-action-server@sha256:bda7ef55e9d31574aefbd650ec38bfbe993b5adbbfffc15a49a7ca83e6ba26ca`.
The Kamal deployment uses the CAS image recorded for the existing control
plane. The example image's Python runtime has an `mcp` distribution but does not provide
`mcp.server.fastmcp`. Do not install packages ad hoc on the VM. Any adapter
must use APIs verified in that pinned image or add a reproducible, pinned
dependency and deployment artifact to this repository.

The current bridge implementation in `scripts/codex_memoryd_mcp.py` uses only
the Python standard library; it does not import FastMCP or install a new
dependency. Its stateless Streamable HTTP endpoint is tested through the
existing tunnel-kit MCP client. Keep that transport contract covered if the
implementation changes.

The deployed `/mcp` adapter exposes only the three read-only memory tools,
fixes the profile/workspace boundary server-side, and treats retrieved memory
as untrusted evidence. Keep administrative HTTP routes private and do not add
a second tunnel client.

## Owner-only note writer (opt-in)

The adapter's separate `/mcp/write` endpoint is disabled unless the deployment
sets `CODEX_MEMORYD_MCP_WRITE_TOKEN_FILE` to a mounted secret path (for example,
`/run/secrets/memoryd-mcp-write-token`). The adapter runs as UID 1000, so the
mounted token file must be a regular, non-symlink file owned by UID 1000 with
mode `0400`, at most 128 bytes, containing one printable ASCII token of at least
32 characters and an optional final newline. If the path is unset, the writer
is disabled; if set but unsafe, the adapter fails closed at startup. The token
is a secret, not a source/config value: provision matching values only as an
Executor per-app API-key secret and this private runtime file. The Executor app
must use its authenticated account router to send that value as `X-API-Key`.
Never pass it as a tool argument, commit it, or put it in logs. `/mcp/write`
returns 401 for unauthenticated initialization, discovery, and calls; it
returns 503 while the writer is disabled. The existing `/mcp` read-only
URL/catalog is unchanged.

The write-only catalog contains exactly one tool, `memory_write`. It accepts a
single note up to 1,400 characters and no profile, workspace, source path, or
record ID. The bridge first submits the exact fixed-scope note to MemoryD's
existing `/v1/sync/local-codex-memory` preview path; only a clean, nonempty
policy preview is followed by apply of that same request. MemoryD's normal
secret/injection screening, admission, provenance, and source/content hash
deduplication remain authoritative. A deterministic content hash supplies the
private note path and idempotency key, so identical retries are skipped and
different notes use different paths rather than superseding one another. The
response contains only a content digest and aggregate counts, not the note.

This endpoint is **not deployed by this source change**. It must remain off
until the authenticated Executor account binding and matching runtime secret
are configured through the approved deployment path. Do not broaden the
existing read app's permissions to make the writer work.

The contract test runs the checksum-pinned Linux x86-64 v0.1.0 release against
a disposable loopback database. CI downloads it automatically. For a local run,
set `MEMORYD_V010_BINARY` to that unpacked release binary before running
`pytest tests/test_memoryd_v010_contract.py`. Without it, the test is skipped.

## Native lifecycle candidate

The source candidate for [#88](https://github.com/joshyorko/mcp-tunnel-kit/issues/88)
adds two disabled-by-default surfaces to the existing bridge origin.

| Endpoint | Catalog | Credential files |
| --- | --- | --- |
| `/mcp/lifecycle` | `memory_create`, `memory_conclude`, `memory_checkpoint`, `dream_status`, `dream_preview`, `dream_get` | `CODEX_MEMORYD_MCP_LIFECYCLE_TOKEN_FILE`, `CODEX_MEMORYD_MCP_DAEMON_LIFECYCLE_TOKEN_FILE` |
| `/mcp/lifecycle/apply` | `dream_apply` | `CODEX_MEMORYD_MCP_APPLY_TOKEN_FILE`, `CODEX_MEMORYD_MCP_APPROVAL_FILE` |

Writer and approver app tokens are distinct. Each app account sends its token
as `X-API-Key`. The bridge uses one private daemon bearer for both paths
because MemoryD binds preview, get, apply and replay to the same principal.
The bridge fixes the profile and workspace. Create submits a single native
conclusion. Create, conclude and checkpoint pass the operation ID as
`Idempotency-Key` with the native request. Reuse the ID with the exact payload
on retry. Search and recall use the existing read app.

An owner must inspect the frozen native proposal, including its scope, actions,
principal and digest. On approval, use the separately held Ed25519 key to sign
the native compact JSON tuple documented by MemoryD. Stage a JSON object with
only `batch_id`, `digest`, and the hex `approval` signature in
`CODEX_MEMORYD_MCP_APPROVAL_FILE`. Use a regular file owned by the bridge UID
with mode `0400`. Atomically replace the receipt inside the mounted
approval directory. Leave the file absent on denial. The approver tool accepts
only the batch ID and digest. The bridge forwards a matching staged signature
and MemoryD verifies it on first apply and replay. Keep the signing key and
staged receipt outside Executor and agent context. Remove the receipt when
the approval should no longer be usable through the bridge.

In the disposable beta.12 browser-approval probe, Executor bound the pending
approval to its app, tool and exact invocation input. Resume before owner
approval sent zero calls upstream. The observed response supplied no
MemoryD-signed receipt. Keep the operator receipt mandatory. The stock
beta.12 importer returned `CatalogImportFailed` with code `mcp_probe` after
unauthenticated MCP discovery received HTTP 401. Keep both runtime endpoints
authenticated.

Use `scripts/memoryd_executor_app.py` to render each app's source files with
the private bridge origin, organization slug, and exact version from
`framework.release` (verified beta.12 SDK `0.0.1-beta.65`). Create the
writer and approver with `appManagement.create`, verify their undeployed
source and identities, then deploy those exact files with
`appManagement.deploy`. Create a separate empty profile for each and call
`accounts.connect` for its `service` requirement. The owner completes each
connection with the matching bridge token. Verify the selected account ID
and unchanged read app identity and catalog before using either app. The
renderer writes source only and contains no credentials. Use browser
approval for mutations and keep the staged native signature outside Executor.

The bridge tests run its real HTTP entry point against a synthetic daemon.
The production renderer and recovery entry points retain the released
v0.1.0 pin. For a disposable rehearsal, the Kamal renderer accepts a
`memoryd_lifecycle_fixture` object with an immutable candidate
`backend_image` and a `<fixture-name>-candidate` volume. The host and
network must share the name `memoryd-fixture-<32 lowercase hex>` and use
fixture SSH paths under `/tmp/<fixture-name>`. The model uses a separate
Executor volume and renders only Executor beta.12, the daemon and the
existing bridge. Candidate and rollback use fixture listener ports 14312,
18787 and 18090 for Executor, the daemon and the bridge respectively.
The candidate daemon TOML contains the token digest under
`server.native_write_principals` and the public Ed25519 key under
`server.review_approval_public_key`. See the native contract in
[MemoryD PR #279](https://github.com/joshyorko/codex-memoryd/pull/279).

Before owner activation, capture and verify a v0.1.0 native backup. Rehearse
restoring it into a fresh fixture volume, then start the digest-pinned
candidate and compare scoped reads before enabling fixture writes. Verify the
existing read app ID and URL, beta.12 account association, denial through
alternate calls, exact approval, and restart replay. Stop the candidate
before rollback. Render the released v0.1.0 backend pin with the validated
`memoryd_recovery` adapter pin and the distinct `<fixture-name>-rollback`
volume. Restore the verified pre-upgrade backup to that volume before startup.
Keep both backup and migrated copies for reconciliation. The old daemon must
never open the migrated database, and rollback discards writes after the
backup point unless reconciled separately.

### Protected rollout and rollback

This runbook is staged. The adapter-only update command cannot migrate the
daemon. Activation requires a protected backend workflow with a verified
release image, a rollback receipt, and an owner-approved change window.

1. Record the exact daemon and Tunnel Kit commits, their passing CI and
   independent reviews, and the immutable backend and adapter pins. Close
   the native review findings before activation. Rehearse with those pins,
   beta.12, a disposable restored database and synthetic keys. Verify native
   writes and retries, scoped recall, one signed apply and replay, and denial
   of pending, declined, unsigned and altered applies. Exercise a scheduled
   tick with the owner key configured and automatic apply requested. Require
   preview mode, zero memory mutations, and no automatic adoption watermark.
2. Before a separately authorized cutover, acquire the protected deployment
   lock and fence all MemoryD writers and controllers. Record the existing
   read app ID, URL, catalog and account binding, the daemon and bridge pins,
   and Executor and tunnel identity. Make and verify a native v0.1.0 backup
   after the write fence. Record its digest and the restore target. Keep
   the note-only writer disabled.
3. Migrate the approved datastore through the protected backend workflow.
   Verify startup, schema, scoped reads and read app identity before adding
   the writer and approver profiles. Use separate account credentials and
   keep the signing key with the owner. Leave the approval receipt absent
   until the owner approves an exact proposal. Keep the fence on if the
   outcome is unknown.
4. On failure, disable the two new profiles and remove any staged receipt.
   Stop candidate writes. Capture and verify a separate candidate backup
   for reconciliation, then restore the verified pre-upgrade backup to a
   fresh volume. Boot the pinned v0.1.0 daemon and prior read-only adapter
   against that restored volume. Verify the original read app ID, URL,
   catalog and scoped recall before clearing the fence. Keep the migrated
   copy intact. Reconcile post-backup writes separately before discarding
   either copy.

**Owner decision.** Approve one protected change window for the recorded
daemon and bridge pins, separate writer and approver profiles, and the
verified pre-upgrade backup as the rollback point. The decision authorizes
the cutover only after the listed review and rehearsal gates pass. It does
not authorize a Dreamer proposal. Each proposal requires its own owner
signature.

## Managed service wiring

`compose.memoryd.yaml` is an opt-in overlay; it is not part of the default
control-plane startup. It runs the released database service on host loopback
and the bridge on the existing control-plane bridge gateway, with no published
ports. Set `CODEX_MEMORYD_BIND` and the matching `CODEX_MEMORYD_URL` only after
checking the selected loopback port is free. The deployment runner renders the
same two services as separate Kamal accessories and checks capacity before
accessory boot. It stages only the hash-addressed adapter file under the VM's
private deployment state using the pinned SSH path; it does not update the VM's
runtime repository checkout. Use `bin/kamal accessory deploy memoryd` for that
managed operation.

`bin/kamal accessory details memoryd` inspects the accessories;
`bin/kamal accessory stop memoryd` stops the bridge before the database and
retains the named `codex-memoryd-data` volume, even if the core stack is down.
Full-stack `bin/kamal accessory stop` refuses while either MemoryD accessory is
active. Stop MemoryD first, then stop the stack. Full-stack start leaves
MemoryD as it was. To start it again, first start the core stack, then run
`bin/kamal accessory start memoryd`; both accessories and the volume must
exist. The existing Executor identity and tunnel are checked before and after
deployment.

### Update the read-only adapter

Before updating, verify that no deployment, recovery, registration, transfer,
or other controller is still running on any authorized controller or on the
VM. Check the production workflow as well. This is required because older
controllers may outlive a lost SSH lock. Use the private local Kamal profile.

```sh
bin/kamal accessory update memoryd
```

The command keeps the current adapter image and replaces only the adapter
accessory. It records the old and new artifact pins, holds a uniquely tagged
Kamal lock, fences controller admission, and verifies Executor discovery,
recall options, identity, and the unchanged core/backend containers. It does
not restart the database, Executor, CAS, or tunnel. The old artifact and pin
receipt remain available. A failure prints the rollout ID; save it. A failed
or timed-out reboot has an **unknown outcome** and is never retried or rolled
back automatically.

To inspect a fenced interrupted rollout without restarting anything:

```sh
bin/kamal accessory reconcile-update memoryd --rollout-id "$rollout_id"
```

If the original adapter is present and healthy, the following command checks
the recorded original state and removes the fence without a reboot:

```sh
bin/kamal accessory abort-update memoryd --rollout-id "$rollout_id"
```

If the new adapter is already present and healthy, the following command
verifies and completes that existing container without rebooting it:

```sh
bin/kamal accessory complete-update memoryd --rollout-id "$rollout_id"
```

If the fence has already been removed but the tagged Kamal lock remains,
verify the recorded rollout and release only its lock:

```sh
bin/kamal accessory release-update memoryd --rollout-id "$rollout_id"
```

If an ambiguous reboot left the adapter missing, unhealthy, or of unknown
identity, none of those recovery commands reboots it or restores the old
artifact. Keep the fence and lock in place. On the controller, inspect the
adapter read-only using the SSH config and alias from the private deployment
profile:

```sh
ssh -F "$ssh_config" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no \
  "$vm_alias" 'docker inspect --format "{{.Name}} {{.Id}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}" mcp-control-plane-memoryd-mcp'
```

Record whether the named container is absent and its state if present. Check
for surviving controller and VM workers before any further action. The
current managed recovery commands do not support rebooting the old artifact
in this state; resolve the unknown outcome with a reviewed recovery procedure
before changing the service or releasing the lock.

## Portable transfer

Use codex-memoryd's v1 portable bundle format for instance replication; never
copy the SQLite database. The released v0.1.0 exporter caps a selection at
5,000 root memories, so larger corpora must be split into explicit `--record-id`
chunks. Preview each export and each destination import, verify the bundle
integrity and source/destination scopes, then apply with that import preview's
plan ID. Transfer the bundle bytes over the pinned SSH path and verify their
SHA-256 before import. Preserve the source instance ID and bundle manifest
digests; a repeated import should plan zero creates and exact identity reuse.
This transfer selects active records only. It excludes archived MemoryD records
and ChatGPT conversation archives.

Freeze one source cutoff with the official verified backup before chunking.
Export every chunk from that backup, and validate the bundle selections against
its active record IDs. If native files change afterward, keep this snapshot
consistent or create a new backup and regenerate every chunk; do not mix live
source generations in one transfer.

The active manifest is `exports/kamal-test-deploy-transfer-manifest-active.json`
under the isolated MemoryD home. The VM keeps a separate receipt for each
transfer manifest and retains any earlier incomplete receipt. The managed
import streams one verified bundle at a time into the container's writable
temporary filesystem; the container root filesystem remains read-only. Each
bundle must be at most 24 MiB, and temporary free space is checked before each
stage. Before upload, the controller re-exports each selection from a verified
scratch copy of the frozen backup using a pinned Linux v0.1.0 release binary
and compares the content descriptors and policy metadata. Install the official
x86-64 or arm64 release binary, or set `CODEX_MEMORYD_RELEASE_BIN` to its
absolute path; the controller verifies its published-artifact-derived digest.

The adapter's immutable image digest is recorded separately from the CAS
deployment receipt, so a later CAS upgrade does not change the adapter's pin.
Core upgrades first pin a healthy existing adapter. A stopped adapter with a
verified pin can remain stopped. If the pin is missing or the accessories are
partially present, start and verify MemoryD before changing the core deployment.

After import, the managed transfer permits TCP port 8090 only from the owned
private bridge subnet to its gateway, on that bridge interface. It requires an
active UFW firewall and records whether it created the rule. If import completed
before network setup or registration failed, resume with
`bin/kamal accessory network memoryd` and then
`bin/kamal accessory register memoryd`.

Registering an app changes the Executor inventory digest. The managed
registration verifies that every pre-existing app, key, and credential still
matches the recorded identity, saves private copies of the current and previous
deployment receipts, and records the new digest in both receipts. It refuses
unexplained identity drift and can resume an interrupted receipt update.

### Reconcile an interrupted registration before import

If registration reports an importing intent but no unique MemoryD app, it will
not retry the import automatically. On the Bluefin host, use the following
steps from the configured checkout:

1. Verify the previous registration process has exited and the Executor import
   request cannot still complete. Check the Executor dashboard and operator
   logs for an in-flight import. If that cannot be established, do not attest
   or retry. If an app is present, use the normal registration retry instead;
   it still rejects duplicate or unrelated apps.
2. Once the import is quiescent and no MemoryD app is present, run:

   ```zsh
   bin/kamal accessory reconcile-registration memoryd --confirm-import-quiescent
   ```

   The flag attests the first step; the software cannot prove it. The command
   holds the deployment lock, verifies the transfer receipt and recorded
   identity, requires no app receipt or matching app, backs up the private intent,
   and resets it to prepared. It prints the backup path and creates no app.
   The VM's remote action is an internal interface; invoke this locked command.
3. Check the reconciliation result is `prepared`, then separately run
   `bin/kamal accessory register memoryd`. If the reconciliation result is
   unknown, inspect the intent and backup before retrying.

The deployment lock coordinates managed commands; it does not prevent dashboard
changes or a previously issued import from completing. Do not use the attestation
to guess whether either is still in progress.

For rollback, disable the MemoryD app in Executor and run
`bin/kamal accessory stop memoryd`. If the private firewall receipt says this
deployment created the rule, remove only that exact UFW allow using the recorded
bridge, subnet, gateway, and TCP port 8090. The receipt is
`bootstrap/memoryd-firewall.json` under the VM's private state directory. On
the VM, substitute those recorded values into `sudo ufw delete allow in on
<bridge> from <subnet> to <gateway> port 8090 proto tcp` and verify the rule is
gone. This retains the named volume and the verified pre-transfer backup.
Restoring that backup replaces the target database; first back up and verify
the current database, then use the released backup restore command with an
explicit operator decision.

## Activation envelope

Keep the planned memory limits at 256 MiB for codex-memoryd and 128 MiB for the
adapter, with CPU limits of 0.5 and 0.25 respectively. The managed deployment
preflight reads live `MemAvailable` and requires at least 1.5 GiB immediately
before activation; this leaves more than a 1 GiB reserve after both services
reach their memory limits. A failed gate reports the current RAM floor and
performs no source sync or accessory boot. Recheck the existing Executor, CAS,
schema proxy, tunnel, and Fizzy containers before and after activation.
