# Job apps on the control plane

Pi 5-02 runs the apps. Pi 5-01's protected Actions runner orchestrates.
Executor stays on the Kamal VM on beta.12. Pi 4 is never a deployment target.
The app repos own their native ARM64 builds, runtime contracts and qualification.
This repo owns the release pin and coordinated deployment.

1. Qualify the exact native ARM64 app sources. Lock full OCI digests and
   exact qualification receipts, not mutable tags. Null lock values are
   delivery blockers. Tracker's synthetic archive is not its live image.
2. Preflight the fixed Pi target via a dedicated forced-command SSH identity
   tied to an owner-verified host pin. Preflight the VM independently over
   existing Kamal trust. A successful diagnostic can still report missing
   prerequisites; it is not a deploy.
3. Verify that deployment will reuse the actual existing app projects,
   databases, state mounts, keys and compatible schema. Apply only the two
   qualified images under the protected workflow lock and target-local lock.
   Never delete volumes, recreate databases, or run live setup or seeding.
4. Reuse the existing tailnet with exact private TCP Serve mappings for the
   two Pi loopback listeners. Verify the VM is allowed, an unrelated peer is
   denied, the effective policy has no broader allow, and there is no Funnel.
   The VM adapters on their fixed Docker gateway ports enforce distinct bearer
   credentials and narrow tool catalogs. No new network tunnel or public ingress.
5. Reuse the filtered private bridge from #79/#80. Tracker uses the dedicated
   file-backed read credential on `/mcp/private-read` with Host
   `127.0.0.1:3332`. Easy Apply uses its own upstream key on `/mcp` with
   Host `127.0.0.1:8080`. Only each bridge's own
   inbound token goes into its Executor provider account. Keep all credentials
   out of Git, logs and deployment receipts.
6. Render the two approved origins from the real Kamal generator. On any
   same-version Executor restart, verify the working pin, control-plane
   identity, and retained apps and Devsy/MemoryD reads. Do not revive CAS.
7. Accept only after authenticated Executor discovery and bounded safe calls:
   one Tracker read, Easy Apply status/results on a never-created ID, and
   denied out-of-scope requests. No real LinkedIn search, login or submission.
   Live acceptance is separate from transport checks or hosted test results.
8. Compensate in reverse using only this generation's recorded previous
   state. Keep failed journals for controlled recovery. A recovery with
   absent containers must first prove existing state; recovery is not a
   volume restore or a database rewrite.

For already-accepted apps, keep the Pi lifecycle in check-only mode while
qualifying the routes. The paired app deploy is a workload switch and cannot
be used as a route-only activation. Before enabling either Serve listener,
verify the effective tailnet policy allows only the Executor VM to reach
Pi 5-02 TCP 18091 and 18092. The reviewed policy must test both the VM allow
and an unrelated peer's denial, including any existing wildcard grants.
For Executor use the two fixed Kamal origins and separate secure account
connections. On the phone, use the existing ChatGPT Executor connection and
the two app namespaces: `job-hunt-tracker` for opportunity reads and
`linkedin-easy-apply` for status and results of a known request key.

### Route-only admission and recovery

1. On the existing tailnet, validate the complete proposed policy with a
   TCP grant from the Executor VM's exact tailnet IPv4 address to Pi 5-02's
   exact tailnet IPv4 address, limited to ports 18091 and 18092. Require
   allow for that source and deny for unrelated peers. Grants are additive.
   If an existing rule overlaps the two ports for any other source, stop
   for owner review. Leave that rule and both listeners untouched.
2. Read back the effective Pi filter using
   `Tailscale.admission(pi_ip=pi_ip, vm_ip=vm_ip)` with the pinned addresses.
   Reject missing or cached filter state, or any port whose result is
   different from `vm_allowed: true, other_source_allowed: false`. Keep the
   validated policy revision in the existing private deployment record.
   A successful filter check is a prerequisite for Serve, not a live TCP
   test. Once enabled, check both ports from the VM and an unrelated peer
   before supplying upstream credentials to the VM bridge.
3. Keep the Pi application lifecycle and journal out of route activation.
   Under the existing deployment locks, record the exact prior Serve
   mappings, bridge unit states and Kamal origin state. Reserve only the
   two free Serve ports. Use the reviewed bridge config with distinct
   inbound and upstream capabilities, and verify missing auth, cross-app
   auth, and an out-of-scope method are rejected. Preserve unrelated units
   and origins.
4. Use `prepare_registration` to record the two exact Executor sources and
   provider identities, and `stage_account_connections` for separate
   owner-only secure connections. Submit each bridge's inbound capability
   only to its own verified Executor connection. Require private binding
   receipts before enabling use in the phone workflow. Run
   `verify_executor` for discovery and the safe reads in step 7.
5. On failure, withdraw only this attempt's two owned Serve mappings
   first so the Pi endpoints cannot be reached. Restore the previous
   bridge states and exact Kamal origins, then verify the unchanged
   control-plane identity. If an Executor source or connection operation
   has an unknown result, retain its private pending intent and read
   back the inventory before any repeat attempt. Keep the live app
   containers, prior app rollback targets, and Pi 4 untouched.

Before live use, verify the existing GitHub environment restriction and owner
review setting. Provision trusted runner SSH files, approved private package
pull permissions, bridge/provider credentials and effective tailnet grants
once, using owner-protected stores. App lifecycle configuration belongs in
versioned deployment machinery, not hand edits on the Pi.

- Tracker PR #46: green recorded-client virtual-merge tests and exact-head
  test archive are distinct from paired Pi acceptance and a production image.
- Easy Apply PR #6: qualification, private image publication, Pi pull and
  authenticated app use are distinct. A disabled archive workflow is not a release.
- #81/#82 beta.79 switches stay disabled. #83 is qualification, not activation.

### One-time provisioning

Use audited source bundles and file ownership, not direct edits to live
application code. The deployment-only SSH identity is not an interactive
account and is not in the Docker group. Put its public key in the configured
root-owned authorized keys file restricted to the verified runner source
address with the OpenSSH restrict option. Pin the already-verified target
ED25519 host key on the runner; never accept an unknown key during deploy.
Validate the versioned sshd/sudoers templates before installing and test that
both an unauthorized key and a shell request are refused.

The runner holds the deployment identity, public host pin and target address
in a separate owner-only job-apps directory next to the existing Kamal
configuration. The target-only forced command and its module dependencies
are root-owned and never modified by SSH request content. Retain the reviewed
host profile and configuration separately from live secrets. The first
Tracker lifecycle requires an adoption rehearsal: the current web service
is a standalone Docker container rather than a Compose project, uses
existing local bind paths and Pi 4, and cannot be converted by guessing a
Compose project or starting a parallel writer. Easy Apply reuses the
already-existing named state volume under its existing Compose project.

### Current rollout interlocks

Only the diagnostic and preflight are exposed for dispatch while this source
is under review. The checked-in image lock is intentionally empty; the forced-command boundary is also check-only until a reviewed adoption of
the standalone Tracker container is rehearsed with the exact bind paths, Rails environment, UID/GID,
and Pi 4 namespace. An older workspace bind must not shadow the immutable
Rails image; preserve the old container stopped alongside the new release so
rollback can recover it without creating a second writer.

There is no live app registration or routing proof yet. The target-side
candidate now stages Tracker without starting it, retains the old container,
keeps the existing /data and workspace storage directory and the fixed
read-only credential bind, and only switches after proving the old container
stopped. It can restore the prior Easy Apply image by verified local image
ID and existing state volume. Stopped same-generation containers are the
only recovery case implemented; missing containers and later generations
remain guarded. The target requires the exact release pins in a root-owned
review receipt even for a pull-only preflight.
 The VM's runtime
preflight expects the verified private source/account receipt; the source
registration and account-setup helpers are not invoked by the deployment
controller in this draft. Tailnet intent and its fixtures are not evidence of
live access policy. Do not set an approval flag or expose a deploy/recover
button to bypass those interlocks. No operator should install these templates
on the current hosts based on this draft alone.

### Staging the route-only workflow

`deploy/job-apps/job-app-route.workflow.yml.in` is the private caller
template. Install it as `.github/workflows/job-app-route.yml` in the
private deployment repository only after source review and pinning the
reviewed public commit. Keep the public workload deployment commands
disabled. The route-only request carries no app image or revision.

Before dispatch, the existing fixed Pi forced-command deployment entry
needs the reviewed modules and a root-owned `reviewed-route-policy.json`
beside its profile. Supply this receipt only after the policy is saved,
the complete policy diff is accepted, and the live filter passes. The
route operation verifies admission again before apply and acceptance.
On the VM, use `job_app_vm_runtime.plan` and `render_units` with the
existing `bridge.service.in` template. Stage both user units inactive.
Existing private credentials, configs and verified Executor account
bindings are required and remain outside the source artifact.

Recover with the same reviewed public commit and the exact original
workflow run ID and attempt. Recovery uses only the recorded route,
origin and bridge ownership and does not call the workload lifecycle.

### Executor loopback candidate

The opt-in loopback renderer and bridge keep both MCP ports inside Executor's
container network namespace. Start the bridge only in that namespace. Do not
publish either port or bind it to the VM gateway. Verify access from Executor
and denial from a separate peer on both address families before migration.
The existing route workflow still uses the account-backed contract.

The loopback source uses no Executor app accounts. It pins both full tool
catalogs and retains Executor approval for actions outside the known read
sets. The Tracker bridge uses the native OAuth endpoint for its full
catalog. Its existing private endpoint still exposes seven reads.

The protected workflow's loopback check reads the Pi route admission and
checks metadata for `tracker-upstream-token` and `easy_apply-upstream-token`
in the VM's existing owner-private job-app store. It never opens these
files or reads an Executor account binding. Tracker requires a production
issuer that can provide the Rails read and write scopes. The check does
not activate the routes or establish that a present credential is valid.

### Fixed Unix peer transport

The socket peer replaces the VM-to-Pi bearer bridge. Executor reaches only
its own container loopback. A sidecar shares that namespace and mounts only
the reviewed source and dedicated SSH configuration read-only. It connects to
the host-key-pinned Pi peer over the private route. The Pi forced command
accepts only the two static app names and dispatches only to their own Unix
sockets. The app authenticates the real nonroot UID with SO_PEERCRED.

The installation requires a dedicated Pi socket relay account with no sudo,
no shell command or forwarding access over SSH, and one VM-only pinned key.
The existing lifecycle account remains separate. Keep job TCP Serve ports
off. Mount each socket directory only into its owner app and connect through
the dedicated relay. Executor's existing admin authentication and approval
policies remain in force. Easy Apply retains its current authentication on
the Pi-local shared loopback hop. No key from either app goes to the VM.

Before changing a live route, require exact released app digests, both
approved socket launch contracts, and a protected install receipt. Verify
that peers without the dedicated key and local UIDs outside the relay
cannot connect, and that a sibling container cannot reach the loopback
listeners. Stop only the named sidecar during route rollback and restore
the prior Executor configuration and app source deployments. Do not invoke
application tools during rollout verification.
