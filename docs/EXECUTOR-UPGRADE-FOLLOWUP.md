# Executor upgrade and private job apps

This draft keeps production pinned at beta.12 and does not change the deploy
workflow. The account comparison code is a qualification building block for
the beta.79 migration, not a deploy or approval gate on its own. The pinned
OAuth discovery support and SQLite WASM lab remain separate changes.

## Upgrade acceptance

1. Snapshot the complete Executor data volume on the deployment VM. Start
   beta.79 from a disposable private copy with no published ports or outbound
   network and verify the pinned image and authenticated inventory. Keep
   the original volume untouched and the previous image ready.
2. Verify the same app IDs, required tool paths, migrated account selections,
   and equivalent MCP connection/grant permissions on the copy. The initial
   checker accepts only unambiguous owner-scoped, single-valued legacy bindings
   with nonempty selections and explicit active deployment identities. Empty
   profile inventories are not qualification evidence.
   Any app copy, ownership transfer, shared/multiple account, changed grant, or
   unsupported shape needs its own proof before promotion. Cover Devsy,
   MemoryD, and the retained SQLite WASM app where present. Keep private
   identifiers and credentials on the VM.
3. Wire the existing compact schema adapter to the verified beta.79 deployment
   and check it through the real tunnel. Do not recreate Codex Action Server
   or silently fall back to a default Devsy account.
4. Rehearse rollback to the original volume and version. A rollback to an old
   image over a migrated volume is not sufficient.

## Job app acceptance

Treat these as independent from the version bump where the old version can
support discovery and safe calls.

- Job Hunt Tracker: route Executor to a private read-only app endpoint, not
  PostgreSQL. Keep the app's working database connection and the other Tracker
  endpoints unchanged. Verify the route can only be used by the intended caller.
- LinkedIn Easy Apply: wire only the approved search tools over a private route.
  Before user sign-in, prove status/results with a never-created fixture run
  identifier. Do not expose application submission. Do not attempt login or
  general catalog import during qualification.
- Register and verify both apps through Executor with exact read-only results and
  rejection of out-of-scope requests. An HTTP health check alone is not proof.

No CAS revival, new public listener, database relay, or changes to the Pi 4.
