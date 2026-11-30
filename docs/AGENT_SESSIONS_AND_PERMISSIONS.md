# Agent sessions and permissions

`dwn-rs-agent` exposes generic session lifetimes and the generic Permissions
API. Neither owns auth persistence or Connect policy: durable session and
revocation bindings belong to the auth layer, and connection-status decisions
belong to the Connect layer.

## Sessions

`session::AgentSessionOwner` owns one connected identity's current lifetime. It
supplies its shared `IdentityVault` to every session it starts, so lock truth
stays with the vault:

- `start` fences the previous lifetime before constructing the replacement and
  reports any previous-lifetime cleanup failure.
- `lock`, `unlock`, `disconnect`, and `shutdown` end the lifetime before
  awaiting fallible cleanup. A failed unlock never reactivates an old lifetime.
- `AgentSession` guards credentials, permissions, sync control, and DWN
  processing. Each guarded operation rejects an ended lifetime or a locked
  vault before dispatch, cancels in-flight work through its
  `CancellationToken`, and discards a result that settled after retirement.

`AgentSessionParams` carries the connected DID, optional delegate DID, identity
metadata, an optional recovery phrase (first local connect only), and the exact
credential keys this lifetime may remove. `retained_credential_keys` are never
removed by a session teardown, and the guarded credential facade only reads or
writes keys this lifetime declares and does not retain, so a replacement cannot
reach a retained revocation-retry credential by name.

Cleanup is deliberately scoped. Lock preserves encrypted persisted credentials
for authenticated restoration. Disconnect, replacement, and shutdown remove only
the session's declared keys, excluding keys the replacement now owns and keys a
revocation-retry owner retains. Credential mutation and scoped teardown share one
per-lifetime lock, so a write that settles after retirement is dropped and a write
that already landed is removed by teardown; no compare-and-swap or value
comparison is assumed, and an equal-valued replacement write is not mistaken for
the retired one. A replacement lifetime is published only after the previous
lifetime's cleanup settles.

Two consequences follow from that ordering. A write authorized while the session
was live can still commit after the lifetime ends on the lock or failure paths,
because those paths preserve credentials; it is a committed effect of a live
submission and can never revert or delete a later lifetime's write. And when a
replacement re-declares a key name the retired lifetime owned, the value already
in the store carries forward until the replacement writes; hosts that want a
clean value should not reuse a retired name. Owner transitions are serialized
across their vault and credential-store I/O, so `unlock` holds that lock through
key derivation and a host-injected store whose operations never settle blocks
every transition; hosts must bound both. Because a replacement is published only
after cleanup settles, `current()` is `None` during that window; a caller that
needs the replacement should use the `SessionStart` return instead of polling.

The session exposes only its guarded credential, permissions, sync, and DWN
facades. A host that independently kept one of the injected `Arc` capabilities
retains that capability directly; that is the documented exception, not a
session-blessed bypass. The retained-key boundary is declaration-based in the
same way: a later lifetime that declares a retained key uses the host's own
authority, equivalent to the retained `Arc`.

## Permissions

`permissions::PermissionsApi` builds and discovers Records in
`https://identity.foundation/dwn/permissions`:

- eight operations: create request, create grant, create revocation, fetch
  requests, fetch grants, is-grant-revoked, get-permission-for-request, clear;
- `store=false` signs without dispatch or cache mutation; `store=true` requires
  the normal admission `202`;
- local reads use normal DWN processing; explicit remote reads use the verified
  remote boundary and never become local admitted state;
- an authenticated revocation `404` is false, `200` with a record is true, and
  any other status, missing entry, missing record, or failure is an error.

Grant selection requires exact grantor/grantee, the active
`dateGranted <= now < dateExpires` window, the optional delegated flag, and a
legal typed scope. It ranks exact interface/method first, then scope
specificity, later expiry, and later grant date; a complete tie keeps the first
supplied entry.

Catalogs are per instance and per connected/delegate pair, live 60 seconds, and
are capped at 100. A cached miss refreshes before the typed no-grant error.
Ordinary refreshes coalesce; a forced refresh waits for a preexisting read and
then performs its own. Stored grant/revocation mutations, `clear`, and session
teardown advance a generation so old in-flight reads cannot repopulate the new
cache. A selected grant is still only a candidate capability: normal DWN
admission decides whether an operation is authorized.

Sync control targets a complete connected/delegate/generation binding. A
binding retired by session teardown records a delayed startup as stopped, so it
cannot begin intake or disturb its replacement. `MemorySessionSyncControl`
retains one retired binding per ended generation for the lifetime of the
control; a long-lived production control should prune generations older than its
serving window rather than reuse an unbounded in-memory instance.

## Knowledge follow-ups

This page documents the implemented surface; the semantic allocation still owed
to the knowledge repository remains:

- a dedicated generic session/permissions knowledge page and allocated
  invariants for session generation isolation, grant ranking, and catalog
  race/fencing behavior (no local invariant IDs are invented here); the
  session-isolation contract should record that credential mutation serializes
  with scoped teardown at the session boundary rather than comparing store
  values, that a write submitted while live may still land on the preserving
  lock/failure paths, and that same-key reuse across generations carries the
  prior value into the new lifetime;
- an extended `conformance/permissions.md` covering the eight operations, the
  catalog cache and generation fence, and the session lifecycle guard;
- package-map/current-baseline updates for the `dwn-rs-agent` session and
  permissions surface;
- a core follow-up for `RecordsWriteAuthorizationPayload` CID serialization,
  which this API bypasses with the TypeScript-shaped signed payload.
