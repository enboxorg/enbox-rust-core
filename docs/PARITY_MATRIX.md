# Parity Matrix — Enbox upstream `b619c75878b68cd4f21ffa76d60f760d43b0bacd`

Versioned parity inventory for `enbox-rust-core` against the pinned upstream baseline. Tracking issue: #246.

- **Audited upstream:** `enboxorg/enbox@b619c75878b68cd4f21ffa76d60f760d43b0bacd` (`@enbox/dwn-sdk-js` 0.4.34, `@enbox/agent` 0.8.56, `@enbox/auth` 0.6.104, `@enbox/connect` 0.1.31, `@enbox/dids` 0.1.16, `@enbox/modules` 0.2.128, `@enbox/local-node` 0.0.42, `@enbox/dwn-server` 0.1.50, `@enbox/dwn-clients` 0.4.42, `@enbox/api` 0.6.100, `@enbox/crypto` 0.1.13, `@enbox/dwn-sql-store` 0.0.59).
- **Pin file:** [`.enbox-version`](../.enbox-version) (enforced by `fixture-provenance` and `schema-drift` CI jobs).
- **Vocabulary:** the wire vocabulary is `Modules` (ADR 0010, `enbox-parity`, not normative DWN draft semantics). The DWN draft still says `Protocols`; this is a documented divergence.
- **Status values:** `parity` (evidenced by a named test or fixture), `partial` (subset implemented), `missing` (not implemented), `legacy Rust extension` (surface removed upstream; retained and being removed). Every non-`parity` row links a currently open owning issue.
- **Fixture notes:** fixtures tagged `oracle: "rust-extension"` record Rust-native surfaces that upstream removed; they pin `source.commit` to the last upstream commit that contained the surface and are exempt from the `.enbox-version` equality rule.

## Maintenance rule

A PR that changes parity-affecting behaviour (DWN handlers, wire shapes, encryption, resolution, agent/auth surfaces, transport) updates the affected rows of this matrix in the same PR, or states in the PR description why no row changes. A row moves to `parity` only with a cited test or fixture; closing an issue alone never does.

## DWN interface / method surface

| Surface | Rust status | Evidence / remaining owner |
| --- | --- | --- |
| Records Read | parity | `handlers/records/read.rs`; fixtures `descriptor.roundtrip`, loopback interop. |
| Records Write | parity | `handlers/records/write.rs`, `integrity.rs`; `handlers/records/tests/` (convergent latest-state, data CID/size, `Encryption::validate`), `tools/conformance/typescript-permissions-records.test.ts`. Attestation and schema/format admission are separate rows. |
| Records Query | parity | `handlers/records/query.rs`; fixture `dwn/records/tag-query-filters.json` + `typescript-records-query.test.ts`; read-time `$recordLimit` occupancy in `stores/occupancy.rs`. Attester filter semantics: see attestation row. |
| Records Count | parity | `handlers/records/count.rs`; `records_write_read_query_and_count_published_inline_data` and count helpers in `handlers/records/tests/mod.rs`; descriptor roundtrip fixture. No TS-adapter fixture for counts. |
| Records Delete | parity | `handlers/records/delete.rs`; tombstone/prune and retained-ancestry tests; `dwn/records/collection-grant-invocation.json`. |
| Records Subscribe | parity | Handler + loopback WebSocket interop; native/WebSocket path gated on tenant admission (`crates/dwn-rs-stores/tests/battery/records_subscribe_tenant_gate.rs`, PR #396). |
| Modules Configure | parity | `handlers/modules/configure.rs`, `tests.rs`; fixtures `dwn/protocols/configure-definitions.json`, `authorization-corpus.json`; wire cutover test `tests/modules_wire_cutover.rs` (ADR 0010). Directives `$role`, `$size`, `$tags`, `$recordLimit`, `$immutable`, `$squash`, `uses`, `$ref`, `crossProtocolRole`; `$delivery` is accepted as a definition field only (see `$delivery` row). |
| ModulesConfigure stored-initial-write revalidation / config-validity reconciliation | missing — #400 | `ModulesConfigure` checks encryption-policy compatibility against stored records but does not revalidate stored initial writes or reconcile config validity when a definition is updated. |
| Modules Query | parity | `handlers/modules/query.rs`; unsigned queries see published modules only; a signed query whose grant scope mismatches falls back to published-only (`crates/dwn-rs-core/src/handlers/modules/tests.rs`, PR #397). |
| Module inheritance / composition (`uses`, `$ref`) | parity | `handlers/records/tests/composition.rs`, `handlers/modules/tests.rs`, `interfaces/messages/modules/graph.rs`; fixture `authorization-corpus.json`. |
| Module type schema / dataFormat admission at RecordsWrite | parity | `handlers/records/policy.rs`; `handlers/records/tests/module_type.rs`. |
| Messages Read | parity | `handlers/messages/read.rs`; `handlers/messages/tests.rs`; descriptor fixtures. |
| Messages Query | parity | `handlers/messages/query.rs` (feed-backed); fixture `dwn/messages/query-replies.json` executed against seeded durable feeds; `stores/replication_feed_conformance.rs`. |
| Messages Subscribe | partial — #257 | `handlers/messages/subscribe.rs` over the durable wake bus (in-process tests); scope-filtered wakes are open (#257); agent live lifecycle is #192. |
| Messages Sync / StateIndex | legacy Rust extension — #211 | Upstream removed `MessagesSync`/`StateIndex`/SMT (`25821eda`); Rust retains them only until durable-feed migration (#188) lets #211 delete them. Not parity; fixtures `state-index.operations` and `messages-sync.replies` carry `oracle: "rust-extension"`. |
| JSON-RPC/HTTP/WS transport | partial — #195 | Done: single-body HTTP framing (`utils/http_rpc_framing.rs`), `rpc.ack`/`rpc.subscribe.close`/`rpc.ping` in `runtime/desktop/ws.rs`, `dwn.processMessage` client. Open: `dwn.applyReplicatedMessage` (upstream `inboundMessage` is an admission helper, not an RPC method), payload-size limits, RPC auth, rate-limit mapping (#195). |
| WebSocket connection flow control and client socket resilience | missing — #390 | No per-socket flow controller (`dwn-server/src/connection/*`) or pooled/parked client sockets (`dwn-clients` `json-rpc-socket.ts`). |

## RecordsWrite payload, authorization, and admission

| Surface | Rust status | Evidence / remaining owner |
| --- | --- | --- |
| Signature payload fields (`recordId`, `descriptorCid`, `contextId`, `attestationCid`, `encryptionCid`, grant/role fields) | parity | `auth/jws.rs` payload type; fixture `jws.general.payload`; `typescript-permissions-records.test.ts`. |
| Permission scopes (`Messages.*`, `Modules.*`, `Records.*`) and grant authorization | parity | Fixtures `authorization-corpus.json`, `permissions-grant-query.json`, `grant-key-coverage.json`; `handlers/records/tests/grant_invocation*.rs`. |
| Records collection reads via author-delegated grants | parity | `handlers/records/tests/delegated_reads.rs` (delegated-grant evaluation for Read/Query/Count/Subscribe, referential integrity, and subscribe-delivery revalidation); `handlers/records/subscribe.rs::tests::delivery_reauth_retained_for_mutable_authority_only`. |
| RecordsWrite attestation verification / attester query | partial — #245 | `attestation` signature field and `attester` filter key exist (`filters/message_filters.rs`, `handlers/records/common.rs`); no attestation verification or attester-semantics proof found in handlers. Ambiguous: audit against TS is the content of #245. |
| Ancestry-only data completion and materialized duplicate replay proofs | missing — #362 | Not ported; ancestry retention itself (ADR 0007) is covered by core tests. |
| Embedded JSON schemas | parity | `tools/conformance/refresh-upstream-schemas.sh`; `schema-drift` CI job. |
| Typed error contracts | partial — #251 | Wire codes match upstream; internal stringly codes remain (#251). |
| Undeclared write `modulePath` structured error | partial — #399 | RecordsWrite admission returns an unstructured detail for an undeclared `modulePath` instead of structured `ModuleAuthorizationInvalidType` (#399). |

## Encryption (JWE) model

| Surface | Rust status | Evidence / remaining owner |
| --- | --- | --- |
| A256CTR content encryption, X25519-HKDF-SHA256+A256KW, `DwnEncryption` envelope, seal wrapping, `roleAudience`, inbound admission | parity | Fixtures `jwe.envelope`, `jwe.aead`, `jwe.keywrap`, `jwe.decrypt`, `jwe.seal` (`fixtures/crypto/jwe-encryption.json`); `Encryption::validate` in RecordsWrite. |
| Protocol-defined encryption policy, control admission/visibility/repair, `roleAudience` resolution, `grantKey`/`wrappedGrantKey` | parity | `handlers/records/control/`, `handlers/records/tests/control/`, `encryption/control.rs`, `permissions/grant_key_coverage.rs`, fixture `grant-key-coverage.json`. |
| Audience key delivery lifecycle; legacy `delegateKeyDelivery` removal | partial — #275 | Legacy delegate-key API removed (FFI break, crates 0.2.0); audience and grant-key delivery lifecycle not yet implemented (#275). |
| Unauthenticated A256CTR hardening (decrypt ordering, (CEK, IV) reuse) | partial — #276 | Same as upstream CTR model; hardening open (#276). |
| Recipient selection from resolved DID `keyAgreement` | parity | `encryption/resolution.rs` tests; `spec/did/did-key-ed25519-key-agreement.json`, `did-dht-key-agreement.json`. |
| Encryption-domain contributions to durable-feed fingerprints | parity | Global, `module:`, `perm:` and `enc:<moduleUri>` domains compose as `module:<M> ^ perm:<M> ^ enc:<M>` (`handlers/messages/common.rs`, `stores/replication_feed_reader.rs`, SQLite `message_store.rs`). Full-access callers get Permissions and Encryption shadow filters on `tag.module`. Covered by `stores/replication_feed_conformance.rs` and `dwn-rs-stores/tests/battery/messages_encryption_domain.rs`. Rust still refuses a fingerprint for an empty-string `module` filter (documented divergence). |
| Legacy JWE General serialization | legacy Rust extension | Removed upstream; not presented as parity. |

## Store contracts and replication

| Surface | Rust status | Evidence / remaining owner |
| --- | --- | --- |
| MessageStore / DataStore / EventLog / ResumableTaskStore contracts (SQLite + in-memory) | parity | `stores/store_conformance.rs`, `concurrent_conformance.rs`, `dwn-rs-stores/tests/battery/`; fixture `message.process`. |
| Durable message feed, progress positions, `ReplicationFeedReader` | parity | `stores/durable_event_log/`, `stores/replication_feed_conformance.rs`, `replication_feed_reader.rs`; SQLite `V2__durable_message_feed.sql`. |
| Migration engine | partial — #263 | Refinery to unified DDL + Rust migration engine (#263). |
| Reconciliation off `MessagesSync`/SMT | partial — #188 | Durable-feed reconciliation in agent sync; legacy path retained until #188/#211. |
| Live agent sync + subscriptions | partial — #192 | Poll/live reconciliation exists; current live durable-feed lifecycle is #192. |
| `sync-next` replication pipeline | missing — #391 | Upstream page-based `sync-next/` replication pipeline not ported; tracked under #387 alongside the shipping sync engine (#188). |
| Sync scope closure for cross-protocol dependencies | missing — #219 | Not implemented. |
| Agent sync quota and push-result classification | missing — #218 | Not implemented. |
| Record delivery `$delivery` participant fan-out | missing — #220 | Field is parsed/validated in definitions; no fan-out. |
| DID service-endpoint discovery, peer forwarding, read proxying | partial — #212 | Endpoint discovery in `dwn-rs-agent/src/agent/did_endpoints.rs` and `sync/endpoint.rs`; peer forwarding and read proxying missing. |
| Cache endpoint / relay node (dwn-relay) | missing — #222 | Not implemented. |
| Serving binary | missing — #243 | No runnable `dwn-rs-server` yet. |

## DID resolution

See [`DID_RESOLUTION.md`](./DID_RESOLUTION.md).

| Surface | Rust status | Evidence / remaining owner |
| --- | --- | --- |
| `did:jwk`, `did:key`, `did:web`, `did:dht` resolution | parity | Fixtures `spec/did/*`, `parity/did/did-web-resolve.json`, `did-dht-vector-2.json`, `interop/did-dht-publish.json`; BEP44 verification in `did-dht`. |
| Resolver cache, single-flight, stale fallback | parity | `auth/resolver/cache.rs` (19 tests). Rust-test evidence only; no TS fixture. |
| Static public-key fallback | legacy Rust extension | Compatibility only after unregistered-method dispatch; cannot shadow native methods. |

## Agent / auth / connect / local-node

| Surface | Rust status | Evidence / remaining owner |
| --- | --- | --- |
| HD vault, secret store, backup/restore, did:dht agent DID | parity | Fixtures `interop/vault-*.json`, `did-dht-publish.json` with TS runners `typescript-vault-*.test.ts`; `crates/dwn-rs-agent/tests/vault_*`. |
| DWN-backed identity/DID/key stores, read-through/module caches, `AgentSession`, permissions API | partial — #199 | `dwn-rs-agent/src/stores/`, `permissions/` (28 tests), `tests/permissions_dwn.rs`; remaining runtime parity under #199. |
| Headless auth and local identity-session lifecycle | missing — #312 | Not ported. |
| Anonymous DWN access and remote response handling | partial — #313 | Open. |
| FFI exposure of `dwn-rs-agent` with cross-runtime proof | partial — #314 | Open. |
| Connect handshake and delegated session lifecycle | partial — #193 | `dwn-rs-agent::auth::connect` retains the legacy grant/revocation helpers only (no key delivery); current envelope and approval ceremony open (#193). |
| Connect `request_uri` relay (server side) | missing — #389 | Upstream `dwn-server/src/connect/connect-server.ts`; Rust serves no relay. |
| `serviceConfig` module and endpoint-change notices | missing — #388 | Upstream `agent/src/service-config.ts` (enbox#1614); no Rust counterpart. |
| Role-authorized followed sync and `RecordsRead` `includeReplicationSupport` | missing — #386 | Descriptor field only; no handler reads it, and there is no followed-source store. Upstream `sync-next` parity target pending #387. |
| Tenant registration, provider auth, proof-of-work, serving-side tenant gate | partial — #196 | `register_tenant` client path in `auth/setup.rs`; proof-of-work and provider-auth plugin model open (#196). |
| Local-node discovery, pairing, node profile | missing — #198 | Not implemented. |
| Standard module definitions (`@enbox/modules`) | missing — #200 | No pinned Rust artifacts for `connect`/`profile`/`preferences`/permissions/encryption-control definitions. |

## Cross-cutting evidence

- Rust native: `cargo test --workspace` (handlers, stores, sync, conformance fixtures).
- Shared fixtures: `tools/conformance/typescript-*.test.ts` at the pinned Enbox commit (CI: `typescript-conformance`).
- dwn-sdk-js native: `bun run --filter @enbox/dwn-sdk-js test:node` (CI: `dwn-sdk-js-reference`).
- Loopback interop: `tools/interop/loopback-interop.test.ts` (CI: `loopback-interop`).
- Provenance/drift gates: `fixture-provenance` (fixture `source.commit` vs `.enbox-version`; rust-extension fixtures exempt) and `schema-drift` (embedded schemas match the pinned commit).
