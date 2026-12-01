# Spec Divergence Ledger

This document preserves a historical divergence record against the
[DIF Decentralized Web Node (DWN) prose specification](https://identity.foundation/decentralized-web-node/spec/)
and maps each entry to the current Enbox DWN draft. It is provenance evidence,
not a conformance suite and not a current-Enbox defect list.

Enbox is based on DIF DWN; its own current draft governs this implementation.
The inspected DIF difference is source lineage, not active Enbox contribution
work, a current-Enbox failure, or a conformance result.

The machine-readable source of truth is
[`fixtures/spec/divergence/ledger.json`](../fixtures/spec/divergence/ledger.json).
This page renders it for humans; when the two disagree, the JSON wins.

## Source identity

The ledger keeps the historical oracle and the current Enbox target as distinct,
machine-readable sources. It never substitutes one for the other.

| Role | Source | Pin | Date |
| --- | --- | --- | --- |
| Historical DIF oracle | `decentralized-identity/decentralized-web-node` | `fbde42a6c26eafe895f9bb6eb60bfaf02a401a4b` | verified 2026-06-11 |
| Current Enbox target | `enboxorg/dwn-spec` | `e3f64910206b41a393c097b87137277d733772df` | recorded 2026-12-01 |
| Supporting TypeScript | `enboxorg/enbox` | `1d02b19555f256ecb9f7df5a47048425c549a6d7` | recorded 2026-12-01 |
| Supporting Rust admission | `enboxorg/enbox-rust-core` | `5268b19d96adb5729e207c603d6200085e180a54` | recorded 2026-12-01 |
| Supporting Rust constructor | `enboxorg/enbox-rust-core` | `4b7a039f8b11c672983a9922f040fc088b28069d` | recorded 2026-12-01 |

The historical anchors are `spec/spec.md:375-377`, `:1028`, `:1174-1178` and
`:1186`. The current Enbox draft anchors are `spec/spec.md:645-655`,
`:1151-1152` and `:1395-1428`.

On 2026-12-01 the DIF main-branch `spec/spec.md` was retrieved and found
byte-identical to the file at the recorded commit. That observation is scoped to
that file: it does not claim that other DIF files, the rendered site, or future
upstream revisions are frozen.

## Tiered correctness model

Correctness in this crate is anchored in tiers, from strongest to weakest:

1. **External spec floor.** Where a published specification or test vector
   defines an exact value (e.g. the CIDv1/DAG-CBOR `descriptorCid` algorithm),
   that value is the source of truth. These checks live under
   [`fixtures/spec/`](../fixtures/spec/) with `oracle: "spec"` and are genuine
   PASS/FAIL conformance assertions — independent of any TypeScript output.

2. **Enbox TypeScript reference implementation.** Where the DWN prose spec is
   silent, incomplete, or wrong, behavior matches the current Enbox
   implementation ([`@enbox/dwn-sdk-js`](https://github.com/enboxorg/enbox)) so
   that this crate interoperates with the ecosystem. The TS-parity fixtures
   ([`fixtures/manifest.json`](../fixtures/manifest.json)) pin that behavior.

3. **Historical divergence ledger (this document).** A dated record of places
   where the historical DIF prose at `fbde42a6` and the implementation differed,
   preserved as upstream-contribution evidence. A regression-marker test
   (`ledger_divergences_still_hold` in
   `crates/dwn-rs-core/tests/conformance_fixtures.rs`) recomputes the contrasting
   historical values for entries that have an executable proof and fails if the
   preserved literals or the divergence change. The `recordId` entry's proof must
   stay executable; validation rejects a non-executable proof for it, so the
   preservation controls cannot be skipped by clearing that flag. It does not
   fetch upstream, so it cannot detect an upstream edit without a source refresh.
   The ledger is not a conformance count.

## Divergence classes

Classes are scoped to the historical DIF target. They are not current Enbox
draft classes.

| Class | Meaning |
| --- | --- |
| `spec-wrong` | The prose defines an algorithm, but it is incorrect / non-interoperable. |
| `spec-silent` | The behavior is required in practice but the prose never defines it. |
| `spec-todo` | The relevant spec section exists but is an empty `::: todo :::`. |
| `impl-extension` | The spec is correct; **our** impl (often inherited from the enbox fork) is the side that diverges. An our-side matter, not an upstream filing. |

## Historical entries (DIF `fbde42a6`, 2024)

| ID | Surface | Historical class | Historical DIF spec says | Current Enbox target |
| --- | --- | --- | --- | --- |
| `records-write-recordid-author` | `RecordsWrite.recordId` | `spec-wrong` | Record ID Generation computes `recordId = CID({ descriptorCid })`: a single-field `{ descriptorCid }` envelope that **omits the author** and **does not inline descriptor fields**. `entryId` inherits the same process. | **Aligned** for the scoped formula: `CID({ ...descriptor, author })` (`spec/spec.md:645-655`; TS `records-write.ts:544-552,757-765`; Rust `common.rs` `entry_id()`). |
| `records-write-contextid-todo` | `RecordsWrite.contextId` | `spec-todo` | `Computed Context IDs` is an empty **TODO**; `spec.md:1028` states the presence rule but no algorithm. | **Aligned** for the scoped derivation: root `contextId = recordId`; child `contextId = parentContextId + "/" + recordId` (`spec/spec.md:1395-1428`; TS `records-write.ts:544-552,700-710`; Rust constructor `parameters.rs:353-386` and admission `common.rs:72-144`). |

Both entries retain the historical `contribute-upstream` disposition as a dated
record. It is not an active Enbox contribution backlog: Enbox already carries the
current formulas, and the inspected DIF difference is lineage/provenance
evidence.

## Historical implementation behavior (dated record)

The `impl.behavior` fields in the JSON describe the 2024 DIF/TypeScript-era
model. The context entry's "When `descriptor.protocol` is set" wording is a
dated description of that model, not the current constructor or admission rule.
It is preserved so the historical claim remains recoverable.

Current behaviour differs and is pinned to code:

- Typed construction derives `contextId` unconditionally, with root
  `contextId = recordId` and child `contextId = parentContextId + "/" +
  recordId` (`crates/dwn-rs-core/src/interfaces/messages/descriptors/records/parameters.rs:353-386`
  at `4b7a039`).
- Admission validates the signed `contextId` and requires a parent-less initial
  write to carry `contextId == recordId`, without a protocol/module gate
  (`crates/dwn-rs-core/src/handlers/records/common.rs:72-144` at `5268b19`).

This corrects the stale protocol-gate description in the historical verification
basis. It records current behaviour; it does not change validation logic.

## Retired divergences

| ID | Surface | Class | Resolution |
| --- | --- | --- | --- |
| `records-write-contextid-protocol-guard` | `RecordsWrite.contextId` (protocol guard) | `impl-extension` | **Resolved by realigning the impl.** `validate_records_write_integrity` previously required a `contextId` on every write and enforced `contextId == recordId` for any parent-less root with no protocol gate (inherited from the enbox fork). It was realigned to treat `contextId` as optional + consistency-checked and to gate the root check behind `descriptor.protocol` at that time. Current admission keeps the signed-`contextId` consistency check and the parent-less root equality check without the protocol gate. No longer a divergence. |

**entryId.** The spec *does* define `entryId` — `spec.md:1186-1187` derives it via the
Record ID Generation Process and uses `entryId == recordId` as the initial-write
check. It is therefore **not** an independent divergence: it inherits the
recordId defect and is folded into that entry. The only residual `entryId`
issue is editorial — there is no standalone "Entry ID Generation" heading — and
that is wording, not a divergence.

## Executable proof: `records-write-recordid-author`

For the reused `records-write-basic` descriptor with author `did:example:alice`:

- `descriptorCid` = `bafyreidgpqe6zujtci3k7gze4dh7e7prapj3tqer6cvpzhuyzil7ju6wo4`
- **impl** `recordId` = `CID({ ...descriptor, author })` = `bafyreig7m4ezumnhkzmnn6gvlxm63lqm63rppi5pt67shyyke7jaasabxa`
- **historical DIF prose** `recordId` = `CID({ descriptorCid })` = `bafyreicroejdjo7rmrvzohxukhwzefknntzgdhxqxkorbsutqlidm5p7di`

The two differ in both axes captured above (author present vs absent; descriptor
fields inlined vs a single-field envelope). The regression marker pins the
descriptor and author independently of the derived literals and asserts the
literals remain distinct, so a coordinated regeneration of inputs and outputs
still fails. The `contextId` generation entry has no executable proof: the
historical algorithm is a spec TODO, so there is nothing to recompute.

## Preservation controls

`ledger_divergences_still_hold` and its negative controls assert:

- the historical DIF organization, repository, commit, verification date and
  anchors remain machine-readable and distinct from the current Enbox target;
- the current Enbox draft pin, anchors and supporting TS/Rust evidence remain
  present, and each entry records an `aligned` scoped status;
- the two stable entry IDs remain exactly present, with their historical
  classes, dispositions and `upstream: null` preserved;
- the executable descriptor, author and all three proof literals remain
  byte-identical and recompute correctly;
- omitting `author`, changing a literal, removing an entry, collapsing the two
  source identities, relabelling a historical class, changing the current-target
  status, removing the current-target mapping, or resurrecting the retired
  protocol-guard entry each fail validation.

## Upstream filing plan (not yet filed)

Nothing here has been filed upstream, and this task does not authorize filing.
The ledger remains historical evidence rather than an active Enbox contribution
obligation. If a human later decides to file against DIF, the preserved plan is:

- **One combined issue, not three.** `recordId` and `contextId` are the same
  family of defect (the RecordsWrite ID surfaces) and `entryId` folds into
  `recordId`. A single issue is clearer than three fragmented ones.
- **Issue-first, not a cold PR.** The DIF spec repo
  (`decentralized-identity/decentralized-web-node`) is dormant; open an issue to
  re-establish contact before sending prose.
- **Coordinate with stale draft PR #257.** It touches the same prose but does
  **not** fix these defects; our wording should be reconciled with it rather
  than collide.
- **No `dwn-sdk-js` artifact needed.** The reference impl is already correct
  (it is the de-facto standard); only the spec must catch up.
- **Venue undecided — hold.** Confirm the right venue/maintainer before posting.

## Historical verification basis (2026-06-11, preserved)

Recorded against the DIF sources as they stood on **2026-06-11**:

- DIF DWN prose spec (`spec.md`) @ commit `fbde42a6` (2024): Record ID
  Generation `spec.md:375` (`#recordid-generation`); entryId `spec.md:1186-1187`
  (`#record-entry-id`); Computed Context IDs `spec.md:1174-1178` — empty
  `::: todo :::` (`#computed-context-ids`); contextId presence rule `spec.md:1028`.
- `@tbd54566975/dwn-sdk-js` @ main (2024): `getEntryId()` = `CID({ ...descriptor, author })`;
  contextId computation and the root integrity check are both gated on
  `descriptor.protocol !== undefined`.
- enbox fork `packages/dwn-sdk-js/src/interfaces/records-write.ts`: protocol gate
  removed in the contextId *computation* ("all records belong to a protocol");
  `validateIntegrity` treats `contextId` as optional and gates the root check on
  `parentId === undefined`.
- Rust impl `crates/dwn-rs-core/src/handlers/records/common.rs`: `entry_id()`
  matches upstream `getEntryId()`; `validate_records_write_integrity()` was
  realigned to upstream (optional + consistency-checked `contextId`, root check
  gated behind `descriptor.protocol`).

## Current-behaviour annotation (2026-12-01)

The historical basis above is preserved as written. Current code differs from
its protocol-gated description:

- Typed construction derives `contextId` unconditionally for root and child
  writes (`parameters.rs:353-386` at `4b7a039`).
- Admission validates the signed `contextId` against the authorization payload
  and, for a parent-less initial write, requires `contextId == recordId`
  without a protocol/module gate (`common.rs:72-144` at `5268b19`).

This annotation records current behaviour; it does not rewrite the dated
verification record and does not change validation logic.
