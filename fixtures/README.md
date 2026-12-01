# Enbox Conformance Fixtures

Fixtures under this directory capture observable behavior from the current TypeScript `@enbox/dwn-sdk-js` implementation.

Rust tests must load these files directly and must not require Bun, Node, or the TypeScript workspace at test runtime.

`manifest.json` is the entry point used by conformance runners. See `docs/CONFORMANCE.md` for the shared runner contract.

`spec/divergence/ledger.json` is not a conformance suite. It preserves a dated DIF DWN draft oracle and its executable proof, and maps each entry to the current Enbox target. See `docs/SPEC_DIVERGENCE.md`.

## Status Values

- `supported`: the active Rust model is expected to parse and re-serialize the fixture descriptor byte-for-byte at the JSON level.
- `known_gap`: the fixture captures valid current Enbox behavior that the inherited Rust model does not represent yet, or a derived corpus entry whose declared inputs or assertions still need repair. Name the specific blocker; a fixture or harness gap is not evidence of missing Rust behavior. Raw CID parity is still checked.
