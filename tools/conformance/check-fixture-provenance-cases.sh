#!/usr/bin/env bash
# Exercises tools/conformance/check-fixture-provenance.sh against synthetic
# fixture trees so the ledger-specific source-role branch and the unchanged
# TS-parity/spec-fixture rules have executable regression coverage.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
gate="${repo_root}/tools/conformance/check-fixture-provenance.sh"
ledger_source="${repo_root}/fixtures/spec/divergence/ledger.json"
pin="1111111111111111111111111111111111111111"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

mkdir -p "${work}/tools/conformance" "${work}/fixtures/spec/divergence" "${work}/fixtures/parity"
cp "${gate}" "${work}/tools/conformance/check-fixture-provenance.sh"
printf '%s\n' "${pin}" > "${work}/.enbox-version"
cp "${ledger_source}" "${work}/fixtures/spec/divergence/ledger.json"
printf '{"oracle":"spec","source":{"spec":{"name":"synthetic"}}}\n' \
  > "${work}/fixtures/spec/conformance.json"
printf '{"oracle":"typescript","source":{"commit":"%s"}}\n' "${pin}" \
  > "${work}/fixtures/parity/typescript.json"

run_gate() {
  bash "${work}/tools/conformance/check-fixture-provenance.sh" >/dev/null 2>&1
}

expect_pass() {
  if ! run_gate; then
    echo "expected provenance gate to pass: $1" >&2
    exit 1
  fi
}

expect_fail() {
  if run_gate; then
    echo "expected provenance gate to fail: $1" >&2
    exit 1
  fi
}

expect_pass "baseline ledger, spec fixture and TS-parity fixture"

printf '{"source":{"spec":{"name":"synthetic"}}}\n' \
  > "${work}/fixtures/spec/no-oracle.json"
expect_fail "spec fixture without oracle"
rm "${work}/fixtures/spec/no-oracle.json"

printf '{"oracle":"typescript","source":{"commit":"%040d"}}\n' 0 \
  > "${work}/fixtures/parity/wrong-pin.json"
expect_fail "TS-parity fixture with a stale pin"
rm "${work}/fixtures/parity/wrong-pin.json"

python3 - "${work}/fixtures/spec/divergence/ledger.json" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    ledger = json.load(handle)
del ledger["source"]["currentTarget"]["commit"]
with open(path, "w", encoding="utf-8") as handle:
    json.dump(ledger, handle)
PY
expect_fail "ledger without a current-target commit"
cp "${ledger_source}" "${work}/fixtures/spec/divergence/ledger.json"

python3 - "${work}/fixtures/spec/divergence/ledger.json" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    ledger = json.load(handle)
ledger["source"]["currentTarget"]["commit"] = ledger["source"]["spec"]["commit"]
with open(path, "w", encoding="utf-8") as handle:
    json.dump(ledger, handle)
PY
expect_fail "ledger with collapsed historical/current identity"
cp "${ledger_source}" "${work}/fixtures/spec/divergence/ledger.json"

python3 - "${work}/fixtures/spec/divergence/ledger.json" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    ledger = json.load(handle)
del ledger["entries"][0]["currentTarget"]
with open(path, "w", encoding="utf-8") as handle:
    json.dump(ledger, handle)
PY
expect_fail "ledger entry without a current-target mapping"
cp "${ledger_source}" "${work}/fixtures/spec/divergence/ledger.json"

expect_pass "restored ledger, spec fixture and TS-parity fixture"
