#!/usr/bin/env bash
# Fixture provenance gate.
#
# Three oracle tracks live under fixtures/:
#   - TS-parity fixtures: expected values mirror @enbox/dwn-sdk-js. Each such
#     fixture MUST pin source.commit == .enbox-version.
#   - Spec fixtures (fixtures/spec/**): expected values come from an external
#     specification or test vector. Each MUST declare oracle "spec" and a
#     source.spec block, and MUST NOT carry a source.commit (it is not anchored
#     to the TS impl).
#   - Rust-extension fixtures: expected values mirror a Rust-native surface that
#     upstream removed (e.g. MessagesSync/StateIndex). Each MUST declare oracle
#     "rust-extension", a source.issue link, and a source.commit pointing at the
#     last upstream commit that still contained the surface (removedUpstreamAt
#     records where it disappeared). These are exempt from the .enbox-version
#     equality rule because the surface no longer exists upstream.
#
# A fixture that fits none of these tracks FAILS — silently skipping such files
# previously let unprovenanced fixtures masquerade as conformance.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
pin_file="${repo_root}/.enbox-version"

pin="$(grep -v '^#' "${pin_file}" | grep -v '^[[:space:]]*$' | head -1 | tr -d '[:space:]')"
if [ "${#pin}" -ne 40 ]; then
  echo "Expected a 40-character commit SHA in .enbox-version, got: ${pin}" >&2
  exit 1
fi

status=0
while IFS= read -r -d '' file; do
  rel="${file#${repo_root}/}"
  commit="$(grep -o '"commit"[[:space:]]*:[[:space:]]*"[^"]*"' "${file}" | head -1 | sed 's/.*"\([0-9a-f]\{40\}\)".*/\1/' || true)"

  case "${rel}" in
    */manifest.json)
      # Manifest index files list sets/suites; they carry no expected values
      # and therefore need no per-fixture provenance.
      ;;
    fixtures/spec/divergence/ledger.json)
      # Historical divergence ledger: source.spec is the dated DIF oracle and
      # source.currentTarget is the current Enbox target. Both identities are
      # required, machine-readable and distinct. The ledger is provenance, not
      # a spec conformance fixture, so it may pin commits; the generic
      # fixtures/spec/* rules below stay strict for every other spec fixture.
      if ! grep -Eq '"oracle"[[:space:]]*:[[:space:]]*"spec"' "${file}"; then
        echo "${rel}: divergence ledger must declare \"oracle\": \"spec\"" >&2
        status=1
      fi
      if ! python3 - "${file}" "${rel}" <<'PY'
import json
import re
import sys

path, rel = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as handle:
    ledger = json.load(handle)

errors = []
hex40 = re.compile(r"^[0-9a-f]{40}$")


def require(condition, message):
    if not condition:
        errors.append(message)


def require_block(block, label):
    require(isinstance(block, dict), f"{label} must be an object")
    return block if isinstance(block, dict) else {}


def require_strings(block, keys, label):
    for key in keys:
        value = block.get(key)
        require(
            isinstance(value, str) and value != "",
            f"{label}.{key} must be a non-empty string",
        )


def require_anchors(block, label):
    anchors = block.get("anchors")
    require(
        isinstance(anchors, list)
        and bool(anchors)
        and all(isinstance(anchor, str) and anchor for anchor in anchors),
        f"{label}.anchors must be a non-empty string array",
    )


source = require_block(ledger.get("source"), "source")
historical = require_block(source.get("spec"), "source.spec")
current = require_block(source.get("currentTarget"), "source.currentTarget")
observation = require_block(source.get("observation"), "source.observation")

require_strings(historical, ("organization", "repository", "verifiedOn"), "source.spec")
require_anchors(historical, "source.spec")
require(
    isinstance(historical.get("commit"), str)
    and hex40.match(historical["commit"]) is not None,
    "source.spec.commit must be a 40-character commit",
)
require_strings(current, ("repository",), "source.currentTarget")
require_anchors(current, "source.currentTarget")
require(
    isinstance(current.get("commit"), str)
    and hex40.match(current["commit"]) is not None,
    "source.currentTarget.commit must be a 40-character commit",
)
require(
    historical.get("commit") != current.get("commit"),
    "source.spec.commit and source.currentTarget.commit must be distinct",
)
require(
    observation.get("matchesCommit") == historical.get("commit"),
    "source.observation.matchesCommit must equal the historical commit",
)
require_strings(observation, ("performedOn", "path", "statement"), "source.observation")

entries = ledger.get("entries")
require(isinstance(entries, list) and bool(entries), "entries must be a non-empty array")
if isinstance(entries, list):
    for entry in entries:
        if not isinstance(entry, dict):
            errors.append("each entry must be an object")
            continue
        target = entry.get("currentTarget")
        if not isinstance(target, dict):
            errors.append(f"entry {entry.get('id')} must include a currentTarget mapping")
            continue
        require(
            target.get("status") in ("aligned", "divergent", "not-evaluated"),
            f"entry {entry.get('id')} currentTarget.status must be a known status",
        )
        require_anchors(target, f"entry {entry.get('id')} currentTarget")

for error in errors:
    print(f"{rel}: {error}", file=sys.stderr)
sys.exit(1 if errors else 0)
PY
      then
        status=1
      fi
      ;;
    fixtures/spec/*)
      # Spec oracle: require oracle="spec" + a source.spec, forbid source.commit.
      if ! grep -Eq '"oracle"[[:space:]]*:[[:space:]]*"spec"' "${file}"; then
        echo "${rel}: spec fixture must declare \"oracle\": \"spec\"" >&2
        status=1
      fi
      if ! grep -Eq '"spec"[[:space:]]*:' "${file}"; then
        echo "${rel}: spec fixture must include a source.spec block" >&2
        status=1
      fi
      if [ -n "${commit}" ]; then
        echo "${rel}: spec fixture must NOT pin source.commit (it is not TS-anchored)" >&2
        status=1
      fi
      ;;
    *)
      if grep -Eq '"oracle"[[:space:]]*:[[:space:]]*"rust-extension"' "${file}"; then
        # Rust-extension oracle: upstream removed the surface. Require an issue
        # link and a 40-char source.commit (last upstream commit that had the
        # surface); do NOT require equality with the current .enbox-version pin.
        if [ -z "${commit}" ]; then
          echo "${rel}: rust-extension fixture must pin a 40-char source.commit" >&2
          status=1
        fi
        removed_at="$(grep -o '"removedUpstreamAt"[[:space:]]*:[[:space:]]*"[^"]*"' "${file}" | head -1 | sed 's/.*"\([0-9a-f]\{40\}\)".*/\1/' || true)"
        if [ "${#removed_at}" -ne 40 ]; then
          echo "${rel}: rust-extension fixture must record a 40-char removedUpstreamAt commit, got: ${removed_at}" >&2
          status=1
        fi
        if ! grep -Eq '"issue"[[:space:]]*:[[:space:]]*"https?://' "${file}"; then
          echo "${rel}: rust-extension fixture must include an absolute source.issue URL" >&2
          status=1
        fi
      else
        # TS-parity oracle: require a source.commit pinned to .enbox-version.
        if [ -z "${commit}" ]; then
          echo "${rel}: no source.commit and not a fixtures/spec/* or rust-extension fixture — unprovenanced" >&2
          status=1
        elif [ "${commit}" != "${pin}" ]; then
          echo "${rel}: source.commit=${commit} expected ${pin}" >&2
          status=1
        fi
      fi
      ;;
  esac
done < <(find "${repo_root}/fixtures" -name '*.json' -print0)

exit "${status}"
