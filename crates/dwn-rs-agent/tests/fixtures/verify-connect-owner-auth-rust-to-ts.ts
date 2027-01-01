// Verifies the Rust-emitted owner authentication proofs under `@enbox/connect`.
//
// Run with:
//   ENBOX_TS_ROOT=/path/to/enbox bun crates/dwn-rs-agent/tests/fixtures/verify-connect-owner-auth-rust-to-ts.ts

import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const __dirname = dirname(fileURLToPath(import.meta.url));
const blobPath = resolve(__dirname, 'connect-owner-auth-rust-to-ts.json');
const enboxTsRoot = process.env.ENBOX_TS_ROOT;
if (!enboxTsRoot) {
  throw new Error('Set ENBOX_TS_ROOT to the enbox monorepo root before running this script.');
}

const blob = JSON.parse(await readFile(blobPath, 'utf8'));
const { connectAuthenticationRequestDigest, verifyOwnerAuthenticationProof } = await import(
  resolve(enboxTsRoot, 'packages/connect/src/owner-authentication.ts')
);

const { inputs, request } = blob;
assert.equal(
  await connectAuthenticationRequestDigest(request),
  blob.digest,
  'request digest'
);

for (const key of ['edDsa', 'es256k', 'es256']) {
  const vector = blob.vectors[key];
  const verified = await verifyOwnerAuthenticationProof({
    proof       : vector.proof,
    request,
    expected    : { audience: inputs.audience, challenge: inputs.challenge },
    providerDid : vector.providerDid,
    resolver    : {
      resolve: async () => ({
        didDocument         : vector.document,
        didDocumentMetadata : {},
        didResolutionMetadata: {},
      }),
    },
    now: inputs.now,
  });
  assert.equal(verified.proof, vector.proof, `${key} proof`);
  assert.equal(verified.methodId, vector.methodId, `${key} methodId`);
  assert.equal(
    verified.requestDigest,
    blob.digest,
    `${key} request digest`
  );
}
console.log('owner authentication vectors verify under @enbox/connect');
