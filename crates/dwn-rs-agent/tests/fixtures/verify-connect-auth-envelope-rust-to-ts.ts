// Verifies the Rust-emitted authentication envelopes under `@enbox/connect`.
//
// Run with:
//   ENBOX_TS_ROOT=/path/to/enbox bun crates/dwn-rs-agent/tests/fixtures/verify-connect-auth-envelope-rust-to-ts.ts

import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const __dirname = dirname(fileURLToPath(import.meta.url));
const blobPath = resolve(__dirname, 'connect-auth-envelope-rust-to-ts.json');
const enboxTsRoot = process.env.ENBOX_TS_ROOT;
if (!enboxTsRoot) {
  throw new Error('Set ENBOX_TS_ROOT to the enbox monorepo root before running this script.');
}

const blob = JSON.parse(await readFile(blobPath, 'utf8'));
const { openRequest, openResponse, openAuthenticationResponse } = await import(
  resolve(enboxTsRoot, 'packages/connect/src/envelope.ts')
);
const { connectAuthenticationRequestDigest, verifyOwnerAuthenticationProof } = await import(
  resolve(enboxTsRoot, 'packages/connect/src/owner-authentication.ts')
);
const { Convert } = await import(resolve(enboxTsRoot, 'packages/common/src/convert.ts'));

const requestKey = Convert.base64Url(blob.inputs.requestKey).toUint8Array();
const resolver = {
  resolve: async () => ({
    didDocument           : blob.ownerDocument,
    didDocumentMetadata   : {},
    didResolutionMetadata : {},
  }),
};
const expectedOf = (response: any) => ({
  clientDid   : response.aud,
  nonce       : response.nonce,
  state       : response.state,
  providerDid : response.providerDid,
});

const realNow = Date.now;
Date.now = () => blob.inputs.now * 1000;
try {
  // Rust-sealed authentication-only and hybrid requests open in TS.
  for (const name of ['authenticationRequest', 'hybridRequest']) {
    const vector = blob.vectors[name];
    const opened = await openRequest({
      jwe        : vector.jwe,
      decryption : { mode: 'dir', requestKey },
    });
    assert.deepEqual(opened, vector.request, name);
  }

  // 8-key authentication-only response.
  const authVector = blob.vectors.authenticationResponse;
  const authOpened = await openAuthenticationResponse({
    jwe                 : authVector.jwe,
    recipientPrivateKey : blob.inputs.appResponsePrivateKey,
    expected            : expectedOf(authVector.response),
  });
  assert.deepEqual(authOpened, authVector.response, 'authenticationResponse');
  assert.equal(Object.keys(authOpened).length, 8, 'authentication response has 8 keys');
  assert.equal(
    await connectAuthenticationRequestDigest(blob.requests.authentication),
    blob.digests.authentication
  );
  await verifyOwnerAuthenticationProof({
    proof       : authOpened.authenticationProof,
    request     : blob.requests.authentication,
    expected    : {
      audience  : blob.requests.authentication.authentication.audience,
      challenge : blob.requests.authentication.authentication.challenge,
    },
    providerDid : authOpened.providerDid,
    resolver,
    now         : blob.inputs.now,
  });

  // Hybrid delegation response carrying a proof.
  const hybridVector = blob.vectors.hybridResponse;
  const hybridOpened = await openResponse({
    jwe                 : hybridVector.jwe,
    recipientPrivateKey : blob.inputs.appResponsePrivateKey,
    expected            : expectedOf(hybridVector.response),
  });
  assert.deepEqual(hybridOpened, hybridVector.response, 'hybridResponse');
  assert.equal(
    await connectAuthenticationRequestDigest(blob.requests.hybrid),
    blob.digests.hybrid
  );
  await verifyOwnerAuthenticationProof({
    proof       : hybridOpened.authenticationProof,
    request     : blob.requests.hybrid,
    expected    : {
      audience  : blob.requests.hybrid.authentication.audience,
      challenge : blob.requests.hybrid.authentication.challenge,
    },
    providerDid : hybridOpened.providerDid,
    resolver,
    now         : blob.inputs.now,
  });
} finally {
  Date.now = realNow;
}
console.log('authentication envelope vectors verify under @enbox/connect');
