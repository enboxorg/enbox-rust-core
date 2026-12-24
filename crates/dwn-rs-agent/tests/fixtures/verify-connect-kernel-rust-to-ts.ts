// Verifies the Rust-emitted Connect vectors open under `@enbox/connect`.
//
// Run with:
//   ENBOX_TS_ROOT=/path/to/enbox bun crates/dwn-rs-agent/tests/fixtures/verify-connect-kernel-rust-to-ts.ts
//
// The response clock is pinned to the fixture `now` so the checked-in
// vectors verify deterministically.

import { Buffer } from 'node:buffer';
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const __dirname = dirname(fileURLToPath(import.meta.url));
const blobPath = resolve(__dirname, 'connect-kernel-rust-to-ts.json');
const enboxTsRoot = process.env.ENBOX_TS_ROOT;
if (!enboxTsRoot) {
  throw new Error('Set ENBOX_TS_ROOT to the enbox monorepo root before running this script.');
}

const blob = JSON.parse(await readFile(blobPath, 'utf8'));
const { inputs, vectors } = blob;
const { openRequest, openResponse } = await import(
  resolve(enboxTsRoot, 'packages/connect/src/envelope.ts')
);

const bytes = (base64url: string) => new Uint8Array(Buffer.from(base64url, 'base64url'));
const requestKey = bytes(inputs.requestKey);
const responseSecret = bytes(inputs.responseSecret);
const appPrivate = inputs.appResponsePrivateKey;
const expectedOf = (response: any) => ({
  clientDid: response.aud,
  nonce: response.nonce,
  state: response.state,
  providerDid: response.providerDid,
});

// Pin the clock for the response expiry window.
const realNow = Date.now;
Date.now = () => inputs.now * 1000;
try {
  const dirOpened = await openRequest({
    jwe: vectors.dirRequest.jwe,
    decryption: { mode: 'dir', requestKey },
  });
  assert.deepEqual(dirOpened, vectors.dirRequest.request, 'dirRequest');

  const popupOpened = await openRequest({
    jwe: vectors.ecdhEsRequest.jwe,
    decryption: {
      mode: 'ecdh-es',
      recipientPrivateKey: inputs.walletPopupPrivateKey,
      walletOrigin: inputs.walletOrigin,
    },
  });
  assert.deepEqual(popupOpened, vectors.ecdhEsRequest.request, 'ecdhEsRequest');

  const directOpened = await openResponse({
    jwe: vectors.directPostResponse.jwe,
    recipientPrivateKey: appPrivate,
    expected: { ...expectedOf(vectors.directPostResponse.response), handshakeKey: inputs.handshakeKey },
  });
  assert.deepEqual(directOpened, vectors.directPostResponse.response, 'directPostResponse');

  const redirectOpened = await openResponse({
    jwe: vectors.redirectResponse.jwe,
    recipientPrivateKey: appPrivate,
    expected: expectedOf(vectors.redirectResponse.response),
    responseSecret,
  });
  assert.deepEqual(redirectOpened, vectors.redirectResponse.response, 'redirectResponse');

  const postMessageOpened = await openResponse({
    jwe: vectors.postMessageResponse.jwe,
    recipientPrivateKey: appPrivate,
    expected: expectedOf(vectors.postMessageResponse.response),
  });
  assert.deepEqual(postMessageOpened, vectors.postMessageResponse.response, 'postMessageResponse');
} finally {
  Date.now = realNow;
}

// Approval vector: a TS-sealed request approved by Rust and sealed by Rust.
const approvalBlobPath = resolve(__dirname, 'connect-approval-rust-to-ts.json');
const approvalBlob = JSON.parse(await readFile(approvalBlobPath, 'utf8'));
const approvalInputs = approvalBlob.inputs;
const approvalRealNow = Date.now;
Date.now = () => approvalInputs.now * 1000;
try {
  const opened = await openResponse({
    jwe: approvalBlob.approval.jwe,
    recipientPrivateKey: approvalInputs.appResponsePrivateKey,
    expected: {
      clientDid: approvalBlob.approval.response.aud,
      nonce: approvalBlob.approval.response.nonce,
      state: approvalBlob.approval.response.state,
      providerDid: approvalBlob.approval.response.providerDid,
      handshakeKey: approvalInputs.handshakeKey,
    },
  });
  assert.deepEqual(opened, approvalBlob.approval.response, 'connectApprovalResponse');

  const { DidJwk } = await import(resolve(enboxTsRoot, 'packages/dids/src/index.ts'));
  const delegate = await DidJwk.import({ portableDid: opened.delegatePortableDid });
  assert.equal(delegate.uri, opened.delegateDid, 'imported delegate URI');
} finally {
  Date.now = approvalRealNow;
}

console.log(
  'connect-kernel rust-to-ts: all 5 vectors open under @enbox/connect; '
  + 'approval response opens and its delegate imports under @enbox/dids',
);
