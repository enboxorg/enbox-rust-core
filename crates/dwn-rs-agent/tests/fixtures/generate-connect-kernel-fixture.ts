// Generates fixtures/interop/connect-kernel.json: TS-sealed Connect v2
// envelopes (all five modes) for the Rust kernel to open.
//
// Run with:
//   ENBOX_TS_ROOT=/path/to/enbox bun crates/dwn-rs-agent/tests/fixtures/generate-connect-kernel-fixture.ts
//
// X25519 keys are deterministic (fixed seeds); Ed25519 did:jwk signers are
// generated per run and only their public DID appears in the vectors.

import { writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../../../..');
const enboxTsRoot = process.env.ENBOX_TS_ROOT ?? resolve(repoRoot, '../enbox');

const { sealRequest, sealResponse } = await import(
  resolve(enboxTsRoot, 'packages/connect/src/envelope.ts')
);
const { DidJwk } = await import(resolve(enboxTsRoot, 'packages/dids/src/index.ts'));
const { X25519 } = await import(resolve(enboxTsRoot, 'packages/crypto/src/index.ts'));
const { Convert } = await import(resolve(enboxTsRoot, 'packages/common/src/convert.ts'));

const NOW = 1_700_000_000;
const WALLET_ORIGIN = 'https://wallet.example';

async function keyFromSeed(seed: number) {
  const privateKey = await X25519.bytesToPrivateKey({ privateKeyBytes: new Uint8Array(32).fill(seed) });
  const publicKey = await X25519.computePublicKey({ key: privateKey });
  return { privateKey, publicKey };
}

function b64u(bytes: Uint8Array): string {
  return Convert.uint8Array(bytes).toBase64Url();
}

// Deterministic key material.
const app = await keyFromSeed(0x11); // responseKey pair
const walletPopup = await keyFromSeed(0x22); // popup ECDH-ES recipient + SAS wallet side
const handshake = await keyFromSeed(0x44); // direct_post handshake epk
const requestKey = new Uint8Array(32).fill(0x07);
const responseSecret = new Uint8Array(32).fill(0x55);

const clientSigner = await DidJwk.create();
const providerSigner = await DidJwk.create();
const delegateSigner = await DidJwk.create();

const moduleDefinition = {
  module: 'https://example.com/modules/notes',
  published: true,
  types: {
    note: { schema: 'https://example.com/schemas/note', dataFormats: ['text/plain'], encryptionRequired: true },
  },
  structure: {
    note: { $tags: { title: { type: 'string' } } },
  },
};

function baseRequest(overrides: Record<string, unknown> = {}) {
  return {
    clientDid: clientSigner.uri,
    appName: 'Test App',
    permissionRequests: [{
      moduleDefinition,
      permissionScopes: [{ interface: 'Records', method: 'Read', module: moduleDefinition.module, modulePath: 'note' }],
    }],
    supportedDidMethods: ['did:jwk'],
    nonce: 'nonce-1',
    state: 'state_1',
    responseKey: { kty: 'OKP', crv: 'X25519', x: app.publicKey.x },
    ...overrides,
  };
}

function baseResponse(overrides: Record<string, unknown> = {}) {
  return {
    providerDid: providerSigner.uri,
    delegateDid: delegateSigner.uri,
    aud: clientSigner.uri,
    iat: NOW,
    exp: NOW + 600,
    nonce: 'nonce-1',
    state: 'state_1',
    delegateGrants: [],
    sessionRevocations: [],
    ...overrides,
  };
}

// 1. dir request (relay), direct_post reply.
const dirRequest = baseRequest({ reply: { mode: 'direct_post', callbackUrl: 'https://relay.example/connect/callback' } });
const dirJwe = await sealRequest({
  request: dirRequest,
  signer: clientSigner,
  encryption: { mode: 'dir', requestKey },
});

// 2. ECDH-ES request (popup), post_message reply.
const popupRequest = baseRequest({ reply: { mode: 'post_message' } });
const popupWalletEpk = { kty: 'OKP', crv: 'X25519', x: walletPopup.publicKey.x };
const popupJwe = await sealRequest({
  request: popupRequest,
  signer: clientSigner,
  encryption: { mode: 'ecdh-es', walletEpk: popupWalletEpk, walletOrigin: WALLET_ORIGIN },
});

// 3. direct_post response with handshakeKey in apv + delegatePortableDid.
const delegatePortableDid = await delegateSigner.export();
const directPostResponse = baseResponse({ delegatePortableDid });
const handshakePublic = { kty: 'OKP', crv: 'X25519', x: handshake.publicKey.x };
const directPostJwe = await sealResponse({
  response: directPostResponse,
  signer: providerSigner,
  responseKey: { kty: 'OKP', crv: 'X25519', x: app.publicKey.x },
  handshakeKey: handshakePublic,
});

// 4. redirect response with responseSecret mixed into the CEK.
const redirectResponse = baseResponse();
const redirectJwe = await sealResponse({
  response: redirectResponse,
  signer: providerSigner,
  responseKey: { kty: 'OKP', crv: 'X25519', x: app.publicKey.x },
  responseSecret,
});

// 5. post_message response (neither apv nor responseSecret).
const postMessageResponse = baseResponse();
const postMessageJwe = await sealResponse({
  response: postMessageResponse,
  signer: providerSigner,
  responseKey: { kty: 'OKP', crv: 'X25519', x: app.publicKey.x },
});

const fixture = {
  schemaVersion: 1,
  oracle: 'enbox',
  source: {
    repository: 'enboxorg/enbox',
    commit: 'b619c75878b68cd4f21ffa76d60f760d43b0bacd',
    path: 'packages/connect/src/envelope.ts',
    tool: 'crates/dwn-rs-agent/tests/fixtures/generate-connect-kernel-fixture.ts',
  },
  inputs: {
    now: NOW,
    walletOrigin: WALLET_ORIGIN,
    requestKey: b64u(requestKey),
    responseSecret: b64u(responseSecret),
    appResponsePrivateKey: app.privateKey,
    walletPopupPrivateKey: walletPopup.privateKey,
  },
  vectors: {
    dirRequest: { jwe: dirJwe, request: dirRequest },
    ecdhEsRequest: { jwe: popupJwe, request: popupRequest },
    directPostResponse: {
      jwe: directPostJwe,
      response: directPostResponse,
      handshakeKey: handshakePublic,
    },
    redirectResponse: { jwe: redirectJwe, response: redirectResponse },
    postMessageResponse: { jwe: postMessageJwe, response: postMessageResponse },
  },
};

const outPath = resolve(repoRoot, 'fixtures/interop/connect-kernel.json');
await writeFile(outPath, JSON.stringify(fixture, null, 2) + '\n');
console.log(`wrote ${outPath}`);
