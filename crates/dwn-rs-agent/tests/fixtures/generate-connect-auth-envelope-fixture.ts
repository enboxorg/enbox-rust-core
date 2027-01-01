// Generates fixtures/interop/connect-auth-envelope.json: TS-sealed 8-key
// authentication-only and hybrid Connect responses for the Rust kernel.
//
// Run with:
//   ENBOX_TS_ROOT=/path/to/enbox bun crates/dwn-rs-agent/tests/fixtures/generate-connect-auth-envelope-fixture.ts

import { writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../../../..');
const enboxTsRoot = process.env.ENBOX_TS_ROOT ?? resolve(repoRoot, '../enbox');

const { sealResponse, sealAuthenticationResponse } = await import(
  resolve(enboxTsRoot, 'packages/connect/src/envelope.ts')
);
const { createOwnerAuthenticationProof } = await import(
  resolve(enboxTsRoot, 'packages/connect/src/owner-authentication.ts')
);
const { DidDht, DidJwk } = await import(resolve(enboxTsRoot, 'packages/dids/src/index.ts'));
const { X25519 } = await import(resolve(enboxTsRoot, 'packages/crypto/src/index.ts'));

const NOW = 1_800_000_000;
const AUDIENCE = 'https://identity.example';
const CHALLENGE = 'ABCDEFGHIJKLMNOPQRSTUV';

const appPrivate = await X25519.bytesToPrivateKey({
  privateKeyBytes: new Uint8Array(32).fill(0x11),
});
const appPublic = await X25519.computePublicKey({ key: appPrivate });

const client = await DidJwk.create();
const delegate = await DidJwk.create();
const owner = await DidDht.create({
  options: {
    publish             : false,
    verificationMethods : [
      { algorithm: 'Ed25519', id: 'login', purposes: ['authentication'] },
    ],
  },
});
owner.document.authentication = [`${owner.uri}#login`];

function request(requestType) {
  return {
    clientDid           : client.uri,
    appName             : 'Test identity provider',
    permissionRequests  : [],
    requestType,
    authentication      : { version: 1, audience: AUDIENCE, challenge: CHALLENGE },
    nonce               : 'abcdefghijklmnopqrstuv',
    state               : 'zyxwvutsrqponmlkjihgfea',
    supportedDidMethods : ['did:dht', 'did:jwk'],
    responseKey         : { kty: 'OKP', crv: 'X25519', x: appPublic.x },
    reply               : { mode: 'post_message' },
  };
}

const authOnlyRequest = request('authenticate');
const hybridRequest = request('connect');
const authOnlyProof = await createOwnerAuthenticationProof({ owner, request: authOnlyRequest, now: NOW });
const hybridProof = await createOwnerAuthenticationProof({ owner, request: hybridRequest, now: NOW });

const authenticationResponse = {
  responseType        : 'authentication',
  providerDid         : owner.uri,
  aud                 : client.uri,
  iat                 : NOW,
  exp                 : NOW + 600,
  nonce               : authOnlyRequest.nonce,
  state               : authOnlyRequest.state,
  authenticationProof : authOnlyProof,
};
const authenticationJwe = await sealAuthenticationResponse({
  response    : authenticationResponse,
  signer      : await DidJwk.create(),
  responseKey : { kty: 'OKP', crv: 'X25519', x: appPublic.x },
});

const hybridResponse = {
  providerDid         : owner.uri,
  delegateDid         : delegate.uri,
  aud                 : client.uri,
  iat                 : NOW,
  exp                 : NOW + 600,
  nonce               : hybridRequest.nonce,
  state               : hybridRequest.state,
  delegateGrants      : [],
  sessionRevocations  : [],
  authenticationProof : hybridProof,
};
const hybridJwe = await sealResponse({
  response    : hybridResponse,
  signer      : await DidJwk.create(),
  responseKey : { kty: 'OKP', crv: 'X25519', x: appPublic.x },
});

const fixture = {
  schemaVersion: 1,
  oracle: 'enbox',
  source: {
    repository: 'enboxorg/enbox',
    commit: 'b619c75878b68cd4f21ffa76d60f760d43b0bacd',
    path: 'packages/connect/src/envelope.ts',
    tool: 'crates/dwn-rs-agent/tests/fixtures/generate-connect-auth-envelope-fixture.ts',
  },
  inputs: { now: NOW, appResponsePrivateKey: appPrivate },
  ownerDocument: structuredClone(owner.document),
  requests: { authentication: authOnlyRequest, hybrid: hybridRequest },
  vectors: {
    authenticationResponse: { jwe: authenticationJwe, response: authenticationResponse },
    hybridResponse: { jwe: hybridJwe, response: hybridResponse },
  },
};

const outPath = resolve(repoRoot, 'fixtures/interop/connect-auth-envelope.json');
await writeFile(outPath, JSON.stringify(fixture, null, 2) + '\n');
console.log(`wrote ${outPath}`);
