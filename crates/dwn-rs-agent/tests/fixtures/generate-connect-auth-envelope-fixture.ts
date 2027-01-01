// Generates fixtures/interop/connect-auth-envelope.json: TS-sealed
// authentication-only and hybrid Connect request/response envelopes for the
// Rust kernel to open.
//
// Run with:
//   ENBOX_TS_ROOT=/path/to/enbox bun crates/dwn-rs-agent/tests/fixtures/generate-connect-auth-envelope-fixture.ts

import { writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../../../..');
const enboxTsRoot = process.env.ENBOX_TS_ROOT ?? resolve(repoRoot, '../enbox');

const { sealRequest, sealResponse, sealAuthenticationResponse } = await import(
  resolve(enboxTsRoot, 'packages/connect/src/envelope.ts')
);
const { createOwnerAuthenticationProof } = await import(
  resolve(enboxTsRoot, 'packages/connect/src/owner-authentication.ts')
);
const { DidDht, DidJwk } = await import(resolve(enboxTsRoot, 'packages/dids/src/index.ts'));
const { X25519 } = await import(resolve(enboxTsRoot, 'packages/crypto/src/index.ts'));
const { Convert } = await import(resolve(enboxTsRoot, 'packages/common/src/convert.ts'));

const NOW = 1_800_000_000;
const AUDIENCE = 'https://identity.example';
const CHALLENGE = 'ABCDEFGHIJKLMNOPQRSTUV';

const appPrivate = await X25519.bytesToPrivateKey({
  privateKeyBytes: new Uint8Array(32).fill(0x11),
});
const appPublic = await X25519.computePublicKey({ key: appPrivate });
const requestKey = new Uint8Array(32).fill(0x07);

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

const moduleDefinition = {
  module    : 'https://example.com/modules/notes',
  published : true,
  types     : {
    note: {
      schema         : 'https://example.com/schemas/note',
      dataFormats    : ['text/plain'],
      encryptionRequired: true,
    },
  },
  structure : {
    note: { $tags: { title: { type: 'string' } } },
  },
};

function request(requestType: 'authenticate' | 'connect') {
  return {
    clientDid           : client.uri,
    appName             : 'Test identity provider',
    permissionRequests  : requestType === 'connect'
      ? [{
        moduleDefinition,
        permissionScopes: [{
          interface : 'Records',
          method    : 'Read',
          module    : moduleDefinition.module,
          modulePath: 'note',
        }],
      }]
      : [],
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

const authOnlyRequestJwe = await sealRequest({
  request    : authOnlyRequest,
  signer     : client,
  encryption : { mode: 'dir', requestKey },
});
const hybridRequestJwe = await sealRequest({
  request    : hybridRequest,
  signer     : client,
  encryption : { mode: 'dir', requestKey },
});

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
  inputs: {
    now: NOW,
    requestKey: Convert.uint8Array(requestKey).toBase64Url(),
    appResponsePrivateKey: appPrivate,
  },
  ownerDocument: structuredClone(owner.document),
  requests: { authentication: authOnlyRequest, hybrid: hybridRequest },
  vectors: {
    authenticationRequest: { jwe: authOnlyRequestJwe, request: authOnlyRequest },
    hybridRequest: { jwe: hybridRequestJwe, request: hybridRequest },
    authenticationResponse: { jwe: authenticationJwe, response: authenticationResponse },
    hybridResponse: { jwe: hybridJwe, response: hybridResponse },
  },
};

const outPath = resolve(repoRoot, 'fixtures/interop/connect-auth-envelope.json');
await writeFile(outPath, JSON.stringify(fixture, null, 2) + '\n');
console.log(`wrote ${outPath}`);
