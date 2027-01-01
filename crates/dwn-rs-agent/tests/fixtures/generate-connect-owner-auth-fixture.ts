// Generates fixtures/interop/connect-owner-auth.json: TS-minted owner
// authentication proofs (EdDSA, ES256K, ES256) for the Rust kernel to verify.
//
// Run with:
//   ENBOX_TS_ROOT=/path/to/enbox bun crates/dwn-rs-agent/tests/fixtures/generate-connect-owner-auth-fixture.ts

import { writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../../../..');
const enboxTsRoot = process.env.ENBOX_TS_ROOT ?? resolve(repoRoot, '../enbox');

const { connectAuthenticationRequestDigest, createOwnerAuthenticationProof } = await import(
  resolve(enboxTsRoot, 'packages/connect/src/owner-authentication.ts')
);
const { DidDht, DidJwk } = await import(resolve(enboxTsRoot, 'packages/dids/src/index.ts'));
const { X25519 } = await import(resolve(enboxTsRoot, 'packages/crypto/src/index.ts'));

const NOW = 1_800_000_000;
const AUDIENCE = 'https://identity.example';
const CHALLENGE = 'ABCDEFGHIJKLMNOPQRSTUV';

const client = await DidJwk.create();
const responsePrivate = await X25519.generateKey();
const request = {
  clientDid           : client.uri,
  appName             : 'Test identity provider',
  permissionRequests  : [],
  requestType         : 'authenticate',
  authentication      : { version: 1, audience: AUDIENCE, challenge: CHALLENGE },
  nonce               : 'abcdefghijklmnopqrstuv',
  state               : 'zyxwvutsrqponmlkjihgfea',
  supportedDidMethods : ['did:dht', 'did:jwk'],
  responseKey         : { kty: 'OKP', crv: 'X25519', x: responsePrivate.x },
  reply               : { mode: 'post_message' },
  clientMetadata      : { language: 'en' },
};
const digest = await connectAuthenticationRequestDigest(request);

async function ownerFor(algorithm) {
  const owner = await DidDht.create({
    options: {
      publish             : false,
      verificationMethods : [
        { algorithm: 'Ed25519', id: 'claims', purposes: ['assertionMethod'] },
        { algorithm, id: 'login', purposes: ['authentication'] },
      ],
    },
  });
  owner.document.authentication = [`${owner.uri}#login`];
  owner.document.assertionMethod = [`${owner.uri}#claims`];
  return owner;
}

const vectors = {};
for (const [key, algorithm] of [
  ['edDsa', 'Ed25519'],
  ['es256k', 'secp256k1'],
  ['es256', 'secp256r1'],
]) {
  const owner = await ownerFor(algorithm);
  const proof = await createOwnerAuthenticationProof({ owner, request, now: NOW });
  vectors[key] = {
    algorithm: key === 'edDsa' ? 'EdDSA' : key === 'es256k' ? 'ES256K' : 'ES256',
    providerDid : owner.uri,
    methodId    : `${owner.uri}#login`,
    proof,
    document    : structuredClone(owner.document),
  };
}

const fixture = {
  schemaVersion: 1,
  oracle: 'enbox',
  source: {
    repository: 'enboxorg/enbox',
    commit: 'b619c75878b68cd4f21ffa76d60f760d43b0bacd',
    path: 'packages/connect/src/owner-authentication.ts',
    tool: 'crates/dwn-rs-agent/tests/fixtures/generate-connect-owner-auth-fixture.ts',
  },
  inputs: { now: NOW, audience: AUDIENCE, challenge: CHALLENGE },
  request,
  digest,
  vectors,
};

const outPath = resolve(repoRoot, 'fixtures/interop/connect-owner-auth.json');
await writeFile(outPath, JSON.stringify(fixture, null, 2) + '\n');
console.log(`wrote ${outPath}`);
