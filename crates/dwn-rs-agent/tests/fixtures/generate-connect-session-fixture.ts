// Generates fixtures/interop/connect-session.json: a TypeScript-shaped
// Connect response carrying real signed permission grants and a delegate
// portable DID, for Rust to complete as a session.
//
// Run with:
//   ENBOX_TS_ROOT=/path/to/enbox bun crates/dwn-rs-agent/tests/fixtures/generate-connect-session-fixture.ts

import { writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../../../..');
const enboxTsRoot = process.env.ENBOX_TS_ROOT ?? resolve(repoRoot, '../enbox');

const { RecordsWrite } = await import(
  resolve(enboxTsRoot, 'packages/dwn-sdk-js/dist/esm/src/index.js')
);
const { DidJwk } = await import(resolve(enboxTsRoot, 'packages/dids/src/index.ts'));
const { Ed25519 } = await import(resolve(enboxTsRoot, 'packages/crypto/src/index.ts'));
const { Convert } = await import(resolve(enboxTsRoot, 'packages/common/src/convert.ts'));

const PERMISSIONS_MODULE_URI = 'https://identity.foundation/dwn/permissions';
const GRANT_PATH = 'grant';
const MODULE_URI = 'https://example.com/notes';
const CREATED_AT = '2025-01-01T00:00:00.000000Z';
const EXPIRES_AT = '2025-01-01T01:00:00.000000Z';

function b64u(bytes: Uint8Array): string {
  return Convert.uint8Array(bytes).toBase64Url();
}

const provider = await DidJwk.create();
const delegate = await DidJwk.create();
const app = await DidJwk.create();

const delegatePortable = await delegate.export();
const delegatePrivateKeys = [...(delegatePortable.privateKeys ?? [])];
const ed25519PrivateKey = delegatePrivateKeys.find((key: any) => key.crv === 'Ed25519');
if (ed25519PrivateKey === undefined) {
  throw new Error('delegate portable DID must include an Ed25519 private key');
}
if (!delegatePrivateKeys.some((key: any) => key.crv === 'X25519')) {
  delegatePrivateKeys.push(await Ed25519.convertPrivateKeyToX25519({ privateKey: ed25519PrivateKey }));
}
const delegatePortableDid = { ...delegatePortable, privateKeys: delegatePrivateKeys };

async function messageSigner(bearer: any) {
  const signer = await bearer.getSigner();
  return {
    keyId: signer.keyId,
    algorithm: signer.algorithm,
    sign: async (data: Uint8Array) => signer.sign({ data }),
  };
}

const providerSigner = await messageSigner(provider);
const session = {
  id: 'session-1',
  applicationId: 'app-1',
  appName: 'Test App',
  transport: 'postMessage',
  createdAt: CREATED_AT,
  expiresAt: EXPIRES_AT,
};

async function createGrant(id: string, scope: any, revokedGrantId?: string): Promise<any> {
  const grantBytes = new TextEncoder().encode(JSON.stringify({
    dateExpires: EXPIRES_AT,
    scope,
    delegated: true,
    connectSession: session,
  }));
  const record = await RecordsWrite.create({
    module: PERMISSIONS_MODULE_URI,
    modulePath: GRANT_PATH,
    recipient: delegatePortableDid.uri,
    tags: { module: scope.module },
    data: grantBytes,
    dataFormat: 'application/json',
    dateCreated: CREATED_AT,
    messageTimestamp: CREATED_AT,
    signer: providerSigner,
  });
  const message: any = { ...record.message, encodedData: b64u(grantBytes) };
  if (revokedGrantId !== undefined) {
    message._id = id;
  }
  return message;
}

const readScope = {
  interface: 'Records',
  method: 'Read',
  module: MODULE_URI,
};
const grantMessage = await createGrant('grant-1', readScope);
const grantId = grantMessage.recordId as string;

const revocationScope = {
  interface: 'Records',
  method: 'Write',
  module: PERMISSIONS_MODULE_URI,
  contextId: grantId,
};
const revocationGrantMessage = await createGrant('revocation-grant-1', revocationScope);

const request = {
  clientDid: app.uri,
  appName: 'Test App',
  permissionRequests: [{
    moduleDefinition: {
      module: MODULE_URI,
      published: false,
      types: {},
      structure: {},
    },
    permissionScopes: [readScope],
  }],
  supportedDidMethods: ['did:jwk'],
  nonce: 'nonce-1',
  state: 'state_1',
  responseKey: { kty: 'OKP', crv: 'X25519', x: b64u(new Uint8Array(32).fill(0x11)) },
  reply: { mode: 'direct_post', callbackUrl: 'https://relay.example/connect/callback' },
};

const response = {
  providerDid: provider.uri,
  delegateDid: delegatePortableDid.uri,
  aud: app.uri,
  iat: 1700000000,
  exp: 1700000600,
  nonce: 'nonce-1',
  state: 'state_1',
  delegateGrants: [grantMessage, revocationGrantMessage],
  delegatePortableDid: delegatePortableDid,
  sessionRevocations: [{
    grantId,
    revocationGrantId: revocationGrantMessage.recordId,
  }],
};

const fixture = {
  schemaVersion: 1,
  oracle: 'enbox',
  source: {
    repository: 'enboxorg/enbox',
    commit: 'b619c75878b68cd4f21ffa76d60f760d43b0bacd',
    path: 'packages/agent/src/connect-approval.ts',
    tool: 'crates/dwn-rs-agent/tests/fixtures/generate-connect-session-fixture.ts',
  },
  request,
  response,
};

const outPath = resolve(repoRoot, 'fixtures/interop/connect-session.json');
await writeFile(outPath, JSON.stringify(fixture, null, 2) + '\n');
console.log(`wrote ${outPath}`);
