// Cross-runtime Connect e2e fixture over the real TypeScript dwn-server relay.
//
// Run through the ignored Rust integration test:
//   ENBOX_TS_ROOT=/path/to/enbox cargo test -p dwn-rs-agent --test connect_relay_e2e -- --ignored
//
// Prerequisites: `bun` on PATH (override with ENBOX_BUN) and an `enbox`
// checkout at ENBOX_TS_ROOT with workspace dependencies installed and built
// (`bun install && bun run build`). The fixture imports the built package
// dist entries; package source entries fail under bun source loading because
// their type re-exports use `.js` specifiers.
//
// Modes:
//   ts-app    - plays the requesting app (ConnectClient + RelayClientTransport)
//               against the Rust wallet harness.
//   ts-wallet - plays the wallet with the full approval ceremony
//               (executeConnectApproval over a real PlatformAgentTestHarness)
//               against the Rust ConnectClient app.
//
// State is exchanged with the Rust side through JSON files in `<workdir>`.

import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const mode = process.argv[2];
const workdir = process.argv[3];
if ((mode !== 'ts-app' && mode !== 'ts-wallet') || !workdir) {
  throw new Error('usage: bun connect-relay-e2e.ts <ts-app|ts-wallet> <workdir>');
}
const enboxTsRoot = process.env.ENBOX_TS_ROOT;
if (!enboxTsRoot) {
  throw new Error('Set ENBOX_TS_ROOT to the enbox monorepo root.');
}

const importEnbox = (relative) => import(resolve(enboxTsRoot, relative));

const { DwnServer, defaultDwnServerConfig } = await importEnbox('packages/dwn-server/dist/esm/src/index.js');
const {
  ConnectClient,
  ConnectProvider,
  RelayClientTransport,
  createConnectVerificationHandshake,
  fetchRelayRequest,
  parseWalletConnectUri,
  pollRelayComplete,
  postRelayHandshake,
  postRelayResponse,
} = await importEnbox('packages/connect/dist/esm/index.js');

const MODULE_URI = 'https://example.com/modules/notes';
const MODULE_DEFINITION = {
  module: MODULE_URI,
  published: true,
  types: {
    note: { dataFormats: ['application/json'] },
  },
  structure: {
    note: {},
  },
};
const PERMISSION_SCOPE = {
  interface: 'Records',
  method: 'Read',
  module: MODULE_URI,
  modulePath: 'note',
};

async function writeJson(path, value) {
  const tmp = `${path}.tmp`;
  await writeFile(tmp, JSON.stringify(value));
  await rename(tmp, path);
}

async function waitForJson(path, timeoutMs = 60_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      return JSON.parse(await readFile(path, 'utf8'));
    } catch (error) {
      if (Date.now() >= deadline) {
        throw new Error(`timed out waiting for ${path}: ${error}`);
      }
    }
    await sleep(25);
  }
}

async function pickPort() {
  return await new Promise((resolvePort, reject) => {
    const probe = createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      const port = typeof address === 'object' && address !== null ? address.port : 0;
      probe.close(() => resolvePort(port));
    });
  });
}

async function buildDidResolver(workdir) {
  let owner;
  try {
    owner = JSON.parse(await readFile(join(workdir, 'owner-did.json'), 'utf8'));
  } catch {
    return undefined;
  }
  const { DidJwk } = await importEnbox('packages/dids/dist/esm/index.js');
  return {
    async resolve(did) {
      if (did === owner.uri) {
        return {
          didDocument: owner.document,
          didResolutionMetadata: { contentType: 'application/did+json' },
          didDocumentMetadata: {},
        };
      }
      if (did.startsWith('did:jwk:')) {
        return await DidJwk.resolve(did);
      }
      return { didResolutionMetadata: { error: 'notFound' }, didDocumentMetadata: {} };
    },
  };
}

async function startRelay(workdir) {
  const port = await pickPort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const config = {
    ...defaultDwnServerConfig,
    port,
    hostname: '127.0.0.1',
    baseUrl,
    messageStore: 'sqlite://',
    dataStore: 'sqlite://',
    resumableTaskStore: 'sqlite://',
    ttlCacheUrl: 'sqlite://',
    registrationStoreUrl: undefined,
  };
  const didResolver = await buildDidResolver(workdir);
  const server = new DwnServer({
    config,
    ...(didResolver === undefined ? {} : { didResolver }),
  });
  await server.start();
  return { server, port, baseUrl, connectServerUrl: `${baseUrl}/connect` };
}

async function runTsApp() {
  const { server, baseUrl, connectServerUrl } = await startRelay(workdir);
  try {
    await writeJson(join(workdir, 'relay.json'), { baseUrl, connectServerUrl });

    let appSymbols;
    const client = new ConnectClient({
      transport: new RelayClientTransport({
        connectServerUrl,
        walletUri: 'https://wallet.example/connect/app',
        pollIntervalMs: 50,
        timeoutMs: 60_000,
      }),
      onWalletUriReady: async (handoff) => {
        await writeJson(join(workdir, 'wallet-uri.json'), {
          walletUri: handoff.walletUri,
          requestUri: handoff.requestUri,
        });
      },
      onVerificationReady: async (symbols) => {
        appSymbols = symbols.map((symbol) => symbol.id);
        await writeJson(join(workdir, 'app-sas.json'), { symbols: appSymbols });
      },
    });

    const result = await client.connect({
      appName: 'TS Relay App',
      applicationId: 'ts-app-1',
      permissionRequests: [{
        moduleDefinition: MODULE_DEFINITION,
        permissionScopes: [PERMISSION_SCOPE],
      }],
    });
    assert.ok(result !== undefined, 'the Rust wallet approved the connect request');
    await writeJson(join(workdir, 'ts-result.json'), {
      connectedDid: result.connectedDid,
      delegateDid: result.delegatePortableDid.uri,
      delegateGrantCount: result.delegateGrants.length,
      sessionRevocationCount: result.sessionRevocations.length,
      appSymbols,
    });
    // Keep the relay alive until the Rust wallet has observed the completion
    // marker and read the opened result.
    await waitForJson(join(workdir, 'rust-done.json'));
  } finally {
    await server.stop().catch(() => {});
  }
}

async function runTsWallet() {
  const { server, port, connectServerUrl } = await startRelay(workdir);
  try {
    await writeJson(join(workdir, 'relay.json'), { connectServerUrl });

    const { PlatformAgentTestHarness } = await importEnbox('packages/agent/dist/esm/test-harness.js');
    const { EnboxUserAgent, executeConnectApproval } = await importEnbox('packages/agent/dist/esm/index.js');
    const testDataLocation = join(workdir, 'wallet-data');
    await mkdir(testDataLocation, { recursive: true });
    const harness = await PlatformAgentTestHarness.setup({
      agentClass: EnboxUserAgent,
      agentStores: 'memory',
      testDataLocation,
    });
    try {
      await harness.createAgentDid({ publish: false });
      const identity = await harness.agent.identity.create({
        didMethod: 'jwk',
        metadata: { name: 'TS Relay Wallet' },
      });
      const providerDid = identity.did.uri;
      // The owner's remote DWN is the real dwn-server instance started above;
      // did:jwk identities carry no service entry, so point discovery at it.
      harness.agent.dwn.getRemoteDwnEndpointUrls = async (): Promise<string[]> => [
        `http://127.0.0.1:${port}`,
      ];

      const handoff = await waitForJson(join(workdir, 'wallet-uri.json'));
      const parsed = parseWalletConnectUri(handoff.walletUri);
      assert.ok(parsed !== undefined, 'wallet URI carries request_uri and encryption_key');

      const requestJwe = await fetchRelayRequest({ requestUri: parsed.requestUri });
      const request = await ConnectProvider.openRequest({
        jwe: requestJwe,
        decryption: { mode: 'dir', requestKey: parsed.encryptionKey },
      });
      assert.equal(request.reply.mode, 'direct_post');

      const handshake = await createConnectVerificationHandshake({ request, requestJwe });
      const symbols = handshake.symbols.map((symbol) => symbol.id);
      await postRelayHandshake({
        callbackUrl: request.reply.callbackUrl,
        state: request.state,
        walletEpk: handshake.walletEpk,
      });
      await writeJson(join(workdir, 'ts-wallet-sas.json'), { symbols });

      const appSas = await waitForJson(join(workdir, 'app-sas.json'));
      assert.deepEqual(appSas.symbols, symbols, 'SAS symbols must match the app side');
      assert.ok(handshake.verifySelection(symbols), 'unordered SAS selection matches');

      const approval = await executeConnectApproval({
        agent: harness.agent,
        providerDid,
        transport: 'relay',
        request,
      });
      const responseJwe = await ConnectProvider.sealApprovedResponse({
        request,
        providerDid,
        approval,
        signer: approval.responseSigner,
        handshakeKey: handshake.walletEpk,
      });
      await postRelayResponse({
        callbackUrl: request.reply.callbackUrl,
        state: request.state,
        idToken: responseJwe,
      });
      const completed = await pollRelayComplete({
        callbackUrl: request.reply.callbackUrl,
        state: request.state,
        pollIntervalMs: 50,
        timeoutMs: 30_000,
      });
      await writeJson(join(workdir, 'ts-done.json'), {
        providerDid,
        delegateDid: approval.delegateDid,
        delegateKeyCurves: (approval.delegatePortableDid?.privateKeys ?? []).map((key) => key.crv),
        delegateGrantCount: approval.delegateGrants.length,
        sessionRevocationCount: approval.sessionRevocations.length,
        symbols,
        completed,
      });
      assert.ok(completed, 'the Rust app signalled completion');
    } finally {
      await harness.closeStorage().catch(() => {});
    }
  } finally {
    await server.stop().catch(() => {});
  }
}

if (mode === 'ts-app') {
  await runTsApp();
} else {
  await runTsWallet();
}
