// Permissions record interop: the pinned TypeScript implementation parses the
// records the Rust permissions API signs.
//
// Run with:
//   ENBOX_TS_ROOT=/path/to/enbox bun test tools/conformance/typescript-permissions-records.test.ts

import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const enboxTsRoot = process.env.ENBOX_TS_ROOT ?? resolve(repoRoot, '../enbox');

const { PermissionGrant, PermissionRequest } = await import(
  resolve(enboxTsRoot, 'packages/dwn-sdk-js/src/index.ts')
);
const { Cid } = await import(resolve(enboxTsRoot, 'packages/dwn-sdk-js/src/utils/cid.ts'));
const { Message } = await import(resolve(enboxTsRoot, 'packages/dwn-sdk-js/src/core/message.ts'));

type Case = {
  id: string;
  permissionKind: 'request' | 'grant' | 'revocation';
  recordId: string;
  descriptorCid: string;
  messageCid: string;
  message: Record<string, any>;
};

const fixture = JSON.parse(
  readFileSync(
    resolve(repoRoot, 'crates/dwn-rs-agent/tests/fixtures/permissions-records-rust-to-ts.json'),
    'utf8',
  ),
) as { schemaVersion: number; oracle: string; cases: Case[] };

describe('Rust permissions records are usable by the pinned TypeScript runtime', () => {
  test('fixture identities match', async () => {
    expect(fixture.schemaVersion).toBe(1);
    expect(fixture.oracle).toBe('rust');

    for (const entry of fixture.cases) {
      expect(await Cid.computeCid(entry.message.descriptor)).toBe(entry.descriptorCid);
      expect(await Message.getCid(entry.message as never)).toBe(entry.messageCid);
    }
  });

  test('requests parse with the source identity', () => {
    const entry = fixture.cases.find((candidate) => candidate.permissionKind === 'request')!;
    const request = PermissionRequest.parse(entry.message as never);
    expect(request.id).toBe(entry.recordId);
    expect(request.requester).toBe('did:example:owner');
    expect(request.description).toBe('read notes');
    expect(request.scope).toEqual({
      interface: 'Records',
      method: 'Read',
      module: 'https://example.com/notes',
    });
  });

  test('grants parse with recipient, request relation and expiry', () => {
    const request = fixture.cases.find((candidate) => candidate.permissionKind === 'request')!;
    const entry = fixture.cases.find((candidate) => candidate.permissionKind === 'grant')!;
    const grant = PermissionGrant.parse(entry.message as never);
    expect(grant.id).toBe(entry.recordId);
    expect(grant.grantor).toBe('did:example:owner');
    expect(grant.grantee).toBe('did:example:delegate');
    expect(grant.requestId).toBe(request.recordId);
    expect(grant.delegated).toBe(true);
    expect(grant.dateExpires).toBe('2025-02-01T00:00:00.000000Z');
  });

  test('revocation is a child of the grant', () => {
    const grant = fixture.cases.find((candidate) => candidate.permissionKind === 'grant')!;
    const entry = fixture.cases.find((candidate) => candidate.permissionKind === 'revocation')!;
    expect(entry.message.descriptor.modulePath).toBe('grant/revocation');
    expect(entry.message.descriptor.parentId).toBe(grant.recordId);
    expect(entry.message.contextId).toBe(`${grant.recordId}/${entry.recordId}`);
  });
});
