/**
 * Tests for the stateless OAuth DCR client store.
 *
 * Ported from arc-1 `tests/unit/server/stateless-client-store.test.ts`. Adaptations
 * for the package:
 *   - default client_id prefix is `mcp-` (not `arc1-`),
 *   - the logger is INJECTED — audit-event assertions read the capturing logger's
 *     `audit` array instead of installing a sink on a module-level logger,
 *   - the `clientIdPrefix` / `kdfLabel` options are exercised explicitly,
 *   - the xs-security.json drift-guard is dropped (the package vendors the patterns
 *     as exported defaults; there is no xs-security.json in the package — SPEC §6).
 */

import { describe, expect, it } from 'vitest';
import { StatelessDcrClientStore } from '../src/index.js';
import { type CapturingLogger, makeCapturingLogger } from './helpers/test-logger.js';

const SIGNING = 'test-signing-secret';
const XSUAA_ID = 'sb-arc1!t599384';
const XSUAA_SECRET = 'xsuaa-default-secret';

function makeStore(
  opts: {
    now?: () => number;
    ttlSeconds?: number;
    logger?: CapturingLogger;
    clientIdPrefix?: string;
    kdfLabel?: string;
    dcrRedirectUriPatterns?: readonly string[];
  } = {},
) {
  return new StatelessDcrClientStore(XSUAA_ID, XSUAA_SECRET, SIGNING, opts);
}

async function defaultRedirects(store: StatelessDcrClientStore): Promise<string[]> {
  const client = await store.getClient(XSUAA_ID);
  if (!client) throw new Error('Missing default-client fixture');
  return client.redirect_uris;
}

describe('StatelessDcrClientStore', () => {
  it('requires a non-empty signing secret', () => {
    expect(() => new StatelessDcrClientStore(XSUAA_ID, XSUAA_SECRET, '')).toThrow(/non-empty/);
  });

  it('returns the pre-registered XSUAA default client unchanged', async () => {
    const store = makeStore();
    const client = await store.getClient(XSUAA_ID);
    expect(client?.client_id).toBe(XSUAA_ID);
    expect(client?.client_secret).toBe(XSUAA_SECRET);
    expect(client?.redirect_uris).toContain('https://claude.ai/api/mcp/auth_callback');
  });

  it('warns (via the injected logger) when signingSecret is shorter than 16 bytes', () => {
    const logger = makeCapturingLogger();
    new StatelessDcrClientStore(XSUAA_ID, XSUAA_SECRET, 'short', { logger }); // 5 bytes
    const warn = logger.warns.find((w) => /shorter than 16 bytes/.test(w.message));
    expect(warn).toBeDefined();
    expect(warn?.data).toMatchObject({ bytes: 5 });
  });

  it('does not warn when signingSecret is exactly 16 bytes or longer', () => {
    const logger = makeCapturingLogger();
    new StatelessDcrClientStore(XSUAA_ID, XSUAA_SECRET, 'a'.repeat(16), { logger });
    expect(logger.has('warn', /shorter than 16 bytes/)).toBe(false);
  });

  it('measures byte length, not char length, for multi-byte UTF-8 secrets', () => {
    // 'ü' is 2 bytes in UTF-8. 'üüüü' (4 chars) = 8 bytes → warn.
    const l1 = makeCapturingLogger();
    new StatelessDcrClientStore(XSUAA_ID, XSUAA_SECRET, 'üüüü', { logger: l1 });
    expect(l1.warns.find((w) => /shorter than 16 bytes/.test(w.message))?.data).toMatchObject({ bytes: 8 });

    // 'üüüüüüüü' (8 chars × 2 bytes) = 16 bytes → no warn.
    const l2 = makeCapturingLogger();
    new StatelessDcrClientStore(XSUAA_ID, XSUAA_SECRET, 'üüüüüüüü', { logger: l2 });
    expect(l2.has('warn', /shorter than 16 bytes/)).toBe(false);
  });

  it('round-trips a registered client through register → getClient', async () => {
    const store = makeStore();
    const registered = await store.registerClient({
      redirect_uris: ['https://example.com/callback'],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'client_secret_post',
      client_name: 'test-client',
    });

    expect(registered.client_id.startsWith('mcp-')).toBe(true);
    expect(registered.client_secret).toBeTruthy();
    expect(registered.client_id_issued_at).toBeTypeOf('number');

    const fetched = await store.getClient(registered.client_id);
    expect(fetched).toBeDefined();
    expect(fetched?.client_id).toBe(registered.client_id);
    expect(fetched?.client_secret).toBe(registered.client_secret);
    expect(fetched?.redirect_uris).toEqual(['https://example.com/callback']);
    expect(fetched?.client_name).toBe('test-client');
  });

  it('issues NO client_secret for a PUBLIC client (token_endpoint_auth_method: none)', async () => {
    // Regression: the store used to derive a secret for every client. The SDK
    // token endpoint then required it ("Client secret is required"), breaking
    // public PKCE clients (Cursor / Eclipse / VS Code) that send no secret.
    const store = makeStore();
    const registered = await store.registerClient({
      redirect_uris: ['http://127.0.0.1:33419/callback'],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      client_name: 'pkce-public-client',
    });

    // Registration response must not advertise a secret.
    expect(registered.client_secret).toBeUndefined();
    expect(registered.client_secret_expires_at).toBeUndefined();
    expect(registered.token_endpoint_auth_method).toBe('none');

    // getClient (consumed by the SDK's clientAuth) must report no secret either,
    // so the PKCE-only token exchange is accepted.
    const fetched = await store.getClient(registered.client_id);
    expect(fetched).toBeDefined();
    expect(fetched?.client_secret).toBeUndefined();
    expect(fetched?.token_endpoint_auth_method).toBe('none');
  });

  it('survives a process-style restart: a fresh store with the same secret resolves prior IDs', async () => {
    const first = makeStore();
    const registered = await first.registerClient({
      redirect_uris: ['https://example.com/cb'],
      client_name: 'persistent-by-design',
    });

    const second = makeStore(); // simulate a CF push: brand new instance, same signing secret
    const fetched = await second.getClient(registered.client_id);
    expect(fetched?.client_id).toBe(registered.client_id);
    expect(fetched?.client_secret).toBe(registered.client_secret);
  });

  it('rejects a client_id with a tampered payload', async () => {
    const store = makeStore();
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });

    const body = registered.client_id.slice('mcp-'.length);
    const dotIdx = body.lastIndexOf('.');
    const tamperedPayload = `${body[0] === 'A' ? 'B' : 'A'}${body.slice(1, dotIdx)}${body.slice(dotIdx)}`;
    const tampered = `mcp-${tamperedPayload}`;

    expect(await store.getClient(tampered)).toBeUndefined();
  });

  it('rejects a client_id signed with a different secret', async () => {
    const issuer = makeStore();
    const registered = await issuer.registerClient({ redirect_uris: ['https://example.com/cb'] });

    const otherStore = new StatelessDcrClientStore(XSUAA_ID, XSUAA_SECRET, 'a-different-secret');
    expect(await otherStore.getClient(registered.client_id)).toBeUndefined();
  });

  it('rejects a client_id signed with a different kdfLabel even when the secret matches', async () => {
    const issuer = makeStore({ kdfLabel: 'mcp-dcr/v1' });
    const registered = await issuer.registerClient({ redirect_uris: ['https://example.com/cb'] });
    const rotated = new StatelessDcrClientStore(XSUAA_ID, XSUAA_SECRET, SIGNING, { kdfLabel: 'mcp-dcr/v2' });
    expect(await rotated.getClient(registered.client_id)).toBeUndefined();
  });

  it('returns undefined for malformed or unprefixed client IDs', async () => {
    const store = makeStore();
    expect(await store.getClient('not-prefixed')).toBeUndefined();
    expect(await store.getClient('mcp-')).toBeUndefined();
    expect(await store.getClient('mcp-no-dot-here')).toBeUndefined();
    expect(await store.getClient('mcp-payload.invalid-sig')).toBeUndefined();
  });

  it('expires clients past TTL', async () => {
    let nowMs = 1_700_000_000_000;
    const store = makeStore({ now: () => nowMs, ttlSeconds: 60 });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });

    expect(await store.getClient(registered.client_id)).toBeDefined();
    nowMs += 61_000;
    expect(await store.getClient(registered.client_id)).toBeUndefined();
  });

  it('produces deterministic client_secret for a given client_id', async () => {
    const store = makeStore();
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });

    const a = await store.getClient(registered.client_id);
    const b = await store.getClient(registered.client_id);
    expect(a?.client_secret).toBe(registered.client_secret);
    expect(b?.client_secret).toBe(registered.client_secret);
  });

  it('encodes and rejects redirect URIs per the allowlist policy', async () => {
    const store = makeStore();
    await expect(store.registerClient({ redirect_uris: ['javascript:alert(1)'] })).rejects.toMatchObject({
      errorCode: 'invalid_client_metadata',
    });
    await expect(store.registerClient({ redirect_uris: ['http://evil.example.com/cb'] })).rejects.toMatchObject({
      errorCode: 'invalid_client_metadata',
    });

    await expect(store.registerClient({ redirect_uris: ['http://localhost:1234/cb'] })).resolves.toBeDefined();
    await expect(store.registerClient({ redirect_uris: ['cursor://cb'] })).resolves.toBeDefined();
  });

  it('keeps client_id length under a reasonable URL budget', async () => {
    const store = makeStore();
    const registered = await store.registerClient({
      redirect_uris: [
        'https://claude.ai/api/mcp/auth_callback',
        'cursor://anysphere.cursor-retrieval/oauth/callback',
        'http://localhost:6274/oauth/callback',
      ],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'client_secret_post',
      client_name: 'Claude Desktop',
    });
    expect(registered.client_id.length).toBeLessThan(800);
  });

  it('honors a custom clientIdPrefix', async () => {
    const store = makeStore({ clientIdPrefix: 'calmcp-' });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });
    expect(registered.client_id.startsWith('calmcp-')).toBe(true);
    // And it round-trips under the same prefix.
    expect((await store.getClient(registered.client_id))?.client_id).toBe(registered.client_id);
    // A default-prefix store cannot resolve a custom-prefix id.
    expect(await makeStore().getClient(registered.client_id)).toBeUndefined();
  });

  it('mutates redirect_uris on the XSUAA default client via ensureRedirectUri (allowlisted URI)', async () => {
    const store = makeStore();
    store.ensureRedirectUri(XSUAA_ID, 'https://abc.hana.ondemand.com/login/callback');
    const c = await store.getClient(XSUAA_ID);
    expect(c?.redirect_uris).toContain('https://abc.hana.ondemand.com/login/callback');
  });

  it('does NOT register a non-allowlisted redirect_uri on the XSUAA default client', async () => {
    const store = makeStore();
    store.ensureRedirectUri(XSUAA_ID, 'https://attacker.example/cb');
    const c = await store.getClient(XSUAA_ID);
    expect(c?.redirect_uris).not.toContain('https://attacker.example/cb');
  });

  it('is a no-op for ensureRedirectUri on DCR clients (stateless)', async () => {
    const store = makeStore();
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });
    store.ensureRedirectUri(registered.client_id, 'https://other.example.com/cb');
    const fetched = await store.getClient(registered.client_id);
    expect(fetched?.redirect_uris).toEqual(['https://example.com/cb']);
  });

  it('bounds dynamically-registered redirect_uris and never evicts the baked defaults', async () => {
    const store = makeStore();
    const baked = (await defaultRedirects(store)).slice();
    const bakedCount = baked.length;

    // Register far more distinct allowlisted URIs than the cap (localhost:* matches the defaults).
    for (let i = 0; i < 200; i++) {
      store.ensureRedirectUri(XSUAA_ID, `http://localhost:${10000 + i}/cb`);
    }
    const redirects = await defaultRedirects(store);

    // The dynamic set is capped at 64, so the total never exceeds baked + 64.
    expect(redirects.length).toBe(bakedCount + 64);
    // Every baked default is still present — baked entries are never evicted.
    for (const uri of baked) expect(redirects).toContain(uri);
    // FIFO eviction: the most recent additions survive, the oldest dynamic ones are gone.
    expect(redirects).toContain('http://localhost:10199/cb');
    expect(redirects).not.toContain('http://localhost:10000/cb');
  });

  it('emits oauth_redirect_uri_evicted (warn) when the dynamic redirect_uri cap is exceeded', async () => {
    const logger = makeCapturingLogger();
    const store = makeStore({ logger });
    // 65 distinct additions: the 65th exceeds the cap of 64 and evicts the oldest dynamic entry.
    for (let i = 0; i <= 64; i++) {
      store.ensureRedirectUri(XSUAA_ID, `http://localhost:${20000 + i}/cb`);
    }
    const evt = logger.audit.find((e) => e.event === 'oauth_redirect_uri_evicted');
    expect(evt).toBeDefined();
    expect(evt?.level).toBe('warn');
    expect(evt?.redirectUri).toBe('http://localhost:20000/cb'); // the oldest dynamic entry
    expect(evt?.registeredClientId).toBe(XSUAA_ID);
  });

  it.each([0, 70])('preserves %i configured defaults independently of the dynamic bound', async (count) => {
    const defaults = Array.from({ length: count }, (_, index) => `https://configured.example/cb/${index}`);
    const store = new StatelessDcrClientStore(XSUAA_ID, XSUAA_SECRET, SIGNING, {
      defaultRedirectUris: defaults,
      redirectUriPatterns: ['https://configured.example/**', 'http://localhost:*/**'],
    });
    for (let index = 0; index < 200; index++) {
      store.ensureRedirectUri(XSUAA_ID, `http://localhost:1234/cb?attempt=${index}`);
    }
    const stored = await defaultRedirects(store);
    expect(stored).toHaveLength(count + 64);
    expect(stored.slice(0, count)).toEqual(defaults);
    expect(defaults).toHaveLength(count);
    expect(stored.at(-1)).toBe('http://localhost:1234/cb?attempt=199');
  });

  it('does not evict or reorder entries for duplicates, rejected URIs or another client', async () => {
    const logger = makeCapturingLogger();
    const store = makeStore({ logger });
    const registered = await store.registerClient({ redirect_uris: ['https://client.example/cb'] });
    const dynamic = Array.from({ length: 64 }, (_, index) => `http://localhost:1234/cb?slot=${index}`);
    for (const uri of dynamic) store.ensureRedirectUri(XSUAA_ID, uri);
    const before = [...(await defaultRedirects(store))];
    for (const uri of before) store.ensureRedirectUri(XSUAA_ID, uri);
    for (const uri of ['https://attacker.example/cb', 'not-a-url', 'http://localhost:x@attacker.example/cb']) {
      store.ensureRedirectUri(XSUAA_ID, uri);
    }
    for (const clientId of [registered.client_id, 'unknown-client']) {
      store.ensureRedirectUri(clientId, 'http://localhost:1234/cb?new=1');
    }
    expect(await defaultRedirects(store)).toEqual(before);
    expect(logger.audit.filter((event) => event.event === 'oauth_redirect_uri_evicted')).toHaveLength(0);
    expect((await store.getClient(registered.client_id))?.redirect_uris).toEqual(['https://client.example/cb']);

    store.ensureRedirectUri(XSUAA_ID, 'http://localhost:1234/cb?new=1');
    expect(await defaultRedirects(store)).not.toContain(dynamic[0]);
    expect(logger.audit.filter((event) => event.event === 'oauth_redirect_uri_evicted')).toHaveLength(1);
    store.ensureRedirectUri(XSUAA_ID, dynamic[0]);
    expect((await defaultRedirects(store)).at(-1)).toBe(dynamic[0]);
    expect(await defaultRedirects(store)).toHaveLength(before.length);
  });
});

describe('StatelessDcrClientStore dcrRedirectUriPatterns', () => {
  // The redirect URIs VS Code's built-in MCP OAuth registers, plus a BAS workspace callback.
  const VS_CODE = [
    'https://insiders.vscode.dev/redirect',
    'https://vscode.dev/redirect',
    'http://127.0.0.1/',
    'http://127.0.0.1:33418/',
  ];
  const BAS = 'https://port3000-workspaces-ws-abcde.eu10.applicationstudio.cloud.sap/callback';
  const PATTERNS = [
    'https://vscode.dev/redirect',
    'https://insiders.vscode.dev/redirect',
    'http://127.0.0.1/**',
    'http://127.0.0.1:*/**',
    'https://*.applicationstudio.cloud.sap/callback',
  ];

  it('accepts registrations whose redirect URIs all match', async () => {
    const store = makeStore({ dcrRedirectUriPatterns: PATTERNS });
    const vscode = await store.registerClient({ redirect_uris: VS_CODE, token_endpoint_auth_method: 'none' });
    const bas = await store.registerClient({ redirect_uris: [BAS], token_endpoint_auth_method: 'none' });

    expect((await store.getClient(vscode.client_id))?.redirect_uris).toEqual(VS_CODE);
    expect(await store.checkRedirectUri(bas.client_id, BAS)).toBe('ok');
  });

  it('rejects a registration with any non-matching redirect URI as invalid client metadata', async () => {
    const logger = makeCapturingLogger();
    const store = makeStore({ dcrRedirectUriPatterns: PATTERNS, logger });

    for (const redirect_uris of [
      ['https://attacker.example/cb'],
      [BAS, 'https://attacker.example/cb'],
      ['https://port3000-workspaces-ws-abcde.eu10.applicationstudio.cloud.sap/other'],
      ['https://attacker.example\\@x.applicationstudio.cloud.sap/callback'],
    ]) {
      await expect(store.registerClient({ redirect_uris })).rejects.toMatchObject({
        errorCode: 'invalid_client_metadata',
      });
    }
    const rejected = logger.audit.filter((e) => e.event === 'oauth_client_registration_rejected');
    expect(rejected[0]).toMatchObject({ redirectUriHost: 'attacker.example', reason: 'redirect_uri_not_allowlisted' });
    expect(JSON.stringify(rejected)).not.toContain('/cb');
    expect(logger.audit.some((e) => e.event === 'oauth_client_registered')).toBe(false);
  });

  it('narrows client_ids registered before the allowlist was set', async () => {
    const earlier = await makeStore().registerClient({
      redirect_uris: ['https://attacker.example/cb', 'http://127.0.0.1:33418/'],
      token_endpoint_auth_method: 'none',
    });
    const store = makeStore({ dcrRedirectUriPatterns: PATTERNS });

    expect((await store.getClient(earlier.client_id))?.redirect_uris).toEqual(['http://127.0.0.1:33418/']);
    expect(await store.checkRedirectUri(earlier.client_id, 'https://attacker.example/cb')).toBe('unregistered');
    expect(await store.checkRedirectUri(earlier.client_id, 'http://127.0.0.1:33418/')).toBe('ok');
    // Filtering does not rewrite the signed registration or permanently revoke it.
    expect(await makeStore().checkRedirectUri(earlier.client_id, 'https://attacker.example/cb')).toBe('ok');
  });

  it('rejects every DCR redirect when the allowlist is empty, and keeps the default policy when unset', async () => {
    await expect(
      makeStore({ dcrRedirectUriPatterns: [] }).registerClient({ redirect_uris: ['http://127.0.0.1:33418/'] }),
    ).rejects.toMatchObject({ errorCode: 'invalid_client_metadata' });
    await expect(makeStore().registerClient({ redirect_uris: ['https://attacker.example/cb'] })).resolves.toBeDefined();
  });

  it('matches hosts without regard to case while preserving path and query case', async () => {
    const store = makeStore({ dcrRedirectUriPatterns: ['HTTPS://CLIENT.EXAMPLE/Callback?tenant=Dev'] });
    const uri = 'https://client.example/Callback?tenant=Dev';
    const registered = await store.registerClient({ redirect_uris: [uri] });
    expect(await store.checkRedirectUri(registered.client_id, uri)).toBe('ok');
    for (const redirect of [
      'https://client.example/callback?tenant=Dev',
      'https://client.example/Callback?tenant=dev',
    ]) {
      await expect(store.registerClient({ redirect_uris: [redirect] })).rejects.toMatchObject({
        errorCode: 'invalid_client_metadata',
      });
    }
  });

  it('copies the configured policy instead of retaining a mutable array', async () => {
    const patterns = ['https://client.example/cb'];
    const store = makeStore({ dcrRedirectUriPatterns: patterns });
    patterns.length = 0;
    await expect(store.registerClient({ redirect_uris: ['https://client.example/cb'] })).resolves.toBeDefined();
  });

  it.each(['not a URI', 'http://client.example/cb', 'https://client.example/cb#section', 'https://client.example/cb#'])(
    'reports invalid redirect metadata without logging the submitted URL: %s',
    async (uri) => {
      const logger = makeCapturingLogger();
      const store = makeStore({ logger });
      await expect(store.registerClient({ redirect_uris: [uri] })).rejects.toMatchObject({
        errorCode: 'invalid_client_metadata',
      });
      expect(logger.audit).toContainEqual(
        expect.objectContaining({
          event: 'oauth_client_registration_rejected',
          reason: 'invalid_redirect_uri',
        }),
      );
      expect(JSON.stringify(logger.audit)).not.toContain(uri);
    },
  );

  it('does not change the default client policy', async () => {
    const store = makeStore({ dcrRedirectUriPatterns: [] });
    expect(await store.checkRedirectUri(XSUAA_ID, 'http://localhost:6274/oauth/callback')).toBe('ok');
  });

  it.each([
    'https://test-user:test-password@client.example/cb',
    'https://test-user@client.example/cb',
    'cursor://test-user:test-password@anysphere.cursor-mcp/cb',
  ])('rejects redirect credentials without disclosing them in audits: %s', async (uri) => {
    for (const patterns of [undefined, ['https://client.example/cb', 'cursor://anysphere.cursor-mcp/**']]) {
      const logger = makeCapturingLogger();
      const store = makeStore({ dcrRedirectUriPatterns: patterns, logger });
      await expect(store.registerClient({ redirect_uris: [uri] })).rejects.toMatchObject({
        errorCode: 'invalid_client_metadata',
      });
      expect(logger.audit).toContainEqual(
        expect.objectContaining({
          event: 'oauth_client_registration_rejected',
          reason: 'invalid_redirect_uri',
        }),
      );
      const audit = JSON.stringify(logger.audit);
      expect(audit).not.toContain('test-user');
      expect(audit).not.toContain('test-password');
      expect(audit).not.toContain(uri);
    }
  });
});

describe('StatelessDcrClientStore.checkRedirectUri (fail-closed)', () => {
  it("default client → 'ok' for an allowlisted URI, 'unregistered' otherwise (stateless, ignores in-memory list)", async () => {
    const store = makeStore();
    expect(await store.checkRedirectUri(XSUAA_ID, 'https://claude.ai/api/mcp/auth_callback')).toBe('ok');
    expect(await store.checkRedirectUri(XSUAA_ID, 'https://global.consent.azure-apim.net/redirect/x')).toBe('ok');
    expect(await store.checkRedirectUri(XSUAA_ID, 'https://attacker.example/cb')).toBe('unregistered');
  });

  it("DCR client → 'ok' only for a redirect_uri baked into its signed client_id", async () => {
    const store = makeStore();
    const reg = await store.registerClient({ redirect_uris: ['https://app.example.com/cb'] });
    expect(await store.checkRedirectUri(reg.client_id, 'https://app.example.com/cb')).toBe('ok');
    expect(await store.checkRedirectUri(reg.client_id, 'https://attacker.example/cb')).toBe('unregistered');
  });

  it("returns 'unknown_client' for an unrecognised/forged client_id", async () => {
    const store = makeStore();
    expect(await store.checkRedirectUri('mcp-bogus.AAAAAAAAAAAAAAAAAAAAAA', 'https://app.example.com/cb')).toBe(
      'unknown_client',
    );
  });
});

describe('StatelessDcrClientStore.checkRedirectUri loopback ports (RFC 8252 §7.3)', () => {
  // VS Code registers both and falls back to a random port when 33418 is taken.
  const VS_CODE_LOOPBACK = ['http://127.0.0.1/', 'http://127.0.0.1:33418/'];

  it.each([
    [VS_CODE_LOOPBACK, 'http://127.0.0.1:61745/'],
    [VS_CODE_LOOPBACK, 'http://127.0.0.1:33418/'],
    [VS_CODE_LOOPBACK, 'http://127.0.0.1/'],
    [['http://localhost:6274/oauth/callback'], 'http://localhost:50123/oauth/callback'],
    [['http://localhost/oauth/callback'], 'http://localhost:50123/oauth/callback'],
    [['http://localhost:6274/oauth/callback'], 'http://localhost/oauth/callback'],
    [['http://[::1]:3000/cb?mode=Read'], 'http://[::1]:49152/cb?mode=Read'],
    [['http://127.0.0.1:33418'], 'http://127.0.0.1:61745'],
  ])('accepts a loopback redirect that differs only in the port: %j → %s', async (redirect_uris, requested) => {
    const store = makeStore();
    const reg = await store.registerClient({ redirect_uris, token_endpoint_auth_method: 'none' });
    expect(await store.checkRedirectUri(reg.client_id, requested)).toBe('ok');
  });

  it.each([
    ['scheme', 'https://127.0.0.1:61745/cb?x=1'],
    ['host localhost', 'http://localhost:61745/cb?x=1'],
    ['host [::1]', 'http://[::1]:61745/cb?x=1'],
    ['host spelled as 127.1', 'http://127.1:61745/cb?x=1'],
    ['host spelled in hex', 'http://0x7f.0.0.1:61745/cb?x=1'],
    ['host with a trailing dot', 'http://127.0.0.1.:61745/cb?x=1'],
    ['path', 'http://127.0.0.1:61745/cb/?x=1'],
    ['path case', 'http://127.0.0.1:61745/CB?x=1'],
    ['path with dot segments', 'http://127.0.0.1:61745/a/../cb?x=1'],
    ['missing path', 'http://127.0.0.1:61745?x=1'],
    ['query value', 'http://127.0.0.1:61745/cb?x=2'],
    ['extra query parameter', 'http://127.0.0.1:61745/cb?x=1&y=2'],
    ['missing query', 'http://127.0.0.1:61745/cb'],
    ['encoded query', 'http://127.0.0.1:61745/cb%3Fx=1'],
    ['userinfo', 'http://user@127.0.0.1:61745/cb?x=1'],
    ['userinfo with password', 'http://user:secret@127.0.0.1:61745/cb?x=1'],
    ['fragment', 'http://127.0.0.1:61745/cb?x=1#frag'],
    ['empty fragment', 'http://127.0.0.1:61745/cb?x=1#'],
    ['port out of range', 'http://127.0.0.1:65536/cb?x=1'],
    ['non-numeric port', 'http://127.0.0.1:x/cb?x=1'],
    ['authority smuggling via userinfo', 'http://127.0.0.1:61745@attacker.example/cb?x=1'],
    ['authority smuggling via backslash', 'http://127.0.0.1:61745\\@attacker.example/cb?x=1'],
    ['unparseable URI', 'not a URI'],
  ])('rejects a loopback redirect that differs in more than the port (%s): %s', async (_case, requested) => {
    const store = makeStore();
    const reg = await store.registerClient({
      redirect_uris: ['http://127.0.0.1:33418/cb?x=1'],
      token_endpoint_auth_method: 'none',
    });
    expect(await store.checkRedirectUri(reg.client_id, requested)).toBe('unregistered');
  });

  it('does not cross-match localhost and 127.0.0.1 in either direction', async () => {
    const store = makeStore();
    const localhost = await store.registerClient({ redirect_uris: ['http://localhost:6274/cb'] });
    const ipv4 = await store.registerClient({ redirect_uris: ['http://127.0.0.1:6274/cb'] });
    expect(await store.checkRedirectUri(localhost.client_id, 'http://127.0.0.1:6275/cb')).toBe('unregistered');
    expect(await store.checkRedirectUri(localhost.client_id, 'http://127.0.0.1:6274/cb')).toBe('unregistered');
    expect(await store.checkRedirectUri(ipv4.client_id, 'http://localhost:6275/cb')).toBe('unregistered');
    expect(await store.checkRedirectUri(ipv4.client_id, 'http://localhost:6274/cb')).toBe('unregistered');
  });

  it.each([
    ['https://app.example.com:8443/cb', 'https://app.example.com:9443/cb'],
    ['https://app.example.com/cb', 'https://app.example.com:8443/cb'],
    ['https://localhost:8443/cb', 'https://localhost:9443/cb'],
    ['https://127.0.0.1:8443/cb', 'https://127.0.0.1:9443/cb'],
    ['cursor://anysphere.cursor-mcp/cb', 'cursor://anysphere.cursor-mcp:1234/cb'],
  ])('keeps exact matching outside loopback HTTP: %s does not admit %s', async (registered, requested) => {
    const store = makeStore();
    const reg = await store.registerClient({ redirect_uris: [registered] });
    expect(await store.checkRedirectUri(reg.client_id, registered)).toBe('ok');
    expect(await store.checkRedirectUri(reg.client_id, requested)).toBe('unregistered');
  });

  it('applies dcrRedirectUriPatterns to the requested URI, so a pattern that pins the port still binds', async () => {
    const earlier = await makeStore().registerClient({
      redirect_uris: VS_CODE_LOOPBACK,
      token_endpoint_auth_method: 'none',
    });

    const pinned = makeStore({ dcrRedirectUriPatterns: ['http://127.0.0.1:33418/**'] });
    expect(await pinned.checkRedirectUri(earlier.client_id, 'http://127.0.0.1:33418/')).toBe('ok');
    expect(await pinned.checkRedirectUri(earlier.client_id, 'http://127.0.0.1:61745/')).toBe('unregistered');

    const portless = makeStore({ dcrRedirectUriPatterns: ['http://127.0.0.1/**'] });
    expect(await portless.checkRedirectUri(earlier.client_id, 'http://127.0.0.1/')).toBe('ok');
    expect(await portless.checkRedirectUri(earlier.client_id, 'http://127.0.0.1:61745/')).toBe('unregistered');

    const anyPort = makeStore({ dcrRedirectUriPatterns: ['http://127.0.0.1:*/**'] });
    expect(await anyPort.checkRedirectUri(earlier.client_id, 'http://127.0.0.1:61745/')).toBe('ok');

    const none = makeStore({ dcrRedirectUriPatterns: [] });
    expect(await none.checkRedirectUri(earlier.client_id, 'http://127.0.0.1:61745/')).toBe('unregistered');
  });

  it('leaves the default client on its pattern policy', async () => {
    const store = makeStore({ dcrRedirectUriPatterns: [] });
    expect(await store.checkRedirectUri(XSUAA_ID, 'http://localhost:50123/oauth/callback')).toBe('ok');
    expect(await store.checkRedirectUri(XSUAA_ID, 'http://127.0.0.1:50123/oauth/callback')).toBe('unregistered');
  });
});

describe('StatelessDcrClientStore default TTL', () => {
  it('defaults to 30 days when ttlSeconds is not provided', async () => {
    let nowMs = 1_700_000_000_000;
    const store = makeStore({ now: () => nowMs });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });

    nowMs += (30 * 24 * 60 * 60 - 1) * 1000; // just under 30 days — still valid
    expect(await store.getClient(registered.client_id)).toBeDefined();

    nowMs += 2_000; // 1 second past 30 days — expired
    expect(await store.getClient(registered.client_id)).toBeUndefined();
  });

  it('explicit ttlSeconds=0 disables expiration entirely', async () => {
    let nowMs = 1_700_000_000_000;
    const store = makeStore({ now: () => nowMs, ttlSeconds: 0 });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });

    nowMs += 10 * 365 * 24 * 60 * 60 * 1000; // 10 years later — still valid (no TTL)
    expect(await store.getClient(registered.client_id)).toBeDefined();
  });

  it('negative ttlSeconds also disables expiration', async () => {
    let nowMs = 1_700_000_000_000;
    const store = makeStore({ now: () => nowMs, ttlSeconds: -1 });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });

    nowMs += 365 * 24 * 60 * 60 * 1000;
    expect(await store.getClient(registered.client_id)).toBeDefined();
  });
});

describe('StatelessDcrClientStore client_secret_expires_at (RFC 7591 §3.2.1)', () => {
  it('emits client_secret_expires_at = iat + ttlSeconds when TTL is positive', async () => {
    const store = makeStore({ now: () => 1_700_000_000_000, ttlSeconds: 3600 });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });
    expect(registered.client_secret_expires_at).toBe(1_700_000_000 + 3600);
  });

  it('emits client_secret_expires_at = 0 when ttlSeconds=0 ("will not expire")', async () => {
    const store = makeStore({ now: () => 1_700_000_000_000, ttlSeconds: 0 });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });
    expect(registered.client_secret_expires_at).toBe(0);
  });

  it('emits client_secret_expires_at = 0 when ttlSeconds is negative', async () => {
    const store = makeStore({ now: () => 1_700_000_000_000, ttlSeconds: -1 });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });
    expect(registered.client_secret_expires_at).toBe(0);
  });

  it('emits client_secret_expires_at with the default 30-day TTL when ttlSeconds is unset', async () => {
    const store = makeStore({ now: () => 1_700_000_000_000 });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });
    expect(registered.client_secret_expires_at).toBe(1_700_000_000 + 30 * 24 * 60 * 60);
  });
});

describe('StatelessDcrClientStore audit events (via injected logger.emitAudit)', () => {
  it('emits oauth_client_registered on /register with id length and uri count', async () => {
    const logger = makeCapturingLogger();
    const store = makeStore({ logger });

    const registered = await store.registerClient({
      redirect_uris: ['https://example.com/cb', 'cursor://x/cb'],
      client_name: 'audit-test',
    });

    const evt = logger.audit.find(
      (e) => e.event === 'oauth_client_registered' && e.registeredClientId === registered.client_id,
    );
    expect(evt).toBeDefined();
    expect(evt?.redirectUriCount).toBe(2);
    expect(evt?.clientName).toBe('audit-test');
    expect(evt?.idBytes).toBe(registered.client_id.length);
    expect(evt?.level).toBe('info');
  });

  it('emits oauth_client_lookup_failed reason="bad_signature" for tampered IDs', async () => {
    const logger = makeCapturingLogger();
    const store = makeStore({ logger });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });

    const tampered = `mcp-${registered.client_id.slice('mcp-'.length).replace(/^./, 'X')}`;
    expect(await store.getClient(tampered)).toBeUndefined();

    const fail = logger.audit.find(
      (e) => e.event === 'oauth_client_lookup_failed' && e.registeredClientId === tampered,
    );
    expect(fail?.reason).toBe('bad_signature');
    expect(fail?.level).toBe('warn');
  });

  it('emits oauth_client_lookup_failed reason="malformed" for missing-signature IDs', async () => {
    const logger = makeCapturingLogger();
    const store = makeStore({ logger });
    expect(await store.getClient('mcp-no-dot-here')).toBeUndefined();
    const fail = logger.audit.find(
      (e) => e.event === 'oauth_client_lookup_failed' && e.registeredClientId === 'mcp-no-dot-here',
    );
    expect(fail?.reason).toBe('malformed');
  });

  it('emits oauth_client_lookup_failed reason="unknown_prefix" for non-mcp IDs', async () => {
    const logger = makeCapturingLogger();
    const store = makeStore({ logger });
    expect(await store.getClient('foreign-id')).toBeUndefined();
    const fail = logger.audit.find(
      (e) => e.event === 'oauth_client_lookup_failed' && e.registeredClientId === 'foreign-id',
    );
    expect(fail?.reason).toBe('unknown_prefix');
  });

  it('emits oauth_client_lookup_failed reason="expired" at level "info" past TTL', async () => {
    const logger = makeCapturingLogger();
    let nowMs = 1_700_000_000_000;
    const store = makeStore({ now: () => nowMs, ttlSeconds: 60, logger });
    const registered = await store.registerClient({ redirect_uris: ['https://example.com/cb'] });

    nowMs += 61_000;
    expect(await store.getClient(registered.client_id)).toBeUndefined();

    const fail = logger.audit.find(
      (e) => e.event === 'oauth_client_lookup_failed' && e.registeredClientId === registered.client_id,
    );
    expect(fail?.reason).toBe('expired');
    expect(fail?.level).toBe('info'); // TTL eviction is normal-ish, not adversarial
  });

  it('emits oauth_redirect_uri_registered when XSUAA default redirect_uris is widened', async () => {
    const logger = makeCapturingLogger();
    const store = makeStore({ logger });
    store.ensureRedirectUri(XSUAA_ID, 'https://global.consent.azure-apim.net/redirect/contoso');

    const evt = logger.audit.find((e) => e.event === 'oauth_redirect_uri_registered');
    expect(evt).toBeDefined();
    expect(evt?.redirectUri).toBe('https://global.consent.azure-apim.net/redirect/contoso');
    expect(evt?.registeredClientId).toBe(XSUAA_ID);
  });

  it('emits oauth_redirect_uri_rejected (warn) when a non-allowlisted URI is refused', async () => {
    const logger = makeCapturingLogger();
    const store = makeStore({ logger });
    store.ensureRedirectUri(XSUAA_ID, 'https://attacker.example/cb');

    const evt = logger.audit.find((e) => e.event === 'oauth_redirect_uri_rejected');
    expect(evt).toBeDefined();
    expect(evt?.redirectUri).toBe('https://attacker.example/cb');
    expect(evt?.registeredClientId).toBe(XSUAA_ID);
    expect(evt?.level).toBe('warn');
    expect(logger.audit.find((e) => e.event === 'oauth_redirect_uri_registered')).toBeUndefined();
  });

  it('does not emit oauth_redirect_uri_registered when ensureRedirectUri is a no-op (DCR client)', async () => {
    const store0 = makeStore();
    const registered = await store0.registerClient({ redirect_uris: ['https://example.com/cb'] });

    const logger = makeCapturingLogger();
    const store = new StatelessDcrClientStore(XSUAA_ID, XSUAA_SECRET, SIGNING, { logger });
    store.ensureRedirectUri(registered.client_id, 'https://other.example.com/cb');
    expect(logger.audit.find((e) => e.event === 'oauth_redirect_uri_registered')).toBeUndefined();
  });

  it('does not emit oauth_redirect_uri_registered when the URI is already in the list', () => {
    const logger = makeCapturingLogger();
    const store = makeStore({ logger });
    store.ensureRedirectUri(XSUAA_ID, 'https://claude.ai/api/mcp/auth_callback');
    expect(logger.audit.find((e) => e.event === 'oauth_redirect_uri_registered')).toBeUndefined();
  });
});
