/**
 * XsuaaProxyOAuthProvider + createXsuaaOAuthProvider (SPEC §6).
 *
 * Ported from the `createXsuaaOAuthProvider` describe block in arc-1
 * `tests/unit/server/xsuaa.test.ts`. Adaptations for the package:
 *   - the provider/factory are imported from `@arc-mcp/xsuaa-auth`,
 *   - the dcr-signing-source assertions use the package's generic log text + the
 *     injected logger (arc-1's `dcrSigningSource: 'env'` is `'override'` here, and
 *     the message no longer mentions `ARC1_DCR_SIGNING_SECRET`),
 *   - `@sap/xssec` is mocked (the factory builds an XsuaaService verifier).
 *
 * The provider extends the real SDK `ProxyOAuthServerProvider`; the overrides
 * (authorize / exchange* / revoke) are exercised with a stubbed global `fetch` and
 * a stub stateCodec, exactly as arc-1 does.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('@sap/xssec', () => {
  class XsuaaService {
    createSecurityContext = vi.fn();
  }
  return { default: { XsuaaService } };
});

const { XsuaaProxyOAuthProvider, createXsuaaOAuthProvider } = await import('../src/index.js');

import { OAuthStateCodec } from '../src/index.js';
import { makeCapturingLogger } from './helpers/test-logger.js';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const STUB_XSUAA_CREDS = {
  clientid: 'sb-stub!t1',
  clientsecret: 'stub-xsuaa-clientsecret-40-chars-long-AAAA',
  url: 'https://stub.authentication.eu10.hana.ondemand.com',
  xsappname: 'arc1',
  uaadomain: 'authentication.eu10.hana.ondemand.com',
  verificationkey: '-----BEGIN PUBLIC KEY-----\nstub\n-----END PUBLIC KEY-----',
};

function mockFetchResponse({
  ok,
  status,
  json,
  text = '',
}: {
  ok: boolean;
  status: number;
  json?: unknown;
  text?: string;
}): Response {
  return {
    ok,
    status,
    json: vi.fn().mockResolvedValue(json),
    text: vi.fn().mockResolvedValue(text),
  } as unknown as Response;
}

type AnyProvider = {
  authorize: (...args: unknown[]) => Promise<void>;
  exchangeAuthorizationCode: (...args: unknown[]) => Promise<Record<string, unknown>>;
  exchangeRefreshToken: (...args: unknown[]) => Promise<Record<string, unknown>>;
  revokeToken: (...args: unknown[]) => Promise<void>;
};

function createTestProxyProvider({
  callbackUrl = 'https://arc1.example.com/oauth/callback',
  stateToken = 'mcp-state-token',
}: {
  callbackUrl?: string;
  stateToken?: string;
} = {}): {
  provider: AnyProvider;
  stateCodec: OAuthStateCodec;
} {
  const stateCodec = new OAuthStateCodec(STUB_XSUAA_CREDS.clientsecret);
  vi.spyOn(stateCodec, 'encode').mockReturnValue(stateToken);
  const provider = new XsuaaProxyOAuthProvider(
    STUB_XSUAA_CREDS,
    vi.fn() as never,
    { getClient: vi.fn(), checkRedirectUri: vi.fn().mockResolvedValue('ok') } as never,
    callbackUrl,
    stateCodec as unknown as OAuthStateCodec,
  );
  return { provider: provider as unknown as AnyProvider, stateCodec };
}

async function issueRefreshToken(provider: AnyProvider, rawToken: string): Promise<string> {
  vi.mocked(fetch).mockResolvedValueOnce(
    mockFetchResponse({ ok: true, status: 200, json: { access_token: 'access', refresh_token: rawToken } }),
  );
  const result = await provider.exchangeAuthorizationCode(
    { client_id: 'local-client-id' },
    new OAuthStateCodec(STUB_XSUAA_CREDS.clientsecret).authorizationCodes.encode(
      'code',
      'local-client-id',
      'https://client.example.com/callback',
    ),
  );
  vi.mocked(fetch).mockClear();
  return result.refresh_token as string;
}

describe('createXsuaaOAuthProvider', () => {
  it('returns the provider, client store, and state codec', () => {
    const result = createXsuaaOAuthProvider(STUB_XSUAA_CREDS, 'https://arc1.example.com');
    expect(result.provider).toBeDefined();
    expect(result.clientStore).toBeDefined();
    expect(result.stateCodec).toBeDefined();
  });

  it('defaults to dcrSigningSource: "xsuaa" when dcrSigningSecret is omitted', () => {
    const logger = makeCapturingLogger();
    createXsuaaOAuthProvider(STUB_XSUAA_CREDS, 'https://arc1.example.com', { logger });
    const evt = logger.infos.find((i) => /XSUAA OAuth provider created/.test(i.message));
    expect(evt?.data).toMatchObject({ dcrSigningSource: 'xsuaa' });
  });

  it('uses dcrSigningSource: "override" when a valid dcrSigningSecret is provided', () => {
    const logger = makeCapturingLogger();
    createXsuaaOAuthProvider(STUB_XSUAA_CREDS, 'https://arc1.example.com', {
      dcrSigningSecret: 'a-real-32-byte-secret-string-OK!',
      logger,
    });
    expect(logger.infos.find((i) => /XSUAA OAuth provider created/.test(i.message))?.data).toMatchObject({
      dcrSigningSource: 'override',
    });
    expect(logger.has('info', /dedicated signing secret/)).toBe(true);
  });

  it('falls back to xsuaa source when dcrSigningSecret is empty string (with warn)', () => {
    const logger = makeCapturingLogger();
    const result = createXsuaaOAuthProvider(STUB_XSUAA_CREDS, 'https://arc1.example.com', {
      dcrSigningSecret: '',
      logger,
    });
    expect(result.clientStore).toBeDefined();
    expect(logger.has('warn', /empty or whitespace-only/)).toBe(true);
    expect(logger.infos.find((i) => /XSUAA OAuth provider created/.test(i.message))?.data).toMatchObject({
      dcrSigningSource: 'xsuaa',
    });
  });

  it('falls back to xsuaa source when dcrSigningSecret is whitespace-only (with warn)', () => {
    const logger = makeCapturingLogger();
    createXsuaaOAuthProvider(STUB_XSUAA_CREDS, 'https://arc1.example.com', {
      dcrSigningSecret: '   \t  ',
      logger,
    });
    expect(logger.has('warn', /empty or whitespace-only/)).toBe(true);
    expect(logger.infos.find((i) => /XSUAA OAuth provider created/.test(i.message))?.data).toMatchObject({
      dcrSigningSource: 'xsuaa',
    });
  });

  it('emits the TTL-disabled INFO line when dcrTtlSeconds <= 0', () => {
    const logger = makeCapturingLogger();
    createXsuaaOAuthProvider(STUB_XSUAA_CREDS, 'https://arc1.example.com', { dcrTtlSeconds: 0, logger });
    expect(logger.has('info', /DCR client_id TTL is disabled/)).toBe(true);
  });
});

describe('XsuaaProxyOAuthProvider', () => {
  it('direct provider authorization requires consent before signing state or redirecting', async () => {
    const { provider, stateCodec } = createTestProxyProvider();
    const res = {
      req: { method: 'GET', headers: {} },
      redirect: vi.fn(),
      set: vi.fn(),
      cookie: vi.fn(),
      status: vi.fn().mockReturnThis(),
      type: vi.fn().mockReturnThis(),
      send: vi.fn(),
    };
    await provider.authorize(
      { client_id: 'local-client-id', redirect_uris: ['https://client.example.com/callback'] },
      { codeChallenge: 'challenge-123', redirectUri: 'https://client.example.com/callback' },
      res,
    );
    expect(res.redirect).not.toHaveBeenCalled();
    expect(stateCodec.encode).not.toHaveBeenCalled();
    expect(res.send).toHaveBeenCalledWith(expect.stringContaining('Approve client access'));
  });

  describe('authorize with a loopback redirect on another port (RFC 8252 §7.3)', () => {
    function mockResponse() {
      return {
        req: { method: 'GET', headers: {} },
        redirect: vi.fn(),
        set: vi.fn(),
        cookie: vi.fn(),
        status: vi.fn().mockReturnThis(),
        type: vi.fn().mockReturnThis(),
        json: vi.fn(),
        send: vi.fn(),
      };
    }

    async function authorizeWith(redirectUri: string, options: { dcrRedirectUriPatterns?: string[] } = {}) {
      const { provider, clientStore } = createXsuaaOAuthProvider(STUB_XSUAA_CREDS, 'https://arc1.example.com', options);
      const registered = await createXsuaaOAuthProvider(
        STUB_XSUAA_CREDS,
        'https://arc1.example.com',
      ).clientStore.registerClient({
        redirect_uris: ['http://127.0.0.1/', 'http://127.0.0.1:33418/'],
        token_endpoint_auth_method: 'none',
      });
      const client = await clientStore.getClient(registered.client_id);
      if (!client) throw new Error('Missing DCR client fixture');
      const res = mockResponse();
      await provider.authorize(client, { codeChallenge: 'challenge-123', redirectUri }, res as never);
      return res;
    }

    it('shows the approval page for a port the client did not register', async () => {
      const res = await authorizeWith('http://127.0.0.1:61745/');
      expect(res.status).not.toHaveBeenCalledWith(400);
      expect(res.send).toHaveBeenCalledWith(expect.stringContaining('Approve client access'));
    });

    it.each([
      'http://localhost:61745/',
      'https://127.0.0.1:61745/',
      'http://127.0.0.1:61745/cb',
      'http://user@127.0.0.1:61745/',
      'http://127.0.0.1:61745/#frag',
    ])('rejects %s with 400 before approval', async (redirectUri) => {
      const res = await authorizeWith(redirectUri);
      expect(res.status).toHaveBeenCalledWith(400);
      expect(res.json).toHaveBeenCalledWith({
        error: 'invalid_request',
        error_description: 'Unregistered redirect_uri',
      });
      expect(res.send).not.toHaveBeenCalled();
      expect(res.cookie).not.toHaveBeenCalled();
    });

    it('rejects another port when dcrRedirectUriPatterns pins the port', async () => {
      const res = await authorizeWith('http://127.0.0.1:61745/', {
        dcrRedirectUriPatterns: ['http://127.0.0.1:33418/**'],
      });
      expect(res.status).toHaveBeenCalledWith(400);
      expect(res.send).not.toHaveBeenCalled();
    });
  });

  it('exchanges authorization codes with XSUAA credentials and the proxy callback URI', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      mockFetchResponse({
        ok: true,
        status: 200,
        json: {
          access_token: 'access-token',
          expires_in: 3600,
          refresh_token: 'refresh-token',
          scope: 'openid arc1.read',
        },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const { provider } = createTestProxyProvider();

    const token = await provider.exchangeAuthorizationCode(
      { client_id: 'local-client-id' },
      new OAuthStateCodec(STUB_XSUAA_CREDS.clientsecret).authorizationCodes.encode(
        'auth-code',
        'local-client-id',
        'https://client.example.com/callback',
      ),
      'verifier',
      'https://client.example.com/callback',
    );

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const body = new URLSearchParams(init.body as string);
    expect(url).toBe(`${STUB_XSUAA_CREDS.url}/oauth/token`);
    expect(init.method).toBe('POST');
    expect(body.get('grant_type')).toBe('authorization_code');
    expect(body.get('code')).toBe('auth-code');
    expect(body.get('code_verifier')).toBe('verifier');
    expect(body.get('client_id')).toBe(STUB_XSUAA_CREDS.clientid);
    expect(body.get('client_secret')).toBe(STUB_XSUAA_CREDS.clientsecret);
    // The token-exchange redirect_uri must match the authorize-time one (the proxy callback).
    expect(body.get('redirect_uri')).toBe('https://arc1.example.com/oauth/callback');
    expect(token).toMatchObject({
      access_token: 'access-token',
      token_type: 'bearer',
      expires_in: 3600,
      refresh_token: expect.stringMatching(/^mcp-refresh-/),
      scope: 'openid arc1.read',
    });
  });

  it('throws a concise error when XSUAA authorization-code exchange fails', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(mockFetchResponse({ ok: false, status: 502, text: 'upstream echoed synthetic-auth-code' }));
    vi.stubGlobal('fetch', fetchMock);
    const logger = makeCapturingLogger();
    const provider = new XsuaaProxyOAuthProvider(
      STUB_XSUAA_CREDS,
      vi.fn() as never,
      { getClient: vi.fn(), checkRedirectUri: vi.fn().mockResolvedValue('ok') } as never,
      'https://arc1.example.com/oauth/callback',
      new OAuthStateCodec(STUB_XSUAA_CREDS.clientsecret),
      logger,
    ) as unknown as AnyProvider;

    await expect(
      provider.exchangeAuthorizationCode(
        { client_id: 'local-client-id' },
        new OAuthStateCodec(STUB_XSUAA_CREDS.clientsecret).authorizationCodes.encode(
          'auth-code',
          'local-client-id',
          'https://client.example.com/callback',
        ),
      ),
    ).rejects.toThrow('XSUAA token exchange failed: 502');
    expect(logger.errors.find((e) => /XSUAA token exchange failed/.test(e.message))?.data).toEqual({
      status: 502,
    });
  });

  it('exchanges refresh tokens with XSUAA credentials', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      mockFetchResponse({
        ok: true,
        status: 200,
        json: { access_token: 'fresh-access', token_type: 'bearer', refresh_token: 'fresh-refresh' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const { provider } = createTestProxyProvider();

    const oldToken = await issueRefreshToken(provider, 'old-refresh');
    const token = await provider.exchangeRefreshToken({ client_id: 'local-client-id' }, oldToken);

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const body = new URLSearchParams(init.body as string);
    expect(body.get('grant_type')).toBe('refresh_token');
    expect(body.get('refresh_token')).toBe('old-refresh');
    expect(body.get('client_id')).toBe(STUB_XSUAA_CREDS.clientid);
    expect(token).toMatchObject({
      access_token: 'fresh-access',
      refresh_token: expect.stringMatching(/^mcp-refresh-/),
    });
  });

  it.each([
    [401, '{"error":"invalid_token","error_description":"upstream echoed synthetic-refresh-token"}'],
    [400, '{"error":"invalid_grant","error_description":"Invalid refresh token"}'],
  ])('maps an XSUAA %i %s refresh rejection to invalid_grant and warns', async (status, body) => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockFetchResponse({ ok: false, status, text: body })));
    const logger = makeCapturingLogger();
    const provider = new XsuaaProxyOAuthProvider(
      STUB_XSUAA_CREDS,
      vi.fn() as never,
      { getClient: vi.fn(), checkRedirectUri: vi.fn().mockResolvedValue('ok') } as never,
      'https://arc1.example.com/oauth/callback',
      new OAuthStateCodec(STUB_XSUAA_CREDS.clientsecret),
      logger,
    ) as unknown as AnyProvider;

    const token = await issueRefreshToken(provider, 'revoked');
    await expect(provider.exchangeRefreshToken({ client_id: 'local-client-id' }, token)).rejects.toMatchObject({
      errorCode: 'invalid_grant',
    });
    expect(logger.warns.find((w) => /XSUAA refresh token rejected/.test(w.message))?.data).toEqual({ status });
  });

  it.each([
    [401, '{"error":"invalid_client","error_description":"Bad credentials"}'],
    [503, '<html>Service Unavailable</html>'],
    [503, '{"error":"invalid_token","refresh_token":"synthetic-refresh-token"}'],
    [500, '{"error":"invalid_grant"}'],
    [400, '{"error":"unknown_error","client_secret":"synthetic-client-secret"}'],
    [401, '{"error":42}'],
    [400, 'null'],
    [401, 'not JSON'],
  ])('keeps an XSUAA %i %s refresh failure a server error and logs it', async (status, body) => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockFetchResponse({ ok: false, status, text: body })));
    const logger = makeCapturingLogger();
    const provider = new XsuaaProxyOAuthProvider(
      STUB_XSUAA_CREDS,
      vi.fn() as never,
      { getClient: vi.fn(), checkRedirectUri: vi.fn().mockResolvedValue('ok') } as never,
      'https://arc1.example.com/oauth/callback',
      new OAuthStateCodec(STUB_XSUAA_CREDS.clientsecret),
      logger,
    ) as unknown as AnyProvider;

    const token = await issueRefreshToken(provider, 'refresh');
    const error = await provider.exchangeRefreshToken({ client_id: 'local-client-id' }, token).catch((e) => e);
    expect(error).toBeInstanceOf(Error);
    expect(error).not.toHaveProperty('errorCode');
    expect(error.message).toBe(`XSUAA refresh token exchange failed: ${status}`);
    expect(logger.errors.find((e) => /XSUAA refresh token exchange failed/.test(e.message))?.data).toEqual({
      status,
    });
  });

  it('warns but does not throw when revocation returns a non-2xx response', async () => {
    const fetchMock = vi.fn().mockResolvedValue(mockFetchResponse({ ok: false, status: 400, text: 'bad token' }));
    vi.stubGlobal('fetch', fetchMock);
    const logger = makeCapturingLogger();
    const provider = new XsuaaProxyOAuthProvider(
      STUB_XSUAA_CREDS,
      vi.fn() as never,
      { getClient: vi.fn(), checkRedirectUri: vi.fn().mockResolvedValue('ok') } as never,
      'https://arc1.example.com/oauth/callback',
      new OAuthStateCodec(STUB_XSUAA_CREDS.clientsecret),
      logger,
    ) as unknown as AnyProvider;

    await provider.revokeToken({ client_id: 'local-client-id' }, { token: 'tok', token_type_hint: 'access_token' });

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const body = new URLSearchParams(init.body as string);
    expect(url).toBe(`${STUB_XSUAA_CREDS.url}/oauth/revoke`);
    expect(init.headers).toMatchObject({
      Authorization: `Basic ${Buffer.from(`${STUB_XSUAA_CREDS.clientid}:${STUB_XSUAA_CREDS.clientsecret}`).toString('base64')}`,
    });
    expect(body.get('token')).toBe('tok');
    expect(body.get('token_type_hint')).toBe('access_token');
    expect(logger.warns.find((w) => /XSUAA token revocation failed/.test(w.message))?.data).toMatchObject({
      status: 400,
    });
  });

  it('logs revocation network errors without throwing', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('network down')));
    const logger = makeCapturingLogger();
    const provider = new XsuaaProxyOAuthProvider(
      STUB_XSUAA_CREDS,
      vi.fn() as never,
      { getClient: vi.fn(), checkRedirectUri: vi.fn().mockResolvedValue('ok') } as never,
      'https://arc1.example.com/oauth/callback',
      new OAuthStateCodec(STUB_XSUAA_CREDS.clientsecret),
      logger,
    ) as unknown as AnyProvider;

    await expect(provider.revokeToken({ client_id: 'local-client-id' }, { token: 'tok' })).resolves.toBeUndefined();
    expect(logger.warns.find((w) => /XSUAA token revocation error/.test(w.message))?.data).toMatchObject({
      error: 'network down',
    });
  });
});
