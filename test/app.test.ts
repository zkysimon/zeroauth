import assert from 'node:assert/strict';
import test from 'node:test';

import { decodeJwt, exportJWK, generateKeyPair } from 'jose';

import {
  DEFAULT_MAX_LOGIN_ATTEMPTS,
  LOGIN_ATTEMPT_WINDOW_SECONDS,
  nextLoginAttemptState,
} from '../src/attempts.ts';
import { AuthState } from '../src/auth-state.ts';
import { handleRequest } from '../src/app.ts';
import { readConfig } from '../src/config.ts';
import { createRememberedAccountCookie, readRememberedAccounts } from '../src/session.ts';
import type { Env } from '../src/types.ts';
import { sha256Base64Url, sha256Hex } from '../src/utils.ts';
import {
  MemoryStorage,
  basicAuthHeader,
  createTestEnv,
  findCookie,
  parseLocation,
  setCookieHeaders,
} from './test-utils.ts';

const TEST_PASSWORD = 'correct horse battery staple';
const BROWSER_COOKIE = '__Host-zeroauth_browser';
const SESSION_COOKIE = '__Host-zeroauth_session';

async function createPasswordEnv(overrides: Partial<Env> = {}): Promise<Env> {
  return createTestEnv({
    ZEROAUTH_ALLOW_ANY_LOGIN_HINT: undefined,
    ZEROAUTH_PASSWORD: TEST_PASSWORD,
    ...overrides,
  });
}

function loginQuery(env: Env, overrides: Record<string, string> = {}): string {
  const query = new URLSearchParams({
    client_id: env.ZEROAUTH_CLIENT_ID,
    login_hint: 'user@example.com',
    redirect_uri: 'https://client.example/callback',
    response_type: 'code',
    scope: 'openid email profile',
    state: 'state-1',
    ...overrides,
  });
  if (query.get('login_hint') === '') {
    query.delete('login_hint');
  }

  return query.toString();
}

function extractRequestId(html: string): string {
  const match = html.match(/name="request_id" value="([^"]+)"/);
  assert.ok(match?.[1], 'login page must include a request_id field');
  return match[1];
}

interface StartedLogin {
  requestId: string;
  browserCookie: string;
  response: Response;
  html: string;
}

async function startLogin(
  env: Env,
  options: { clientIp?: string; overrides?: Record<string, string>; sessionCookie?: string } = {},
): Promise<StartedLogin> {
  const response = await authorize(env, loginQuery(env, options.overrides), {
    'CF-Connecting-IP': options.clientIp ?? '203.0.113.7',
    ...(options.sessionCookie && { Cookie: options.sessionCookie }),
  });
  const html = await response.text();
  const browserCookie = findCookie(response, BROWSER_COOKIE);

  return {
    browserCookie: browserCookie ?? '',
    html,
    requestId: extractRequestId(html),
    response,
  };
}

interface LoginSubmitOptions {
  browserCookie?: string;
  clientIp?: string;
  sessionCookie?: string;
}

async function submitLogin(
  env: Env,
  requestId: string,
  fields: Record<string, string>,
  options: LoginSubmitOptions = {},
): Promise<Response> {
  const headers: Record<string, string> = {
    'CF-Connecting-IP': options.clientIp ?? '203.0.113.7',
    'Content-Type': 'application/x-www-form-urlencoded',
  };

  const cookies = [options.browserCookie, options.sessionCookie].filter(Boolean);
  if (cookies.length) {
    headers.Cookie = cookies.join('; ');
  }

  return handleRequest(
    new Request('https://zeroauth.example/authorize', {
      body: new URLSearchParams({ request_id: requestId, ...fields }).toString(),
      headers,
      method: 'POST',
    }),
    env,
  );
}

async function submitPassword(
  env: Env,
  requestId: string,
  password: string,
  { email, ...options }: LoginSubmitOptions & { email?: string } = {},
): Promise<Response> {
  return submitLogin(env, requestId, { password, ...(email !== undefined && { email }) }, options);
}

function accountOptions(html: string): string[] {
  return Array.from(html.matchAll(/name="remembered_email" value="([^"]+)"/g), (match) => match[1]!);
}

async function rememberEmail(env: Env, email: string, sessionCookie?: string): Promise<string> {
  const { browserCookie, html, requestId } = await startLogin(env, {
    overrides: { login_hint: '' },
    sessionCookie,
  });

  if (sessionCookie) {
    assert.match(html, /Use another account/);
    const form = await submitLogin(env, requestId, { use_password: '1' }, { browserCookie, sessionCookie });
    assert.equal(form.status, 200);
    const formHtml = await form.text();
    assert.equal(extractRequestId(formHtml), requestId);
    assert.match(formHtml, /name="email"/);
    assert.match(formHtml, /name="password"/);
  }

  const signedIn = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie, email, sessionCookie });
  assert.equal(signedIn.status, 302);
  const remembered = findCookie(signedIn, SESSION_COOKIE);
  assert.ok(remembered);
  return remembered;
}

async function authorize(
  env: Awaited<ReturnType<typeof createTestEnv>>,
  query: string,
  extraHeaders?: HeadersInit,
): Promise<Response> {
  return handleRequest(
    new Request(`https://zeroauth.example/authorize?${query}`, {
      headers: extraHeaders,
    }),
    env,
  );
}

async function tokenRequest(
  env: Awaited<ReturnType<typeof createTestEnv>>,
  body: URLSearchParams,
  extraHeaders?: HeadersInit,
): Promise<Response> {
  return handleRequest(
    new Request('https://zeroauth.example/token', {
      body: body.toString(),
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        ...extraHeaders,
      },
      method: 'POST',
    }),
    env,
  );
}

test('serves an OpenID discovery document', async () => {
  const env = await createTestEnv();
  const response = await handleRequest(
    new Request('https://zeroauth.example/.well-known/openid-configuration'),
    env,
  );

  assert.equal(response.status, 200);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.issuer, 'https://zeroauth.example');
  assert.equal(payload.authorization_endpoint, 'https://zeroauth.example/authorize');
  assert.deepEqual(payload.response_types_supported, ['code']);
  assert.deepEqual(payload.token_endpoint_auth_methods_supported, [
    'client_secret_basic',
    'client_secret_post',
  ]);
});

test('preserves an explicitly configured issuer string exactly', async () => {
  const env = await createTestEnv({
    ZEROAUTH_ISSUER: 'https://zeroauth.example.workers.dev/',
  });
  const response = await handleRequest(
    new Request('https://zeroauth.example.workers.dev/.well-known/openid-configuration'),
    env,
  );

  assert.equal(response.status, 200);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.issuer, 'https://zeroauth.example.workers.dev/');
});

test('serves a JWKS document with the configured kid', async () => {
  const env = await createTestEnv();
  const response = await handleRequest(new Request('https://zeroauth.example/jwks.json'), env);

  assert.equal(response.status, 200);
  const payload = (await response.json()) as { keys: Array<Record<string, unknown>> };
  assert.equal(payload.keys.length, 1);
  assert.equal(payload.keys[0]?.kid, 'test-kid');
});

test('authorize requires login_hint in the legacy allow-any mode', async () => {
  const env = await createTestEnv();
  const response = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email profile',
      state: 'state-1',
    }).toString(),
  );

  assert.equal(response.status, 302);
  const location = parseLocation(response.headers.get('location')!);
  assert.equal(location.searchParams.get('error'), 'invalid_request');
  assert.equal(location.searchParams.get('state'), 'state-1');
});

test('authorize rejects an invalid login_hint email', async () => {
  const env = await createTestEnv();
  const response = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'not-an-email',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email',
    }).toString(),
  );

  assert.equal(response.status, 302);
  const location = parseLocation(response.headers.get('location')!);
  assert.equal(location.searchParams.get('error'), 'invalid_request');
});

test('authorize rejects a redirect_uri outside the allowlist', async () => {
  const env = await createTestEnv();
  const response = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'user@example.com',
      redirect_uri: 'https://evil.example/callback',
      response_type: 'code',
      scope: 'openid email',
    }).toString(),
  );

  assert.equal(response.status, 400);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.error, 'invalid_request');
});

test('authorize rejects unsupported response_type', async () => {
  const env = await createTestEnv();
  const response = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'user@example.com',
      redirect_uri: 'https://client.example/callback',
      response_type: 'token',
      scope: 'openid email',
      state: 's-1',
    }).toString(),
  );

  assert.equal(response.status, 302);
  const location = parseLocation(response.headers.get('location')!);
  assert.equal(location.searchParams.get('error'), 'unsupported_response_type');
  assert.equal(location.searchParams.get('state'), 's-1');
});

test('authorize creates a code and preserves state', async () => {
  const env = await createTestEnv();
  const response = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'User@Example.com',
      nonce: 'nonce-1',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email profile',
      state: 'state-xyz',
    }).toString(),
  );

  assert.equal(response.status, 302);
  const location = parseLocation(response.headers.get('location')!);
  assert.ok(location.searchParams.get('code'));
  assert.equal(location.searchParams.get('state'), 'state-xyz');
});

test('token endpoint exchanges an authorization code for tokens', async () => {
  const env = await createTestEnv();
  const authorizeResponse = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'User@Example.com',
      nonce: 'nonce-123',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email profile',
    }).toString(),
  );

  const code = parseLocation(authorizeResponse.headers.get('location')!).searchParams.get('code');
  assert.ok(code);

  const response = await tokenRequest(
    env,
    new URLSearchParams({
      code,
      grant_type: 'authorization_code',
      redirect_uri: 'https://client.example/callback',
    }),
    {
      Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, env.ZEROAUTH_CLIENT_SECRET),
    },
  );

  assert.equal(response.status, 200);
  const payload = (await response.json()) as Record<string, string | number>;
  assert.equal(payload.token_type, 'Bearer');
  assert.equal(payload.expires_in, 3600);

  const idToken = decodeJwt(payload.id_token as string);
  assert.equal(idToken.email, 'user@example.com');
  assert.equal(idToken.email_verified, true);
  assert.equal(idToken.nonce, 'nonce-123');
  assert.equal(idToken.aud, env.ZEROAUTH_CLIENT_ID);

  const accessToken = decodeJwt(payload.access_token as string);
  assert.equal(accessToken.email, 'user@example.com');
  assert.equal(accessToken.scope, 'openid email profile');
});

test('token endpoint supports client_secret_post', async () => {
  const env = await createTestEnv();
  const authorizeResponse = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'user@example.com',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email',
    }).toString(),
  );

  const code = parseLocation(authorizeResponse.headers.get('location')!).searchParams.get('code');
  assert.ok(code);

  const response = await tokenRequest(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      client_secret: env.ZEROAUTH_CLIENT_SECRET,
      code,
      grant_type: 'authorization_code',
      redirect_uri: 'https://client.example/callback',
    }),
  );

  assert.equal(response.status, 200);
});

test('token endpoint rejects an invalid client secret', async () => {
  const env = await createTestEnv();
  const authorizeResponse = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'user@example.com',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email',
    }).toString(),
  );

  const code = parseLocation(authorizeResponse.headers.get('location')!).searchParams.get('code');
  assert.ok(code);

  const response = await tokenRequest(
    env,
    new URLSearchParams({
      code,
      grant_type: 'authorization_code',
      redirect_uri: 'https://client.example/callback',
    }),
    {
      Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, 'wrong-secret'),
    },
  );

  assert.equal(response.status, 401);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.error, 'invalid_client');
});

test('token endpoint rejects a reused authorization code', async () => {
  const env = await createTestEnv();
  const authorizeResponse = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'user@example.com',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email',
    }).toString(),
  );

  const code = parseLocation(authorizeResponse.headers.get('location')!).searchParams.get('code');
  assert.ok(code);

  const body = new URLSearchParams({
    code,
    grant_type: 'authorization_code',
    redirect_uri: 'https://client.example/callback',
  });

  const headers = {
    Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, env.ZEROAUTH_CLIENT_SECRET),
  };

  const first = await tokenRequest(env, body, headers);
  assert.equal(first.status, 200);

  const second = await tokenRequest(
    env,
    new URLSearchParams({
      code,
      grant_type: 'authorization_code',
      redirect_uri: 'https://client.example/callback',
    }),
    headers,
  );

  assert.equal(second.status, 400);
  const payload = (await second.json()) as Record<string, unknown>;
  assert.equal(payload.error, 'invalid_grant');
});

test('token endpoint rejects an expired authorization code', async () => {
  const env = await createTestEnv({
    ZEROAUTH_AUTH_CODE_TTL_SECONDS: '0',
  });
  const authorizeResponse = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'user@example.com',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email',
    }).toString(),
  );

  const code = parseLocation(authorizeResponse.headers.get('location')!).searchParams.get('code');
  assert.ok(code);

  const response = await tokenRequest(
    env,
    new URLSearchParams({
      code,
      grant_type: 'authorization_code',
      redirect_uri: 'https://client.example/callback',
    }),
    {
      Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, env.ZEROAUTH_CLIENT_SECRET),
    },
  );

  assert.equal(response.status, 400);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.error, 'invalid_grant');
});

test('token endpoint validates PKCE S256 verifiers', async () => {
  const env = await createTestEnv();
  const verifier = 'pkce-verifier-123';
  const hashedBuffer = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  const challenge = btoa(String.fromCharCode(...new Uint8Array(hashedBuffer)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');

  const authorizeResponse = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      login_hint: 'user@example.com',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email',
    }).toString(),
  );

  const code = parseLocation(authorizeResponse.headers.get('location')!).searchParams.get('code');
  assert.ok(code);

  const failure = await tokenRequest(
    env,
    new URLSearchParams({
      code,
      code_verifier: 'wrong-verifier',
      grant_type: 'authorization_code',
      redirect_uri: 'https://client.example/callback',
    }),
    {
      Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, env.ZEROAUTH_CLIENT_SECRET),
    },
  );

  assert.equal(failure.status, 400);
  assert.equal(((await failure.json()) as Record<string, unknown>).error, 'invalid_grant');

  const authorizeAgain = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      login_hint: 'user@example.com',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email',
    }).toString(),
  );

  const code2 = parseLocation(authorizeAgain.headers.get('location')!).searchParams.get('code');
  assert.ok(code2);

  const success = await tokenRequest(
    env,
    new URLSearchParams({
      code: code2,
      code_verifier: verifier,
      grant_type: 'authorization_code',
      redirect_uri: 'https://client.example/callback',
    }),
    {
      Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, env.ZEROAUTH_CLIENT_SECRET),
    },
  );

  assert.equal(success.status, 200);
});

test('userinfo validates and returns claims from the access token', async () => {
  const env = await createTestEnv();
  const authorizeResponse = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'user@example.com',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email profile',
    }).toString(),
  );

  const code = parseLocation(authorizeResponse.headers.get('location')!).searchParams.get('code');
  assert.ok(code);

  const tokenResponse = await tokenRequest(
    env,
    new URLSearchParams({
      code,
      grant_type: 'authorization_code',
      redirect_uri: 'https://client.example/callback',
    }),
    {
      Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, env.ZEROAUTH_CLIENT_SECRET),
    },
  );

  const tokenPayload = (await tokenResponse.json()) as Record<string, string>;
  const response = await handleRequest(
    new Request('https://zeroauth.example/userinfo', {
      headers: {
        Authorization: `Bearer ${tokenPayload.access_token}`,
      },
    }),
    env,
  );

  assert.equal(response.status, 200);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.email, 'user@example.com');
  assert.equal(payload.email_verified, true);
  assert.ok(typeof payload.sub === 'string');
});

test('authorize is blocked until unsafe mode is explicitly enabled', async () => {
  const env = await createTestEnv({
    ZEROAUTH_ALLOW_ANY_LOGIN_HINT: 'false',
  });

  const response = await authorize(
    env,
    new URLSearchParams({
      client_id: env.ZEROAUTH_CLIENT_ID,
      login_hint: 'user@example.com',
      redirect_uri: 'https://client.example/callback',
      response_type: 'code',
      scope: 'openid email',
    }).toString(),
  );

  assert.equal(response.status, 400);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.error, 'invalid_request');
});

test('template placeholder configuration returns a clear error', async () => {
  const env = await createTestEnv({
    ZEROAUTH_PRIVATE_JWK:
      '{"kty":"EC","crv":"P-256","x":"replace-me","y":"replace-me","d":"replace-me","alg":"ES256","use":"sig"}',
  });

  const response = await handleRequest(
    new Request('https://zeroauth.example/.well-known/openid-configuration'),
    env,
  );

  assert.equal(response.status, 500);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.error, 'server_error');
  assert.match(
    String(payload.error_description),
    /ZEROAUTH_PRIVATE_JWK is still using the template placeholder/,
  );
});

test('password mode renders a sign-in page instead of issuing a code', async () => {
  const env = await createPasswordEnv();

  const { response, html } = await startLogin(env);

  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type') ?? '', /text\/html/);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('location'), null);
  assert.ok(findCookie(response, BROWSER_COOKIE), 'the form must be bound to this browser');

  assert.match(html, /user@example\.com/);
  assert.ok(extractRequestId(html));
  assert.match(html, /role="status"/);
  assert.match(html, /Signing in… Please wait\./);
  assert.doesNotMatch(html, /name="code"/);

  const scriptNonce = html.match(/<script nonce="([^"]+)">/)?.[1];
  assert.ok(scriptNonce);
  const csp = response.headers.get('content-security-policy') ?? '';
  assert.ok(csp.split('; ').includes(`script-src 'nonce-${scriptNonce}'`));
});

test('password mode rejects a wrong password without issuing a code', async () => {
  const env = await createPasswordEnv();
  const { requestId, browserCookie } = await startLogin(env);

  const response = await submitPassword(env, requestId, 'wrong password', { browserCookie });

  assert.equal(response.status, 401);
  assert.equal(response.headers.get('location'), null);
  const html = await response.text();
  assert.match(html, /Incorrect password/);
  assert.equal(extractRequestId(html), requestId);
});

test('password mode issues an authorization code after the correct password', async () => {
  const env = await createPasswordEnv();
  const { requestId, browserCookie } = await startLogin(env);

  const response = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie });

  assert.equal(response.status, 302);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const location = parseLocation(response.headers.get('location')!);
  assert.equal(location.origin + location.pathname, 'https://client.example/callback');
  assert.equal(location.searchParams.get('state'), 'state-1');
  const code = location.searchParams.get('code');
  assert.ok(code);

  const tokenResponse = await tokenRequest(
    env,
    new URLSearchParams({
      code,
      grant_type: 'authorization_code',
      redirect_uri: 'https://client.example/callback',
    }),
    {
      Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, env.ZEROAUTH_CLIENT_SECRET),
    },
  );

  assert.equal(tokenResponse.status, 200);
  const payload = (await tokenResponse.json()) as Record<string, string>;
  const idToken = decodeJwt(payload.id_token!);
  assert.equal(idToken.email, 'user@example.com');
  assert.equal(idToken.email_verified, true);
});

test('password sign-in is bound to the browser that loaded the form', async () => {
  const env = await createPasswordEnv();
  const { requestId, browserCookie } = await startLogin(env);
  assert.ok(browserCookie);

  const withoutCookie = await submitPassword(env, requestId, TEST_PASSWORD);
  assert.equal(withoutCookie.status, 400);
  assert.match(await withoutCookie.text(), /not started in this browser/);

  const foreignCookie = await submitPassword(env, requestId, TEST_PASSWORD, {
    browserCookie: `${BROWSER_COOKIE}=someone-elses-browser`,
  });
  assert.equal(foreignCookie.status, 400);

  const legit = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie });
  assert.equal(legit.status, 302);
});

test('password sign-in request identifiers are single use', async () => {
  const env = await createPasswordEnv();
  const { requestId, browserCookie } = await startLogin(env);

  const first = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie });
  assert.equal(first.status, 302);

  const second = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie });
  assert.equal(second.status, 400);
  assert.equal(second.headers.get('location'), null);
  assert.match(await second.text(), /expired or was already completed/);
});

test('password sign-in rejects an unknown request identifier', async () => {
  const env = await createPasswordEnv();

  const response = await submitPassword(env, 'not-a-real-request-id', TEST_PASSWORD);

  assert.equal(response.status, 400);
  assert.match(await response.text(), /expired or was already completed/);
});

test('password mode locks out repeated failures, including the correct password', async () => {
  const env = await createPasswordEnv();
  const { requestId, browserCookie } = await startLogin(env);

  for (let attempt = 0; attempt < DEFAULT_MAX_LOGIN_ATTEMPTS; attempt += 1) {
    const failed = await submitPassword(env, requestId, `wrong-${attempt}`, { browserCookie });
    assert.equal(failed.status, 401);
  }

  const locked = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie });
  assert.equal(locked.status, 429);
  assert.equal(locked.headers.get('retry-after'), '600');
  assert.match(await locked.text(), /Too many attempts/);
});

test('password mode accepts a sha256: digest in ZEROAUTH_PASSWORD', async () => {
  const digest = await sha256Hex(TEST_PASSWORD);
  const env = await createPasswordEnv({ ZEROAUTH_PASSWORD: `sha256:${digest}` });
  const { requestId, browserCookie } = await startLogin(env);

  const response = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie });

  assert.equal(response.status, 302);
  assert.ok(parseLocation(response.headers.get('location')!).searchParams.get('code'));
});

test('password mode takes precedence over ZEROAUTH_ALLOW_ANY_LOGIN_HINT', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_ALLOW_ANY_LOGIN_HINT: 'true' });

  const response = await authorize(env, loginQuery(env));

  assert.equal(response.status, 200);
  assert.equal(response.headers.get('location'), null);
  assert.ok(extractRequestId(await response.text()));
});

test('password mode is disabled when ZEROAUTH_PASSWORD is unset', async () => {
  const env = await createTestEnv({ ZEROAUTH_ALLOW_ANY_LOGIN_HINT: undefined });

  const response = await authorize(env, loginQuery(env));

  assert.equal(response.status, 400);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.error, 'invalid_request');
  assert.match(String(payload.error_description), /ZEROAUTH_PASSWORD/);
});

test('authorize rejects unauthenticated POST attempts when no password is configured', async () => {
  const env = await createTestEnv();
  const response = await submitPassword(env, 'anything', 'anything');

  assert.equal(response.status, 400);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.error, 'invalid_request');
});

test('a remembered account signs in with one click without login_hint', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_SESSION_TTL_SECONDS: '3600' });
  const { requestId, browserCookie } = await startLogin(env);

  const failed = await submitPassword(env, requestId, 'wrong password', { browserCookie });
  assert.equal(failed.status, 401);
  assert.equal(findCookie(failed, SESSION_COOKIE), null);

  const success = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie });
  assert.equal(success.status, 302);
  const sessionCookie = findCookie(success, SESSION_COOKIE);
  assert.ok(sessionCookie);
  const header = setCookieHeaders(success).find((cookie) => cookie.startsWith(`${SESSION_COOKIE}=`));
  assert.ok(header);
  assert.match(header, /; Path=\/; Max-Age=\d+; HttpOnly; SameSite=Lax; Secure$/);
  assert.doesNotMatch(header, /user@example\.com|Domain=/);

  const verifier = 'sigmo-test-verifier-with-sufficient-length-12345678';
  const picker = await startLogin(env, {
    overrides: {
      code_challenge: await sha256Base64Url(verifier),
      code_challenge_method: 'S256',
      login_hint: '',
      nonce: 'sigmo-nonce',
      scope: 'openid',
      state: 'sigmo-state',
    },
    sessionCookie,
  });
  assert.equal(picker.response.status, 200);
  assert.equal(picker.response.headers.get('cache-control'), 'no-store');
  assert.equal(picker.response.headers.get('location'), null);
  assert.match(picker.html, /<h1>Choose an account<\/h1>/);
  assert.match(picker.html, /<span class="email">user@example\.com<\/span>/);
  assert.deepEqual(accountOptions(picker.html), ['user@example.com']);
  assert.match(picker.html, /Use another account/);
  assert.doesNotMatch(picker.html, /name="password"/);
  assert.match(picker.html, /id="login-status"[^>]*role="status"/);
  assert.match(picker.html, /Signing in… Please wait\./);
  const scriptNonce = picker.html.match(/<script nonce="([^"]+)">/)?.[1];
  assert.ok(scriptNonce);
  assert.ok(picker.response.headers.get('content-security-policy')?.includes(`script-src 'nonce-${scriptNonce}'`));

  const fields = { remembered_email: 'user@example.com' };
  const cookies = { browserCookie: picker.browserCookie, sessionCookie };
  const selected = await submitLogin(env, picker.requestId, fields, cookies);
  assert.equal(selected.status, 302);
  const renewedCookie = findCookie(selected, SESSION_COOKIE);
  assert.ok(renewedCookie, 'clicking renews the remembered sign-in');
  assert.notEqual(renewedCookie, sessionCookie);
  const location = parseLocation(selected.headers.get('location')!);
  assert.equal(location.origin + location.pathname, 'https://client.example/callback');
  assert.equal(location.searchParams.get('state'), 'sigmo-state');
  const code = location.searchParams.get('code');
  assert.ok(code);

  const tokens = await tokenRequest(env, new URLSearchParams({
    code,
    code_verifier: verifier,
    grant_type: 'authorization_code',
    redirect_uri: 'https://client.example/callback',
  }), { Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, env.ZEROAUTH_CLIENT_SECRET) });
  assert.equal(tokens.status, 200);
  const claims = decodeJwt((await tokens.json() as { id_token: string }).id_token);
  assert.equal(claims.email, 'user@example.com');
  assert.equal(claims.nonce, 'sigmo-nonce');

  const replay = await submitLogin(env, picker.requestId, fields, cookies);
  assert.equal(replay.status, 400);
  assert.equal(replay.headers.get('location'), null);
});

test('the alternate sign-in remembers a new account and keeps only the latest three, without duplicates', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_SESSION_TTL_SECONDS: '3600' });
  let sessionCookie = await rememberEmail(env, 'one@example.com');
  for (const email of ['two@example.com', 'three@example.com', 'four@example.com']) {
    sessionCookie = await rememberEmail(env, email, sessionCookie);
  }

  const latest = await startLogin(env, { overrides: { login_hint: '' }, sessionCookie });
  assert.deepEqual(accountOptions(latest.html), ['four@example.com', 'three@example.com', 'two@example.com']);
  assert.ok(latest.html.indexOf('Use another account') > latest.html.indexOf('two@example.com'));

  sessionCookie = await rememberEmail(env, 'TWO@EXAMPLE.COM', sessionCookie);
  const reordered = await startLogin(env, { overrides: { login_hint: '' }, sessionCookie });
  assert.deepEqual(accountOptions(reordered.html), ['two@example.com', 'four@example.com', 'three@example.com']);
});

test('a different allowed relying party renews only the chosen account for seven more days', async () => {
  const ttl = 7 * 24 * 3600;
  const firstCallback = 'https://client.example/callback';
  const otherCallback = 'https://another-app.example/oidc/callback';
  const env = await createPasswordEnv({
    ZEROAUTH_ALLOWED_REDIRECT_URIS: `${firstCallback},${otherCallback}`,
    ZEROAUTH_SESSION_TTL_SECONDS: String(ttl),
  });
  const config = await readConfig(env);
  const cookieUrl = 'https://zeroauth.example/authorize';
  const oldAuthTime = Math.floor(Date.now() / 1000) - ttl + 3600;
  const recentAuthTime = oldAuthTime + 60;
  const first = await createRememberedAccountCookie(new Request(cookieUrl), config, {
    authTime: oldAuthTime, email: 'first@example.com',
  }, oldAuthTime * 1000);
  assert.ok(first);
  const twoAccounts = await createRememberedAccountCookie(new Request(cookieUrl, {
    headers: { Cookie: first.split(';')[0]! },
  }), config, { authTime: recentAuthTime, email: 'second@example.com' }, recentAuthTime * 1000);
  assert.ok(twoAccounts);
  const sessionCookie = twoAccounts.split(';')[0]!;
  const picker = await startLogin(env, {
    overrides: { login_hint: '', redirect_uri: otherCallback, state: 'other-app-state' },
    sessionCookie,
  });
  assert.deepEqual(accountOptions(picker.html), ['second@example.com', 'first@example.com']);
  assert.equal(findCookie(picker.response, SESSION_COOKIE), null, 'opening the picker does not renew anything');

  const selectedAt = Math.floor(Date.now() / 1000);
  const selected = await submitLogin(env, picker.requestId, { remembered_email: 'first@example.com' }, {
    browserCookie: picker.browserCookie, sessionCookie,
  });
  assert.equal(selected.status, 302);
  const location = parseLocation(selected.headers.get('location')!);
  assert.equal(location.origin + location.pathname, otherCallback);
  assert.equal(location.searchParams.get('state'), 'other-app-state');
  assert.ok(location.searchParams.get('code'));
  const renewedHeader = setCookieHeaders(selected).find((cookie) => cookie.startsWith(`${SESSION_COOKIE}=`));
  assert.match(renewedHeader ?? '', /; Max-Age=604800;/);
  const renewed = findCookie(selected, SESSION_COOKIE);
  assert.ok(renewed);

  const renewedRequest = new Request(cookieUrl, { headers: { Cookie: renewed } });
  const [chosen, untouched] = await readRememberedAccounts(renewedRequest, config);
  assert.equal(chosen?.email, 'first@example.com', 'the most recently used account moves to the top');
  assert.equal(chosen.authTime, oldAuthTime);
  assert.ok(chosen.lastSignInAt !== undefined && chosen.lastSignInAt >= selectedAt);
  assert.equal(chosen.expiresAt, chosen.lastSignInAt + ttl);
  assert.equal(untouched?.email, 'second@example.com');
  assert.equal(untouched.expiresAt, recentAuthTime + ttl);

  const afterOriginalExpiry = (recentAuthTime + ttl) * 1000;
  const oldRequest = new Request(cookieUrl, { headers: { Cookie: sessionCookie } });
  assert.deepEqual(await readRememberedAccounts(oldRequest, config, afterOriginalExpiry), []);
  const active = await readRememberedAccounts(renewedRequest, config, afterOriginalExpiry);
  assert.deepEqual(active.map((account) => account.email), ['first@example.com']);
  assert.deepEqual(await readRememberedAccounts(renewedRequest, config, chosen.expiresAt * 1000), []);
});

test('login_hint limits the picker and selection to the requested email', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_SESSION_TTL_SECONDS: '3600' });
  const firstCookie = await rememberEmail(env, 'one@example.com');
  const sessionCookie = await rememberEmail(env, 'two@example.com', firstCookie);
  const matching = await startLogin(env, { overrides: { login_hint: 'ONE@example.com' }, sessionCookie });
  assert.deepEqual(accountOptions(matching.html), ['one@example.com']);
  assert.match(matching.html, /Sign in with a password/);

  const rejected = await submitLogin(env, matching.requestId, { remembered_email: 'two@example.com' }, {
    browserCookie: matching.browserCookie,
    sessionCookie,
  });
  assert.equal(rejected.status, 401);
  assert.equal(rejected.headers.get('location'), null);
  const fallback = await rejected.text();
  assert.match(fallback, /one@example\.com/);
  assert.doesNotMatch(fallback, /name="email"|two@example\.com/);

  const unmatched = await startLogin(env, { overrides: { login_hint: 'new@example.com' }, sessionCookie });
  assert.deepEqual(accountOptions(unmatched.html), []);
  assert.match(unmatched.html, /name="password"/);
});

test('a remembered selection requires both the matching browser and an intact session cookie', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_SESSION_TTL_SECONDS: '3600' });
  const sessionCookie = await rememberEmail(env, 'user@example.com');
  const { browserCookie, requestId } = await startLogin(env, { sessionCookie });
  const fields = { remembered_email: 'user@example.com' };

  const foreignBrowser = await submitLogin(env, requestId, fields, { sessionCookie });
  assert.equal(foreignBrowser.status, 400);
  assert.equal(foreignBrowser.headers.get('location'), null);

  const missingSession = await submitLogin(env, requestId, fields, { browserCookie });
  assert.equal(missingSession.status, 401);
  assert.match(await missingSession.text(), /no longer available/);

  const tampered = sessionCookie.replace(/\.([A-Za-z0-9_-]+)$/, (_, tag: string) =>
    `.${tag[0] === 'A' ? 'B' : 'A'}${tag.slice(1)}`,
  );
  assert.notEqual(tampered, sessionCookie);
  const invalid = await submitLogin(env, requestId, fields, { browserCookie, sessionCookie: tampered });
  assert.equal(invalid.status, 401);
  assert.equal(invalid.headers.get('location'), null);
});

test('no session cookie is issued when sessions are disabled', async () => {
  const env = await createPasswordEnv();
  const { requestId, browserCookie } = await startLogin(env);

  const success = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie });
  assert.equal(success.status, 302);
  assert.equal(findCookie(success, SESSION_COOKIE), null);

  const next = await authorize(env, loginQuery(env));
  assert.equal(next.status, 200, 'the password page should be shown again');
});

test('a legacy cookie without an authenticated email never grants a remembered login', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_SESSION_TTL_SECONDS: '3600' });
  const legacy = `${SESSION_COOKIE}=v1.9999999999.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`;

  const { html, response } = await startLogin(env, { sessionCookie: legacy });

  assert.equal(response.status, 200);
  assert.equal(response.headers.get('location'), null);
  assert.match(html, /name="password"/);
});

test('accounts expire individually, and clicking one preserves its original auth_time', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_SESSION_TTL_SECONDS: '3600' });
  const config = await readConfig(env);
  const now = Date.now();
  const oldAt = now - 3700_000;
  const recentAt = now - 200_000;
  const cookieUrl = 'https://zeroauth.example/authorize';
  const old = await createRememberedAccountCookie(new Request(cookieUrl), config, {
    authTime: Math.floor(oldAt / 1000), email: 'old@example.com',
  }, oldAt);
  assert.ok(old);
  const recentTime = Math.floor(recentAt / 1000);
  const recent = await createRememberedAccountCookie(new Request(cookieUrl, {
    headers: { Cookie: old.split(';')[0]! },
  }), config, { authTime: recentTime, email: 'recent@example.com' }, recentAt);
  assert.ok(recent);
  const sessionCookie = recent.split(';')[0]!;
  const picker = await startLogin(env, { overrides: { login_hint: '' }, sessionCookie });
  assert.deepEqual(accountOptions(picker.html), ['recent@example.com']);

  const selected = await submitLogin(env, picker.requestId, { remembered_email: 'recent@example.com' }, {
    browserCookie: picker.browserCookie, sessionCookie,
  });
  assert.equal(selected.status, 302);
  const renewedCookie = findCookie(selected, SESSION_COOKIE);
  assert.ok(renewedCookie);
  const code = parseLocation(selected.headers.get('location')!).searchParams.get('code');
  assert.ok(code);
  const tokens = await tokenRequest(env, new URLSearchParams({
    code, grant_type: 'authorization_code', redirect_uri: 'https://client.example/callback',
  }), { Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, env.ZEROAUTH_CLIENT_SECRET) });
  assert.equal(tokens.status, 200);
  const claims = decodeJwt((await tokens.json() as { id_token: string }).id_token);
  assert.equal(claims.auth_time, recentTime);

  const stale = await startLogin(env, {
    overrides: { login_hint: '', max_age: '10' }, sessionCookie: renewedCookie,
  });
  assert.deepEqual(accountOptions(stale.html), []);
  assert.match(stale.html, /name="password"/);
});

test('rotating the password or disabling remembered sessions makes a saved cookie unusable', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_SESSION_TTL_SECONDS: '3600' });
  const sessionCookie = await rememberEmail(env, 'user@example.com');
  for (const newConfig of [{ ZEROAUTH_PASSWORD: 'a different test password' }, { ZEROAUTH_SESSION_TTL_SECONDS: '0' }]) {
    const { html } = await startLogin({ ...env, ...newConfig }, { sessionCookie });
    assert.deepEqual(accountOptions(html), []);
    assert.match(html, /name="password"/);
  }
});

test('OIDC requests for fresh authentication cannot use the account picker', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_SESSION_TTL_SECONDS: '3600' });
  const sessionCookie = await rememberEmail(env, 'user@example.com');
  const overrides: Record<string, string>[] = [{ prompt: 'login select_account' }, { max_age: '0' }];
  for (const params of overrides) {
    const { browserCookie, html, requestId } = await startLogin(env, { overrides: params, sessionCookie });
    assert.deepEqual(accountOptions(html), []);
    assert.match(html, /name="password"/);

    const rejected = await submitLogin(env, requestId, { remembered_email: 'user@example.com' }, {
      browserCookie, sessionCookie,
    });
    assert.equal(rejected.status, 401);
    assert.equal(rejected.headers.get('location'), null);
  }
});

test('prompt=none does not show an account picker or issue a code without interaction', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_SESSION_TTL_SECONDS: '3600' });
  const sessionCookie = await rememberEmail(env, 'user@example.com');
  const query = loginQuery(env, { login_hint: '', prompt: 'none' });
  const response = await authorize(env, query, { Cookie: sessionCookie });
  const anonymous = await authorize(env, query);
  assert.equal(response.status, 302);
  const location = parseLocation(response.headers.get('location')!);
  assert.equal(location.searchParams.get('error'), 'interaction_required');
  assert.equal(location.searchParams.get('state'), 'state-1');
  assert.equal(location.searchParams.get('code'), null);
  assert.equal(anonymous.headers.get('location'), response.headers.get('location'));
});

test('authorize requests are rate limited per client IP', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_MAX_AUTHORIZE_REQUESTS: '2' });
  const headers = { 'CF-Connecting-IP': '198.51.100.5' };

  const first = await authorize(env, loginQuery(env), headers);
  const second = await authorize(env, loginQuery(env), headers);
  const third = await authorize(env, loginQuery(env), headers);

  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  assert.equal(third.status, 429);
  assert.ok(third.headers.get('retry-after'));
  assert.match(await third.text(), /Too many authorization requests/);

  const otherClient = await authorize(env, loginQuery(env), {
    'CF-Connecting-IP': '198.51.100.6',
  });
  assert.equal(otherClient.status, 200);
});

test('an invalid issuer surfaces a JSON configuration error instead of throwing', async () => {
  const env = await createTestEnv({ ZEROAUTH_ISSUER: 'http://insecure.example' });

  const response = await handleRequest(new Request('https://zeroauth.example/jwks.json'), env);

  assert.equal(response.status, 500);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.error, 'server_error');
  assert.match(String(payload.error_description), /must use https/);
});

test('failed-login tracking keeps the original lockout window', () => {
  const start = 1_700_000_000_000;
  const first = nextLoginAttemptState(null, start);
  assert.equal(first.count, 1);
  assert.equal(first.expiresAt, start + LOGIN_ATTEMPT_WINDOW_SECONDS * 1000);

  const second = nextLoginAttemptState(first, start + 60_000);
  assert.equal(second.count, 2);
  assert.equal(second.expiresAt, first.expiresAt, 'repeated failures must not extend the window');

  const afterExpiry = nextLoginAttemptState(second, first.expiresAt + 1);
  assert.equal(afterExpiry.count, 1);
  assert.equal(afterExpiry.expiresAt, first.expiresAt + 1 + LOGIN_ATTEMPT_WINDOW_SECONDS * 1000);
});

test('ZEROAUTH_MAX_LOGIN_ATTEMPTS=0 disables the lockout', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_MAX_LOGIN_ATTEMPTS: '0' });
  const { requestId, browserCookie } = await startLogin(env);

  for (let attempt = 0; attempt < DEFAULT_MAX_LOGIN_ATTEMPTS + 2; attempt += 1) {
    const failed = await submitPassword(env, requestId, `wrong-${attempt}`, { browserCookie });
    assert.equal(failed.status, 401);
  }

  const success = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie });
  assert.equal(success.status, 302);
});

test('password values with surrounding whitespace must match exactly', async () => {
  const env = await createPasswordEnv({ ZEROAUTH_PASSWORD: '  spaced password  ' });
  const { requestId, browserCookie } = await startLogin(env);

  const trimmed = await submitPassword(env, requestId, 'spaced password', { browserCookie });
  assert.equal(trimmed.status, 401);

  const exact = await submitPassword(env, requestId, '  spaced password  ', { browserCookie });
  assert.equal(exact.status, 302);
});

test('an oversized password is rejected without hashing it', async () => {
  const env = await createPasswordEnv();
  const { requestId, browserCookie } = await startLogin(env);

  const response = await submitPassword(env, requestId, 'a'.repeat(10_000), { browserCookie });

  assert.equal(response.status, 401);
  assert.match(await response.text(), /Incorrect password/);
});

test('password mode asks for an email when login_hint is absent', async () => {
  const env = await createPasswordEnv();
  const response = await authorize(env, loginQuery(env, { login_hint: '' }));
  const html = await response.text();

  assert.equal(response.status, 200);
  assert.match(html, /name="email"/);
  assert.doesNotMatch(html, /name="email"[^>]*value="/);

  const requestId = extractRequestId(html);
  const browserCookie = findCookie(response, BROWSER_COOKIE);
  assert.ok(browserCookie);

  const done = await submitPassword(env, requestId, TEST_PASSWORD, {
    browserCookie,
    email: 'Typed.User@Example.com',
  });
  assert.equal(done.status, 302);

  const code = parseLocation(done.headers.get('location')!).searchParams.get('code');
  assert.ok(code);

  const tokenResponse = await tokenRequest(
    env,
    new URLSearchParams({
      code,
      grant_type: 'authorization_code',
      redirect_uri: 'https://client.example/callback',
    }),
    {
      Authorization: basicAuthHeader(env.ZEROAUTH_CLIENT_ID, env.ZEROAUTH_CLIENT_SECRET),
    },
  );

  assert.equal(tokenResponse.status, 200);
  const payload = (await tokenResponse.json()) as Record<string, string>;
  assert.equal(decodeJwt(payload.id_token!).email, 'typed.user@example.com');
});

test('an invalid submitted email is rejected without consuming the request', async () => {
  const env = await createPasswordEnv();
  const response = await authorize(env, loginQuery(env, { login_hint: '' }));
  const requestId = extractRequestId(await response.text());
  const browserCookie = findCookie(response, BROWSER_COOKIE)!;

  const invalid = await submitPassword(env, requestId, TEST_PASSWORD, {
    browserCookie,
    email: 'not-an-email',
  });
  assert.equal(invalid.status, 400);
  assert.match(await invalid.text(), /valid email address/);

  const missing = await submitPassword(env, requestId, TEST_PASSWORD, { browserCookie });
  assert.equal(missing.status, 400);

  const valid = await submitPassword(env, requestId, TEST_PASSWORD, {
    browserCookie,
    email: 'user@example.com',
  });
  assert.equal(valid.status, 302);
});

test('an unsupported signing algorithm is rejected with a configuration error', async () => {
  const env = await createTestEnv({
    ZEROAUTH_PRIVATE_JWK: JSON.stringify({ alg: 'HS256', e: 'AQAB', kty: 'RSA', n: 'abc' }),
  });

  const response = await handleRequest(new Request('https://zeroauth.example/jwks.json'), env);

  assert.equal(response.status, 500);
  const payload = (await response.json()) as Record<string, unknown>;
  assert.equal(payload.error, 'server_error');
  assert.match(String(payload.error_description), /Unsupported signing algorithm/);
});

test('an EC signing key is accepted and advertised', async () => {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const privateJwk = await exportJWK(privateKey);
  privateJwk.alg = 'ES256';
  privateJwk.use = 'sig';

  const env = await createTestEnv({ ZEROAUTH_PRIVATE_JWK: JSON.stringify(privateJwk) });

  const response = await handleRequest(new Request('https://zeroauth.example/jwks.json'), env);

  assert.equal(response.status, 200);
  const payload = (await response.json()) as { keys: Array<Record<string, unknown>> };
  assert.equal(payload.keys[0]?.alg, 'ES256');
  assert.equal(payload.keys[0]?.kty, 'EC');
  assert.equal(payload.keys[0]?.kid, env.ZEROAUTH_KID);
});

const sampleRecord = {
  authTime: 0,
  browserId: 'browser-browser-browser',
  clientId: 'test-client-id',
  email: 'user@example.com',
  redirectUri: 'https://client.example/callback',
  scope: 'openid',
};

test('an authorization code can be consumed only once', async () => {
  const store = new AuthState(new MemoryStorage());
  await store.putCode('single-use-code', sampleRecord, 60);

  assert.ok(await store.consumeCode('single-use-code'));
  assert.equal(await store.consumeCode('single-use-code'), null);
});

test('a pending login can be claimed only once', async () => {
  const store = new AuthState(new MemoryStorage());
  const id = await store.putPendingLogin(sampleRecord, 600);

  assert.ok(await store.claimPendingLogin(id));
  assert.equal(await store.claimPendingLogin(id), null);
});

test('expired entries are removed by the sweep', async () => {
  const store = new AuthState(new MemoryStorage());
  await store.putCode('expired-code', sampleRecord, 0);
  await store.putCode('live-code', sampleRecord, 60);

  assert.deepEqual(await store.sweepExpired(), { removed: 1, more: false });
  assert.equal(await store.consumeCode('expired-code'), null);
  assert.ok(await store.consumeCode('live-code'));
});

test('readiness requires an importable private signing key and hides errors', async () => {
  const env = await createTestEnv();
  const check = async (overrides: Partial<Env>, ok: boolean) => {
    const response = await handleRequest(new Request('https://zeroauth.example/healthz'), {
      ...env, ...overrides,
    });
    assert.equal(response.status, ok ? 200 : 503);
    assert.match(response.headers.get('cache-control') ?? '', /no-store/);
    assert.deepEqual(await response.json(), { ok, service: 'zeroauth' });
  };
  await check({}, true);
  await check({ ZEROAUTH_ISSUER: 'http://insecure.example' }, false);
  await check({ ZEROAUTH_PRIVATE_JWK: '{' }, false);
  const { publicKey } = await generateKeyPair('ES256', { extractable: true });
  const jwk = await exportJWK(publicKey);
  await check({ ZEROAUTH_PRIVATE_JWK: JSON.stringify(jwk) }, false);
  await check({ ZEROAUTH_PRIVATE_JWK: JSON.stringify({ ...jwk, d: 'bad' }) }, false);
});

test('unrelated requests never start a rejected signing import', async () => {
  const env = await createTestEnv({ ZEROAUTH_PRIVATE_JWK: '{"kty":"unknown"}' });
  const response = await handleRequest(new Request('https://zeroauth.example/missing'), env);
  assert.equal(response.status, 404);
  await new Promise<void>((resolve) => setImmediate(resolve));
});

test('sweep resumes after eviction and a deleted cursor key without skipping live rows', async () => {
  const storage = new MemoryStorage();
  const store = new AuthState(storage);
  for (let i = 0; i < 205; i++) {
    await store.putCode(String(i).padStart(3, '0'), sampleRecord, i < 100 ? 60 : 0);
  }
  assert.deepEqual(await store.sweepExpired(), { removed: 0, more: true });
  assert.deepEqual(await new AuthState(storage).sweepExpired(), { removed: 100, more: true });
  await store.putCode('000-early', sampleRecord, 0);
  assert.deepEqual(await new AuthState(storage).sweepExpired(), { removed: 5, more: false });
  assert.deepEqual(await store.sweepExpired(), { removed: 1, more: true });
  assert.deepEqual(await store.sweepExpired(), { removed: 0, more: false });
  assert.equal((await storage.list()).size, 100);
  assert.ok(await store.consumeCode('099'));
});
