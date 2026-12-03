import { AUTHORIZE_RATE_WINDOW_SECONDS, PENDING_LOGIN_TTL_SECONDS } from '../attempts.ts';
import { createAuthorizationCode } from '../code-store.ts';
import { clearCookie, hostCookieName, isSecureRequest, readCookie, serializeCookie } from '../cookies.ts';
import { OAuthError } from '../errors.ts';
import {
  LOGIN_ATTEMPT_WINDOW_SECONDS,
  clearFailedLogins,
  clientKeyForRequest,
  isLoginLockedOut,
  recordFailedLogin,
} from '../login-attempts.ts';
import { verifyPassword } from '../password.ts';
import { claimPendingLogin, getPendingLogin, savePendingLogin } from '../pending-store.ts';
import {
  BROWSER_COOKIE_NAME,
  BROWSER_COOKIE_TTL_SECONDS,
  canRememberAccounts,
  createRememberedAccountCookie,
  isValidBrowserId,
  readRememberedAccounts,
  type RememberedAccount,
} from '../session.ts';
import type { ZeroAuthStore } from '../store-types.ts';
import type {
  AuthorizationCodeRecord,
  AuthorizationRequestRecord,
  Env,
  PendingLoginRecord,
  RuntimeConfig,
} from '../types.ts';
import {
  appendQueryParameters,
  includesOpenIdScope,
  isValidEmail,
  noStoreHeaders,
  normalizeEmail,
  normalizeScope,
  randomToken,
} from '../utils.ts';
import { renderAccountPicker, renderLoginPage, renderNoticePage } from '../views/login.ts';

function redirectError(
  redirectUri: string,
  state: string | undefined,
  error: string,
  description: string,
): never {
  throw new OAuthError({
    description,
    error,
    redirectUri,
    state,
    status: 302,
  });
}

function invalidRequestError(description: string): OAuthError {
  return new OAuthError({
    description,
    error: 'invalid_request',
    status: 400,
  });
}

interface ParsedAuthorization {
  record: AuthorizationRequestRecord;
  prompts: string[];
  maxAgeSeconds?: number;
}

function parseAuthorizationRequest(
  request: Request,
  config: RuntimeConfig,
): ParsedAuthorization {
  const url = new URL(request.url);
  const clientId = url.searchParams.get('client_id');
  const redirectUri = url.searchParams.get('redirect_uri');
  const responseType = url.searchParams.get('response_type');
  const scope = url.searchParams.get('scope');
  const state = url.searchParams.get('state') ?? undefined;
  const nonce = url.searchParams.get('nonce') ?? undefined;
  const loginHint = url.searchParams.get('login_hint');
  const codeChallenge = url.searchParams.get('code_challenge') ?? undefined;
  const codeChallengeMethod = url.searchParams.get('code_challenge_method') ?? undefined;

  if (clientId !== config.clientId) {
    throw invalidRequestError('Unknown client_id');
  }

  if (!redirectUri || !config.allowedRedirectUris.has(redirectUri)) {
    throw invalidRequestError('redirect_uri is not allowed');
  }

  if (responseType !== 'code') {
    redirectError(redirectUri, state, 'unsupported_response_type', 'Only response_type=code is supported');
  }

  if (!scope || !includesOpenIdScope(scope)) {
    redirectError(redirectUri, state, 'invalid_scope', 'scope must include openid');
  }

  const prompts = (url.searchParams.get('prompt') ?? '').trim().split(/\s+/).filter(Boolean);
  if (prompts.includes('none') && prompts.length > 1) {
    redirectError(redirectUri, state, 'invalid_request', 'prompt=none cannot be combined with other values');
  }

  const maxAge = url.searchParams.get('max_age');
  let maxAgeSeconds: number | undefined;
  if (maxAge !== null) {
    maxAgeSeconds = Number(maxAge);
    if (!/^\d+$/.test(maxAge) || !Number.isSafeInteger(maxAgeSeconds)) {
      redirectError(redirectUri, state, 'invalid_request', 'max_age must be a non-negative integer');
    }
  }

  const email = loginHint ? normalizeEmail(loginHint) : undefined;

  if (email !== undefined && !isValidEmail(email)) {
    redirectError(redirectUri, state, 'invalid_request', 'login_hint must be a valid email address');
  }

  let normalizedCodeChallengeMethod: 'plain' | 'S256' | undefined;
  if (codeChallenge) {
    normalizedCodeChallengeMethod =
      codeChallengeMethod === 'S256' || codeChallengeMethod === 'plain'
        ? codeChallengeMethod
        : codeChallengeMethod === undefined
          ? 'plain'
          : undefined;

    if (!normalizedCodeChallengeMethod) {
      redirectError(
        redirectUri,
        state,
        'invalid_request',
        'code_challenge_method must be plain or S256',
      );
    }
  } else if (codeChallengeMethod) {
    redirectError(
      redirectUri,
      state,
      'invalid_request',
      'code_challenge_method requires code_challenge',
    );
  }

  return {
    maxAgeSeconds,
    prompts,
    record: {
      authTime: Math.floor(Date.now() / 1000),
      clientId: config.clientId,
      codeChallenge,
      codeChallengeMethod: normalizedCodeChallengeMethod,
      email,
      nonce,
      redirectUri,
      scope: normalizeScope(scope),
      state,
    },
  };
}

function browserCookie(request: Request, browserId: string): string {
  return serializeCookie(hostCookieName(request, BROWSER_COOKIE_NAME), browserId, {
    httpOnly: true,
    maxAgeSeconds: BROWSER_COOKIE_TTL_SECONDS,
    sameSite: 'Lax',
    secure: isSecureRequest(request),
  });
}

function ensureBrowserId(request: Request): { browserId: string; needsCookie: boolean } {
  const existing = readCookie(request, hostCookieName(request, BROWSER_COOKIE_NAME));

  if (isValidBrowserId(existing)) {
    return { browserId: existing, needsCookie: false };
  }

  return { browserId: randomToken(16), needsCookie: true };
}

function isFreshEnough(account: RememberedAccount, maxAgeSeconds?: number): boolean {
  return maxAgeSeconds === undefined ||
    Math.floor(Date.now() / 1000) - account.authTime <= maxAgeSeconds;
}

async function issueCodeResponse(
  store: ZeroAuthStore,
  config: RuntimeConfig,
  record: AuthorizationCodeRecord,
  cookies: string[] = [],
): Promise<Response> {
  const code = await createAuthorizationCode(store, record, config.authCodeTtlSeconds);

  const headers = noStoreHeaders({
    Location: appendQueryParameters(record.redirectUri, { code, state: record.state }),
  });

  for (const cookie of cookies) {
    headers.append('Set-Cookie', cookie);
  }

  return new Response(null, { headers, status: 302 });
}

export async function handleAuthorize(
  request: Request,
  env: Env,
  config: RuntimeConfig,
  store: ZeroAuthStore,
): Promise<Response> {
  const clientKey = clientKeyForRequest(request);
  const rateLimit = await store.hitRateLimit(
    clientKey,
    config.maxAuthorizeRequests,
    AUTHORIZE_RATE_WINDOW_SECONDS,
  );

  if (!rateLimit.allowed) {
    return renderNoticePage({
      message: 'Too many authorization requests from this client. Wait a few minutes and try again.',
      retryAfterSeconds: rateLimit.retryAfterSeconds,
      status: 429,
      title: 'Too many requests',
    });
  }

  const { maxAgeSeconds, prompts, record } = parseAuthorizationRequest(request, config);

  if (config.passwordDigest) {
    if (prompts.includes('none')) {
      redirectError(
        record.redirectUri,
        record.state,
        'interaction_required',
        'Select an account or sign in to continue',
      );
    }

    const accounts = prompts.includes('login') || maxAgeSeconds === 0
      ? []
      : (await readRememberedAccounts(request, config)).filter((account) =>
        (!record.email || record.email === account.email) && isFreshEnough(account, maxAgeSeconds),
      );

    const { browserId, needsCookie } = ensureBrowserId(request);
    const setCookies = needsCookie ? [browserCookie(request, browserId)] : [];
    const emails = accounts.map((account) => account.email);
    const pending: PendingLoginRecord = {
      ...record,
      browserId,
      rememberedSelection: emails.length ? { emails, maxAgeSeconds } : undefined,
    };
    const requestId = await savePendingLogin(store, pending, PENDING_LOGIN_TTL_SECONDS);

    if (emails.length) {
      return renderAccountPicker({ emailIsLocked: Boolean(record.email), emails, requestId, setCookies });
    }

    return renderLoginPage({
      email: record.email,
      rememberAccounts: canRememberAccounts(request, config),
      requestId,
      setCookies,
    });
  }

  if (config.allowAnyLoginHint) {
    if (!record.email) {
      redirectError(
        record.redirectUri,
        record.state,
        'invalid_request',
        'login_hint is required in the unsafe allow-any mode',
      );
    }

    return issueCodeResponse(store, config, { ...record, email: record.email });
  }

  throw invalidRequestError(
    'ZeroAuth is disabled until ZEROAUTH_PASSWORD or ZEROAUTH_ALLOW_ANY_LOGIN_HINT=true is configured',
  );
}

function expiredLogin(): Response {
  return renderNoticePage({
    message: 'This sign-in request expired or was already completed. Start a new sign-in from the application.',
    status: 400,
    title: 'Sign-in expired',
  });
}

async function finishLogin(
  request: Request,
  config: RuntimeConfig,
  store: ZeroAuthStore,
  requestId: string,
  account: RememberedAccount,
): Promise<Response> {
  // A remembered selection and a password submission both claim the same one-use request.
  const claimed = await claimPendingLogin(store, requestId);
  if (!claimed) {
    return expiredLogin();
  }

  const cookies = [
    clearCookie(hostCookieName(request, BROWSER_COOKIE_NAME), { secure: isSecureRequest(request) }),
  ];
  const sessionCookie = await createRememberedAccountCookie(request, config, account);
  if (sessionCookie) {
    cookies.push(sessionCookie);
  }

  const { browserId, rememberedSelection, ...record } = claimed;
  return issueCodeResponse(store, config, { ...record, authTime: account.authTime, email: account.email }, cookies);
}

export async function handleAuthorizeSubmit(
  request: Request,
  env: Env,
  config: RuntimeConfig,
  store: ZeroAuthStore,
): Promise<Response> {
  if (!config.passwordDigest) {
    throw invalidRequestError('ZeroAuth is not configured for password sign-in');
  }

  const formData = new URLSearchParams(await request.text());
  const requestId = formData.get('request_id')?.trim() ?? '';
  const password = formData.get('password') ?? '';

  if (!requestId) {
    return renderNoticePage({
      message: 'This sign-in request is missing its identifier. Start a new sign-in from the application.',
      status: 400,
      title: 'Sign-in failed',
    });
  }

  const pending = await getPendingLogin(store, requestId);

  if (!pending) {
    return expiredLogin();
  }

  if (pending.clientId !== config.clientId || !config.allowedRedirectUris.has(pending.redirectUri)) {
    return renderNoticePage({
      message: 'This sign-in request is no longer allowed by the ZeroAuth configuration. Start a new sign-in from the application.',
      status: 400,
      title: 'Sign-in rejected',
    });
  }

  const browserId = readCookie(request, hostCookieName(request, BROWSER_COOKIE_NAME));

  if (!browserId || browserId !== pending.browserId) {
    return renderNoticePage({
      message: 'This sign-in request was not started in this browser. Start again from the application.',
      status: 400,
      title: 'Sign-in rejected',
    });
  }

  const loginPage = {
    email: pending.email,
    rememberAccounts: canRememberAccounts(request, config),
    requestId,
  };

  const rememberedEmail = formData.get('remembered_email');
  if (rememberedEmail !== null) {
    const selection = pending.rememberedSelection;
    const listed = selection?.emails.includes(rememberedEmail);
    if (selection && listed) {
      const accounts = await readRememberedAccounts(request, config);
      const account = accounts.find((entry) =>
        entry.email === rememberedEmail && isFreshEnough(entry, selection.maxAgeSeconds),
      );
      if (account) {
        // Renew the saved login without reporting a fresh password check to the relying party.
        return finishLogin(request, config, store, requestId, account);
      }
    }

    return renderLoginPage({
      ...loginPage,
      enteredEmail: listed && !pending.email ? rememberedEmail : undefined,
      error: 'This remembered sign-in is no longer available. Sign in with your password.',
    });
  }

  if (formData.get('use_password') === '1') {
    return renderLoginPage(loginPage);
  }

  const email = pending.email ?? normalizeEmail(formData.get('email') ?? '');

  if (!isValidEmail(email)) {
    return renderLoginPage({
      ...loginPage,
      error: 'Enter a valid email address to continue.',
      status: 400,
    });
  }

  const clientKey = clientKeyForRequest(request);

  if (await isLoginLockedOut(store, clientKey, config.maxLoginAttempts)) {
    return renderNoticePage({
      message: `Too many failed password attempts. Wait ${Math.ceil(
        LOGIN_ATTEMPT_WINDOW_SECONDS / 60,
      )} minutes and start a new sign-in from the application.`,
      retryAfterSeconds: LOGIN_ATTEMPT_WINDOW_SECONDS,
      status: 429,
      title: 'Too many attempts',
    });
  }

  if (!(await verifyPassword(password, config.passwordDigest))) {
    await recordFailedLogin(store, clientKey);
    console.warn(`zeroauth: failed password attempt from ${clientKey}`);

    return renderLoginPage({
      ...loginPage,
      enteredEmail: pending.email ? undefined : email,
      error: 'Incorrect password. Try again.',
    });
  }

  await clearFailedLogins(store, clientKey);

  return finishLogin(request, config, store, requestId, {
    authTime: Math.floor(Date.now() / 1000),
    email,
  });
}
