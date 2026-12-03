import { EncryptJWT, jwtDecrypt } from 'jose';

import { hostCookieName, isSecureRequest, readCookie, serializeCookie } from './cookies.ts';
import { ConfigurationError } from './errors.ts';
import type { RuntimeConfig } from './types.ts';
import { isValidEmail } from './utils.ts';

export const SESSION_COOKIE_NAME = 'zeroauth_session';
export const BROWSER_COOKIE_NAME = 'zeroauth_browser';
export const BROWSER_COOKIE_TTL_SECONDS = 3600;

const SESSION_TYPE = 'zeroauth-accounts+jwt';
const MAX_REMEMBERED_ACCOUNTS = 3;
const MAX_COOKIE_VALUE_LENGTH = 3800;
const BROWSER_ID_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const encoder = new TextEncoder();

export interface RememberedAccount {
  email: string;
  authTime: number;
}

interface SavedAccount extends RememberedAccount {
  expiresAt: number;
  lastSignInAt?: number;
}

async function sessionKey(config: RuntimeConfig): Promise<CryptoKey> {
  // The relying party knows the client secret, so derive from the Worker-only private
  // key as well. Rotating the password or keys invalidates previously saved logins.
  const privateKey = config.privateJwk.d;
  if (typeof privateKey !== 'string' || !privateKey) {
    throw new ConfigurationError('ZEROAUTH_PRIVATE_JWK must include private key material');
  }

  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(JSON.stringify([privateKey, config.clientSecret, config.passwordDigest])),
    'HKDF',
    false,
    ['deriveKey'],
  );

  return crypto.subtle.deriveKey(
    {
      hash: 'SHA-256',
      info: encoder.encode(SESSION_TYPE),
      name: 'HKDF',
      salt: encoder.encode(JSON.stringify([config.issuer, config.clientId, config.kid])),
    },
    baseKey,
    { length: 256, name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt'],
  );
}

function canRememberEmail(email: string): boolean {
  // Bound the JSON size so all three addresses fit in a single browser cookie.
  return email.length <= 254 && isValidEmail(email) &&
    encoder.encode(JSON.stringify(email)).byteLength <= 512;
}

function isActiveAccount(value: unknown, now: number, ttlSeconds: number): value is SavedAccount {
  if (typeof value !== 'object' || value === null) {
    return false;
  }

  // Earlier cookies measured expiry from the password check and lack lastSignInAt.
  const { authTime, email, expiresAt, lastSignInAt = authTime } = value as Partial<SavedAccount>;
  return typeof email === 'string' && canRememberEmail(email) &&
    typeof authTime === 'number' && Number.isSafeInteger(authTime) &&
    typeof lastSignInAt === 'number' && Number.isSafeInteger(lastSignInAt) &&
    authTime <= lastSignInAt && lastSignInAt <= now && now - lastSignInAt < ttlSeconds &&
    typeof expiresAt === 'number' && Number.isSafeInteger(expiresAt) && expiresAt > now;
}

export function canRememberAccounts(request: Request, config: RuntimeConfig): boolean {
  if (!config.passwordDigest || config.sessionTtlSeconds <= 0) {
    return false;
  }

  const { hostname, protocol } = new URL(request.url);
  return protocol === 'https:' ||
    (protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(hostname));
}

export async function readRememberedAccounts(
  request: Request,
  config: RuntimeConfig,
  nowMs = Date.now(),
): Promise<SavedAccount[]> {
  if (!canRememberAccounts(request, config)) {
    return [];
  }

  const value = readCookie(request, hostCookieName(request, SESSION_COOKIE_NAME));
  if (!value || value.length > MAX_COOKIE_VALUE_LENGTH) {
    return [];
  }

  try {
    const { payload } = await jwtDecrypt(value, await sessionKey(config), {
      contentEncryptionAlgorithms: ['A256GCM'],
      currentDate: new Date(nowMs),
      keyManagementAlgorithms: ['dir'],
      requiredClaims: ['exp'],
      typ: SESSION_TYPE,
    });

    const accounts: unknown = payload.accounts;
    if (!Array.isArray(accounts) || accounts.length > MAX_REMEMBERED_ACCOUNTS) {
      return [];
    }

    const now = Math.floor(nowMs / 1000);
    return accounts.filter((entry: unknown) => isActiveAccount(entry, now, config.sessionTtlSeconds));
  } catch {
    // Expired, tampered or legacy cookies don't grant a remembered login.
    return [];
  }
}

export async function createRememberedAccountCookie(
  request: Request,
  config: RuntimeConfig,
  account: RememberedAccount,
  nowMs = Date.now(),
): Promise<string | null> {
  const lastSignInAt = Math.floor(nowMs / 1000);
  const expiresAt = lastSignInAt + config.sessionTtlSeconds;
  const saved = { authTime: account.authTime, email: account.email, expiresAt, lastSignInAt };

  if (!canRememberAccounts(request, config) || !isActiveAccount(saved, lastSignInAt, config.sessionTtlSeconds)) {
    return null;
  }

  const previous = await readRememberedAccounts(request, config, nowMs);
  const accounts = [
    saved,
    ...previous.filter((entry) => entry.email !== account.email),
  ].slice(0, MAX_REMEMBERED_ACCOUNTS);

  const value = await new EncryptJWT({ accounts })
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM', typ: SESSION_TYPE })
    .setExpirationTime(expiresAt)
    .encrypt(await sessionKey(config));

  return serializeCookie(hostCookieName(request, SESSION_COOKIE_NAME), value, {
    maxAgeSeconds: config.sessionTtlSeconds,
    secure: isSecureRequest(request),
  });
}

export function isValidBrowserId(value: string | null): value is string {
  return value !== null && BROWSER_ID_PATTERN.test(value);
}
