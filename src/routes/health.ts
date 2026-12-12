import { readConfig } from '../config.ts';
import { buildSigningContext } from '../jwt.ts';
import type { Env } from '../types.ts';
import { jsonResponse, noStoreHeaders } from '../utils.ts';

export async function handleHealth(env: Env): Promise<Response> {
  let ok = false;
  try {
    await buildSigningContext(await readConfig(env));
    ok = true;
  } catch {
    // Public readiness must not disclose configuration or cryptographic errors.
  }
  return jsonResponse(
    { ok, service: 'zeroauth' },
    { headers: noStoreHeaders(), status: ok ? 200 : 503 },
  );
}
