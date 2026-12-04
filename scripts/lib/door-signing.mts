// THE GATES SIGN LIKE THE REAL CLIENT — strict RFC 9421 at the federation door (2026-12-04, audit B9).
//
// Every signed route at the door (knock, /a2a, present, pay-ticket, settled) needs a signature by a client key the calling
// account bound (`ClientKeyBindingV1`, spec 442 §3). A gate's accounts are EOAs (a test agent, a pairwise account, a stranger),
// so each gets an ephemeral P-256 key and a one-hour binding it signs itself, made once per run — the door allows an EOA-class
// binding at most a day. The signing is `@ap-federation/personal-agent-client`'s, the same code a person's agent uses.
import type { LocalAccount } from 'viem';
import { bindClientKey, ephemeralEs256Key, signHttpRequest, CLIENT_KEY_BINDING_HEADER } from '../../packages/personal-agent-client/src/http-signature.ts';

type Key = Awaited<ReturnType<typeof ephemeralEs256Key>>;
const bound = new Map<string, Promise<{ key: Key; header: string }>>();

/** The account's client key and binding header for `chainId`, made once per run. */
export function clientKeyFor(account: LocalAccount, chainId: number, clientId: string): Promise<{ key: Key; header: string }> {
  const id = `${chainId}:${account.address.toLowerCase()}`;
  let b = bound.get(id);
  if (!b) {
    b = (async () => {
      const key = await ephemeralEs256Key();
      const { header } = await bindClientKey({ chainId, account: account.address, key, signDigest: (hash) => account.sign!({ hash }), clientId, ttlSeconds: 3600 });
      return { key, header };
    })();
    bound.set(id, b);
  }
  return b;
}

export interface DoorFetchOptions { method?: string; headers?: Record<string, string>; body?: string; sign?: false | Parameters<typeof signHttpRequest>[2] }

/** `fetch` at the door as `account` on `chainId`: the binding header added, the whole request signed (unless `sign: false`). */
export async function doorFetch(account: LocalAccount, chainId: number, url: string, o: DoorFetchOptions = {}): Promise<Response> {
  const method = o.method ?? 'POST'; const body = o.body ?? '';
  const { key, header } = await clientKeyFor(account, chainId, `https://${new URL(url).host}`);
  const headers: Record<string, string> = { ...(o.headers ?? {}), [CLIENT_KEY_BINDING_HEADER]: header };
  const sig = o.sign === false ? {} : await signHttpRequest({ method, url, headers, body }, key, o.sign || {});
  return fetch(url, { method, headers: { ...headers, ...sig }, ...(method === 'GET' || method === 'HEAD' ? {} : { body }) });
}
