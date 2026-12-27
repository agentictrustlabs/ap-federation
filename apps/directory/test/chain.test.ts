import { describe, expect, it } from 'vitest';
import { rootOwner } from '../src/chain';

const env = { NAMING_RPC: 'https://root.example/', NAMING_REGISTRY: '0x' + '1'.repeat(40), TOWN_ROOT_NODE: '0x' + 'a'.repeat(64), ESTATE_ROOT_NODE: '0x' + 'b'.repeat(64) };
const chain = (owner: string) => (async (_u: string, init: RequestInit) => {
  const { params } = JSON.parse(String(init.body));
  const data: string = params[0].data;
  // childNode(...) answers a node; owner(node) answers the owner word.
  const result = data.length > 10 + 64 ? '0x' + 'c'.repeat(64) : '0x' + owner.replace(/^0x/, '').padStart(64, '0');
  return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result }));
}) as unknown as typeof fetch;

describe("the root chain's word on a name", () => {
  it('a registered name has its owner; an unregistered one none', async () => {
    expect(await rootOwner(env, 'river-town', 'town', chain('0x' + '9'.repeat(40)))).toBe('0x' + '9'.repeat(40));
    expect(await rootOwner(env, 'river-town', 'town', chain('0x0'))).toBeNull();
  });
  it('no root configured, or a root that does not answer: no word (never a refusal)', async () => {
    expect(await rootOwner({}, 'x', 'town', chain('0x' + '9'.repeat(40)))).toBeNull();
    expect(await rootOwner(env, 'x', 'estate', (async () => { throw new Error('down'); }) as unknown as typeof fetch)).toBeNull();
  });
});
