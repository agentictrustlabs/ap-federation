import { describe, expect, it } from 'vitest';
import { askAgain, httpFinality } from '../src/chain.js';

describe('the finality service is asked again for its own "no head now"', () => {
  it('asks at most three times and then answers none', async () => {
    let calls = 0;
    expect(await askAgain(async () => { calls++; return 'later' as const; }, 3, 0)).toBeNull();
    expect(calls).toBe(3);
  });
  it('takes the first real answer', async () => {
    let calls = 0;
    expect(await askAgain(async () => (++calls < 2 ? 'later' as const : { height: 7 }), 3, 0)).toEqual({ height: 7 });
    expect(calls).toBe(2);
  });
  it('over HTTP asks again for 503 only', async () => {
    const seen: number[] = [];
    const reply = (status: number) => new Response(status === 200 ? '{"height":1}' : '', { status, headers: { 'content-type': 'application/json' } });
    const queue = [503, 200];
    const head = await httpFinality('https://f.example/v1/head', async () => { const s = queue.shift()!; seen.push(s); return reply(s); }, 4000, 3, 0).verifiedHead();
    expect(head).toEqual({ height: 1 });
    expect(seen).toEqual([503, 200]);
    let other = 0;
    expect(await httpFinality('https://f.example/v1/head', async () => { other++; return reply(502); }, 4000, 3, 0).verifiedHead()).toBeNull();
    expect(other).toBe(1);
  });
});
