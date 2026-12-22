import { afterEach, expect, it, vi } from 'vitest';
import worker from '../src/index';
import type { TownSceneV1 } from '../src/scene';

afterEach(() => { vi.unstubAllGlobals(); });

it('draws each active town estate once without assigning it a projection from another chain', async () => {
  vi.stubGlobal('fetch', async (url: string) => {
    if (url === 'https://hopenet.town/api/town') {
      return Response.json({ estates: [{ id: 'new-home' }, { id: 'new-home' }, { id: 'old-home', status: 'stopped' }, { id: 'faithnet' }] });
    }
    return Response.json({ estates: [] });
  });
  const response = await worker.fetch(new Request('https://ap-federation.example/api/scene'), {} as never);
  const { scene } = await response.json() as { scene: TownSceneV1 };
  const ids = scene.buildings.map((b) => b.id);
  expect(ids.filter((id) => id === 'estate:hopenet:new-home')).toHaveLength(1);
  expect(ids).not.toContain('projection:new-home');
  expect(scene.buildings.some((b) => b.label === 'old-home')).toBe(false);
  expect(scene.buildings.find((b) => b.id === 'estate:hopenet:faithnet')).toMatchObject({ lit: false, href: 'https://hopenet.town' });
  expect(ids).not.toContain('estate:faithnet');
  expect(ids).toContain('projection:faithnet');
});

it('keeps Home links scoped to the town and never merges a directory listing with a registered projection', async () => {
  const directory = { fetch: async () => Response.json({ towns: [
    { source: 'directory', id: 'other-town', chainId: 34348, services: { agent: 'https://other.example' } },
  ] }) };
  vi.stubGlobal('fetch', async (url: string) => {
    if (url === 'https://town.faithnet.io/api/town') {
      return Response.json({ estates: [{ id: 'shared', home: 'https://one.example' }] });
    }
    if (url === 'https://other.example/api/town') {
      return Response.json({ estates: [
        { id: 'shared', home: 'https://two.example' }, { id: 'faithnet' },
        { id: 'unlinked', home: 'http://example.org' }, { id: 'alone', home: 'https://unique.example' },
      ] });
    }
    return Response.json({ estates: [{ id: 'failed' }] }, { status: 503 });
  });
  const response = await worker.fetch(new Request('https://fed.example/api/scene'), { DIRECTORY: directory } as never);
  const { scene, signals } = await response.json() as { scene: TownSceneV1; signals: { estateHomes: Record<string, string> } };
  const find = (id: string) => scene.buildings.find((b) => b.id === id);
  expect(find('estate:faithchain:shared')?.href).toBe('https://one.example');
  expect(find('estate:other-town:shared')?.href).toBe('https://two.example');
  expect(find('estate:other-town:faithnet')).toMatchObject({ href: 'https://other.example', lit: false });
  expect(find('estate:other-town:unlinked')?.href).toBe('https://other.example');
  expect(signals.estateHomes).toEqual({ alone: 'https://unique.example' });
  expect(scene.buildings.some((b) => b.label === 'failed')).toBe(false);
  expect(find('estate:impact-agent')?.href).toBe('https://www.impact-agent.me');
});
