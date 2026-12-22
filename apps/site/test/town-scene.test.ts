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
