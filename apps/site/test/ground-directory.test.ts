import { describe, it, expect } from 'vitest';
import federationYaml from '../../../federation.yaml';
import { parseFederation, type Federation } from '../src/federation';
import { groundScene } from '../src/ground';
import { sceneSvg } from '../src/scene';

describe('the picture', () => {
  it("draws a directory town and its own estates, even ones not on neutral ground", () => {
    const fed = parseFederation(federationYaml);
    const all: Federation = { ...fed, towns: [...fed.towns, { id: 'river-town', chainId: 777, status: 'demo', agent: 'https://agent.example' }] };
    const scene = groundScene(all, { towns: { 'river-town': true }, townEstates: { 'river-town': ['river-faith'] }, townEstateHomes: { 'river-town': { 'river-faith': 'https://river-faith.example' } }, naming: true, kms: true, doors: {} }, 'https://fed.example');
    const text = JSON.stringify(scene);
    expect(text).toContain('town hall · eip155:777');
    expect(text).toContain('estate:river-town:river-faith');
    expect(text).toContain('https://river-faith.example');
  });
  it('every building and district says what it is on hover, and the scene has no one tooltip for everything', () => {
    const fed = parseFederation(federationYaml);
    const scene = groundScene(fed, { towns: { faithchain: true }, townEstates: { faithchain: ['faithnet'] }, naming: true, kms: true, doors: {} }, 'https://fed.example');
    expect(scene.buildings.every((b) => (b.desc ?? '').length > 20)).toBe(true);
    expect(scene.plates.filter((p) => !p.road).every((p) => (p.desc ?? '').length > 20)).toBe(true);
    const svg = sceneSvg(scene);
    expect(svg).toContain('data-tip="The universal resolver');
    expect(svg).not.toContain(`<title>${scene.title}`);
  });
});
