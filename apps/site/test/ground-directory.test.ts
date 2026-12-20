import { describe, it, expect } from 'vitest';
import federationYaml from '../../../federation.yaml';
import { parseFederation, type Federation } from '../src/federation';
import { groundScene } from '../src/ground';

describe('the picture', () => {
  it("draws a directory town and its own estates, even ones not on neutral ground", () => {
    const fed = parseFederation(federationYaml);
    const all: Federation = { ...fed, towns: [...fed.towns, { id: 'river-town', chainId: 777, status: 'demo', agent: 'https://agent.example' }] };
    const scene = groundScene(all, { towns: { 'river-town': true }, townEstates: { 'river-town': ['river-faith'] }, estateHomes: { 'river-faith': 'https://river-faith.example' }, naming: true, kms: true, doors: {} }, 'https://fed.example');
    const text = JSON.stringify(scene);
    expect(text).toContain('river-town · town');
    expect(text).toContain('estate:river-faith');
    expect(text).toContain('https://river-faith.example');
  });
});
