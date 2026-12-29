// The verifier image is reproducible from the repository (audit P10-federation-11): its base image is named by digest, and its
// dependency tree — transitive versions included — is the committed lockfile's, installed with `npm ci`, each package with its
// integrity hash. A tag or a floating install would let the zero-knowledge verifier change under the door without a commit.
import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';

const dir = new URL('../verifier/', import.meta.url);
const dockerfile = readFileSync(new URL('Dockerfile', dir), 'utf8');
const pkg = JSON.parse(readFileSync(new URL('package.json', dir), 'utf8')) as { dependencies: Record<string, string> };

describe('the verifier image is pinned (audit P10-federation-11)', () => {
  it('names its base image by digest', () => {
    expect(dockerfile).toMatch(/^FROM node:[\w.-]+@sha256:[0-9a-f]{64}$/m);
  });
  it('uses the repository AP pins in the separately installed verifier', () => {
    // The apps/* workspace glob stops at the door Worker. The container has its own npm install.
    const lock = JSON.parse(readFileSync(new URL('../../../agentic.lock.json', dir), 'utf8')) as { packages: Record<string, string> };
    for (const [name, version] of Object.entries(pkg.dependencies)) {
      if (name.startsWith('@agenticprimitives/')) expect(version, name).toBe(lock.packages[name]);
    }
  });
  it('installs exactly the committed lockfile, which matches package.json and carries every integrity hash', () => {
    expect(dockerfile).toMatch(/^COPY package\.json package-lock\.json \.\/$/m);
    expect(dockerfile).toMatch(/^RUN npm ci /m);
    expect(dockerfile).not.toMatch(/--no-package-lock|npm install/);
    expect(existsSync(new URL('package-lock.json', dir))).toBe(true);
    const lock = JSON.parse(readFileSync(new URL('package-lock.json', dir), 'utf8')) as { packages: Record<string, { version?: string; integrity?: string; dependencies?: Record<string, string> }> };
    expect(lock.packages['']!.dependencies).toEqual(pkg.dependencies);
    for (const [name, v] of Object.entries(pkg.dependencies)) expect(lock.packages[`node_modules/${name}`]?.version).toBe(v);
    for (const [path, p] of Object.entries(lock.packages)) if (path) expect(p.integrity, path).toMatch(/^sha512-/);
  });
});
