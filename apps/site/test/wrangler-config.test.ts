// A deploy names its environment, and no top-level wrangler config carries a contract address (a bare `wrangler deploy`
// would publish those local-dev placeholders as a Worker of its own; the generation-1 validator did exactly that to the top level).
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const root = new URL('../../../', import.meta.url);
const { planDeploy } = (await import(new URL('scripts/wrangler-deploy.mjs', root).href)) as { planDeploy: (argv: string[], toml: string) => { env?: string; args?: string[]; error?: string } };
const TOML = 'name = "x"\n[vars]\nX = "1"\n[env.faithnet]\nname = "x-faithnet"\n[env.impact-agent.vars]\nY = "2"\n';

describe('wrangler-deploy refuses a deploy with no explicit env', () => {
  it('drops pnpm\'s `--`, keeps --env, and accepts an env declared only through [env.x.vars]', () => {
    expect(planDeploy(['--', '--env', 'faithnet'], TOML)).toEqual({ env: 'faithnet', args: ['--env', 'faithnet'] });
    expect(planDeploy(['-e', 'impact-agent'], TOML).env).toBe('impact-agent');
  });
  it('refuses none, empty, repeated and undeclared envs', () => {
    expect(planDeploy([], TOML).error).toMatch(/no --env/);
    expect(planDeploy(['--dry-run'], TOML).error).toMatch(/no --env/);
    expect(planDeploy(['--env', ''], TOML).error).toMatch(/not an environment name/);
    expect(planDeploy(['--env', 'faithnet', '--env', 'impact-agent'], TOML).error).toMatch(/more than once/);
    expect(planDeploy(['--env', 'nowhere'], TOML).error).toMatch(/not declared/);
  });
});

describe('the deploying apps route `deploy` through it, and their top-level [vars] carry no contract address', () => {
  for (const app of ['door', 'pap-door', 'pap', 'projector', 'site']) {
    it(app, () => {
      const pkg = JSON.parse(readFileSync(new URL(`apps/${app}/package.json`, root), 'utf8')) as { scripts: Record<string, string> };
      expect(pkg.scripts.deploy).toBe('node ../../scripts/wrangler-deploy.mjs');
      const toml = readFileSync(new URL(`apps/${app}/wrangler.toml`, root), 'utf8');
      const top = toml.slice(0, toml.search(/^\[env\./m) === -1 ? undefined : toml.search(/^\[env\./m));
      expect(top.split('\n').filter((l) => /^(UNIVERSAL_SIGNATURE_VALIDATOR|PROFILE_RESOLVER|DELEGATION_MANAGER)\s*=/.test(l))).toEqual([]);
    });
  }
});
