// Lets a test import the Worker handler itself: federation.yaml is a Text rule under wrangler, and `@cloudflare/containers`
// (the verifier Container) needs `cloudflare:workers`, which does not exist under Node.
export default {
  plugins: [{
    name: 'yaml-as-text',
    transform(code: string, id: string) { if (id.endsWith('.yaml')) return { code: `export default ${JSON.stringify(code)};`, map: null }; return null; },
  }],
  resolve: { alias: { '@cloudflare/containers': new URL('./test/stub-containers.ts', import.meta.url).pathname } },
  test: { include: ['test/**/*.test.ts'] },
};
