// Lets a test import the Worker handler itself: federation.yaml and the attestation JWT are Text rules under wrangler.
export default {
  plugins: [{
    name: 'text-assets',
    transform(code: string, id: string) { if (id.endsWith('.yaml') || id.endsWith('.jwt')) return { code: `export default ${JSON.stringify(code)};`, map: null }; return null; },
  }],
  test: { include: ['test/**/*.test.ts'] },
};
