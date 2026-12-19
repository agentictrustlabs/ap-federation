import { readFileSync } from 'node:fs';

// Match the Worker's Text rules before Vite can turn a .txt file into an asset URL.
export default {
  plugins: [{
    name: 'text-assets',
    enforce: 'pre',
    load(id: string) {
      if (!/\.(yaml|jwt|txt)$/.test(id)) return null;
      return 'export default ' + JSON.stringify(readFileSync(id, 'utf8')) + ';';
    },
  }],
  test: { include: ['test/**/*.test.ts'] },
};
