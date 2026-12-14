import { defineConfig } from 'vite';
import { readFileSync } from 'node:fs';

export default defineConfig({
  build: { assetsInlineLimit: 0 },
  plugins: [{
    name: 'bundled-license-notices',
    generateBundle() {
      const packages = ['react', 'react-dom', 'scheduler', 'cytoscape'];
      const notices = packages.map((name) => {
        const license = readFileSync(new URL(`./node_modules/${name}/LICENSE`, import.meta.url), 'utf8');
        return `${name}\n\n${license.trim()}\n`;
      });
      this.emitFile({ type: 'asset', fileName: 'assets/THIRD_PARTY_LICENSES.txt', source: notices.join('\n') });
    },
  }],
});
