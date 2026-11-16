// Assembles the static demo site into _site/ (served by GitHub Pages). Run `npm run build` first.
import { cpSync, rmSync, mkdirSync } from 'node:fs';
rmSync('_site', { recursive: true, force: true });
mkdirSync('_site/lib', { recursive: true });
cpSync('demo', '_site', { recursive: true });
for (const p of ['core', 'server']) {
  cpSync(`packages/${p}/dist`, `_site/lib/${p}`, { recursive: true, filter: (f) => !f.endsWith('.map') && !f.endsWith('.d.ts') });
}
console.log('demo site written to _site/');
