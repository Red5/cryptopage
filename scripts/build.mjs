// Bundles everything into one self-contained dist/index.html (no external requests, hash-pinned CSP).
import { build } from 'esbuild';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';

const bundle = async (entry) => (await build({ entryPoints: [entry], bundle: true, format: 'iife', minify: true, target: 'es2022', write: false, legalComments: 'none' })).outputFiles[0].text;
const safe = (s) => s.replace(/<\/(script)/gi, '<\\/$1');

const [worker, main] = await Promise.all([bundle('src/worker.js'), bundle('src/ui/main.js')]);
const mainInline = safe(main);
const hash = createHash('sha256').update(mainInline).digest('base64');
const csp = `default-src 'none'; script-src 'sha256-${hash}'; style-src 'unsafe-inline'; worker-src blob:; connect-src 'none'; img-src 'none'; form-action 'none'; base-uri 'none'`;

const html = readFileSync('src/index.template.html', 'utf8')
  .replace('__CSP__', () => csp)
  .replace('__CSS__', () => readFileSync('src/style.css', 'utf8'))
  .replace('__WORKER__', () => safe(worker))
  .replace('__MAIN__', () => mainInline);
mkdirSync('dist', { recursive: true });
writeFileSync('dist/index.html', html);
console.log(`dist/index.html  ${(html.length / 1024).toFixed(0)} KB`);
