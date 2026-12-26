// Bundles everything into one self-contained dist/index.html (no external requests, hash-pinned CSP).
import { build } from 'esbuild';
import { readFileSync, readdirSync, writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';

// Packages that end up in the output; their license texts are embedded in the page below.
const bundled = new Set();
const bundle = async (entry) => {
  const result = await build({ entryPoints: [entry], bundle: true, format: 'iife', minify: true, target: 'es2022', write: false, legalComments: 'none', metafile: true });
  for (const output of Object.values(result.metafile.outputs)) {
    for (const [path, { bytesInOutput }] of Object.entries(output.inputs)) {
      const pkg = path.match(/^(.*node_modules\/(?:@[^/]+\/)?[^/]+)\//);
      if (pkg && bytesInOutput > 0) bundled.add(pkg[1]);
    }
  }
  return result.outputFiles[0].text;
};
const safe = (s) => s.replace(/<\/(script)/gi, '<\\/$1');

const [worker, main] = await Promise.all([bundle('src/worker.js'), bundle('src/ui/main.js')]);
const mainInline = safe(main);
const hash = createHash('sha256').update(mainInline).digest('base64');
const csp = `default-src 'none'; script-src 'sha256-${hash}'; style-src 'unsafe-inline'; worker-src blob:; connect-src 'none'; img-src 'none'; form-action 'none'; base-uri 'none'`;

const licenseOf = (dir) => {
  const file = readdirSync(dir).find((f) => /^licen[sc]e/i.test(f));
  if (!file) throw new Error(`No license file found in ${dir}`);
  const { name, version } = JSON.parse(readFileSync(`${dir}/package.json`, 'utf8'));
  return `${name} ${version}\n\n${readFileSync(`${dir}/${file}`, 'utf8').trim()}`;
};
const notices = [
  `Local Key Forge
SPDX-License-Identifier: MIT OR Apache-2.0
Licensed under either the MIT license (below) or the Apache License, Version 2.0
(https://www.apache.org/licenses/LICENSE-2.0), at your option.

${readFileSync('LICENSE-MIT', 'utf8').trim()}`,
  'This page includes the following third-party software:',
  ...[...bundled].sort().map(licenseOf),
].join(`\n\n${'='.repeat(72)}\n\n`);
if (notices.includes('--')) throw new Error('License text cannot be embedded in an HTML comment');

const html = readFileSync('src/index.template.html', 'utf8')
  .replace('__CSP__', () => csp)
  .replace('__CSS__', () => readFileSync('src/style.css', 'utf8'))
  .replace('__WORKER__', () => safe(worker))
  .replace('__MAIN__', () => mainInline)
  .replace('__LICENSES__', () => notices);
mkdirSync('dist', { recursive: true });
writeFileSync('dist/index.html', html);
console.log(`dist/index.html  ${(html.length / 1024).toFixed(0)} KB`);
