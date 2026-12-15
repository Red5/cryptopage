import { generateAll, FAMILIES } from '../src/lib/generate.js';
import { writeFileSync, mkdirSync } from 'node:fs';
const out = process.argv[2]; mkdirSync(out, { recursive: true });
const only = process.argv[3];
for (const f of FAMILIES) {
  for (const p of f.params ? f.params.map((x) => x.v) : [undefined]) {
    const id = `${f.id}${p ? '-' + p : ''}`;
    if (only && !id.includes(only)) continue;
    const r = await generateAll({ family: f.id, param: p, baseName: id, comment: 'test@host',
      cert: { enabled: true, subject: { CN: 'example.test', O: 'Org', C: 'US' }, days: 90, san: ['example.test', '127.0.0.1', '::1', 'a@b.c'], isCA: false } });
    for (const x of r.files) writeFileSync(`${out}/${x.filename}`, x.text);
    console.log(id, r.summary.ms + 'ms');
  }
}
