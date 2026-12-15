import { generateAll } from './lib/generate.js';
self.onmessage = async (e) => {
  try { self.postMessage({ ok: true, result: await generateAll(e.data) }); }
  catch (err) { self.postMessage({ ok: false, error: String(err?.message || err) }); }
};
