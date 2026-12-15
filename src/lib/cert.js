// Self-signed X.509 v3 certificate builder.
import { concat, seq, set, int, oid, bitstr, octet, utf8, printable, ia5, bool, explicit, implicitPrim, time, tlv, sha256 } from './der.js';

const NAME_OIDS = { C: '2.5.4.6', O: '2.5.4.10', OU: '2.5.4.11', ST: '2.5.4.8', L: '2.5.4.7', CN: '2.5.4.3' };

export function buildName(subject) {
  const rdns = [];
  for (const k of ['C', 'ST', 'L', 'O', 'OU', 'CN']) {
    const v = subject[k]?.trim();
    if (!v) continue;
    const str = k === 'C' ? printable(v.toUpperCase()) : utf8(v);
    rdns.push(set(seq(oid(NAME_OIDS[k]), str)));
  }
  return seq(...rdns);
}

function parseIPv4(s) {
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const b = m.slice(1).map(Number);
  return b.every((n) => n < 256) ? Uint8Array.from(b) : null;
}
function parseIPv6(s) {
  if (!/^[0-9a-f:.]+$/i.test(s) || !s.includes(':')) return null;
  const [head, tail = null] = s.split('::');
  if (s.split('::').length > 2) return null;
  const grp = (t) => (t ? t.split(':') : []);
  const h = grp(head), t = tail === null ? [] : grp(tail);
  const toWords = (arr) => arr.flatMap((g) => {
    const v4 = parseIPv4(g);
    if (v4) return [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    return /^[0-9a-f]{1,4}$/i.test(g) ? [parseInt(g, 16)] : [NaN];
  });
  const hw = toWords(h), tw = toWords(t);
  const fill = 8 - hw.length - tw.length;
  if ((tail === null && fill !== 0) || fill < 0 || (tail !== null && fill < 1 && false)) return null;
  const words = tail === null ? hw : [...hw, ...Array(fill).fill(0), ...tw];
  if (words.length !== 8 || words.some(Number.isNaN)) return null;
  return Uint8Array.from(words.flatMap((w) => [w >> 8, w & 255]));
}

export function buildSAN(list) {
  const items = [];
  for (const raw of list) {
    const v = raw.trim();
    if (!v) continue;
    const ip = parseIPv4(v) || parseIPv6(v);
    if (ip) items.push(implicitPrim(7, ip));
    else if (v.includes('@')) items.push(tlv(0x81, new TextEncoder().encode(v)));
    else items.push(tlv(0x82, new TextEncoder().encode(v)));
  }
  return items;
}

const ext = (id, critical, value) => seq(oid(id), critical ? bool(true) : null, octet(value));

/**
 * @param {object} o
 *  spki, sigAlg (DER AlgorithmIdentifier), sign(tbs) -> Promise<Uint8Array> (DER signature value),
 *  subject {CN,O,OU,C,...}, days, san[], isCA, canEncipher (RSA key transport usage)
 */
export async function buildSelfSignedCert(o) {
  const serial = crypto.getRandomValues(new Uint8Array(16));
  serial[0] &= 0x7f; serial[0] |= 0x40; // positive, non-zero, 127 bits
  const notBefore = new Date(Math.floor((Date.now() - 60_000) / 1000) * 1000);
  const notAfter = new Date(notBefore.getTime() + o.days * 86_400_000);
  const name = buildName(o.subject);

  // keyUsage: digitalSignature (bit0); + keyCertSign (bit5), cRLSign (bit6) for CAs
  const ku = o.isCA ? bitstr(Uint8Array.of(0x86), 1) : bitstr(Uint8Array.of(0x80), 7);
  const skiBytes = (await sha256(o.spki)).slice(0, 20);
  const exts = [
    ext('2.5.29.19', true, seq(o.isCA ? bool(true) : null)), // basicConstraints
    ext('2.5.29.15', true, ku),
    ext('2.5.29.14', false, octet(skiBytes)), // subjectKeyIdentifier
  ];
  if (!o.isCA) exts.push(ext('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'), oid('1.3.6.1.5.5.7.3.2')))); // serverAuth, clientAuth
  const san = buildSAN(o.san || []);
  if (san.length) exts.push(ext('2.5.29.17', false, seq(...san)));

  const tbs = seq(
    explicit(0, int(2)),
    int(serial),
    o.sigAlg,
    name,
    seq(time(notBefore), time(notAfter)),
    name,
    o.spki,
    explicit(3, seq(...exts)),
  );
  const sig = await o.sign(tbs);
  return { der: seq(tbs, o.sigAlg, bitstr(sig)), notBefore, notAfter, serialHex: [...serial].map((b) => b.toString(16).padStart(2, '0')).join(':') };
}
