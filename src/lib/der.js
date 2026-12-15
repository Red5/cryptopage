// Minimal DER / PEM / encoding helpers (no dependencies).
export const enc = new TextEncoder();

export const concat = (...parts) => {
  const arrs = parts.flat(Infinity).filter((p) => p != null);
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
};

const lenBytes = (n) => {
  if (n < 0x80) return [n];
  const b = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) b.unshift(x & 0xff);
  return [0x80 | b.length, ...b];
};

export const tlv = (tag, ...content) => {
  const body = concat(content);
  return concat(Uint8Array.of(tag, ...lenBytes(body.length)), body);
};

export const seq = (...c) => tlv(0x30, ...c);
export const set = (...c) => tlv(0x31, ...c);
export const octet = (...c) => tlv(0x04, ...c);
export const bitstr = (bytes, unused = 0) => tlv(0x03, Uint8Array.of(unused), bytes);
export const nullv = () => Uint8Array.of(0x05, 0x00);
export const utf8 = (s) => tlv(0x0c, enc.encode(s));
export const printable = (s) => tlv(0x13, enc.encode(s));
export const ia5 = (s) => tlv(0x16, enc.encode(s));
export const bool = (v) => tlv(0x01, Uint8Array.of(v ? 0xff : 0x00));
export const explicit = (n, ...c) => tlv(0xa0 | n, ...c);
export const implicitPrim = (n, bytes) => tlv(0x80 | n, bytes);

/** INTEGER from a non-negative number or unsigned big-endian bytes. */
export const int = (v) => {
  let b;
  if (typeof v === 'number') {
    b = [];
    do { b.unshift(v & 0xff); v = Math.floor(v / 256); } while (v > 0);
    b = Uint8Array.from(b);
  } else b = v;
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  b = b.slice(i);
  return tlv(0x02, b[0] & 0x80 ? concat(Uint8Array.of(0), b) : b);
};

export const oid = (s) => {
  const p = s.split('.').map(Number);
  const out = [p[0] * 40 + p[1]];
  for (const n of p.slice(2)) {
    const t = [n & 0x7f];
    for (let x = n >>> 7; x > 0; x >>>= 7) t.unshift((x & 0x7f) | 0x80);
    out.push(...t);
  }
  return tlv(0x06, Uint8Array.from(out));
};

/** UTCTime before 2050, GeneralizedTime from 2050 (RFC 5280). */
export const time = (d) => {
  const p = (n, l = 2) => String(n).padStart(l, '0');
  const y = d.getUTCFullYear();
  const rest = p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + 'Z';
  return y < 2050 ? tlv(0x17, enc.encode(p(y % 100) + rest)) : tlv(0x18, enc.encode(p(y, 4) + rest));
};

// ---- base64 / hex / PEM ----
export const b64 = (bytes) => {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};
export const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const b64url = (bytes) => b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const unb64url = (s) => unb64(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
export const hex = (bytes) => [...bytes].map((x) => x.toString(16).padStart(2, '0')).join('');

export const pem = (label, der) =>
  `-----BEGIN ${label}-----\n${b64(der).match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

export const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
