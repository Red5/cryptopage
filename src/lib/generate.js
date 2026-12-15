// Key generation + formatting. DOM-free so it runs in a Worker and in Node tests.
import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import * as slh from '@noble/post-quantum/slh-dsa.js';
import { concat, seq, int, oid, octet, bitstr, nullv, explicit, implicitPrim, pem, b64url, unb64url, sha256, b64, hex, tlv } from './der.js';
import { sshPublicLine, sshPrivatePem, sshFingerprint } from './ssh.js';
import { buildSelfSignedCert } from './cert.js';

const subtle = globalThis.crypto.subtle;
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const algId = (o, params) => seq(oid(o), params);

// ---------------------------------------------------------------- registry
export const FAMILIES = [
  { id: 'ed25519', name: 'Ed25519', group: 'Classical', blurb: 'Modern, fast, small keys. The best default for SSH.', ssh: true, cert: true, params: null },
  { id: 'ecdsa', name: 'ECDSA', group: 'Classical', blurb: 'NIST elliptic curves. Widely supported (TLS, SSH, code signing).', ssh: true, cert: true,
    paramLabel: 'Curve', params: [{ v: 'P-256', l: 'P-256 (256-bit)' }, { v: 'P-384', l: 'P-384 (384-bit)' }, { v: 'P-521', l: 'P-521 (521-bit)' }], def: 'P-256' },
  { id: 'rsa', name: 'RSA', group: 'Classical', blurb: 'Universal compatibility. Larger and slower than elliptic curves.', ssh: true, cert: true,
    paramLabel: 'Key size', params: [{ v: '2048', l: '2048 bits' }, { v: '3072', l: '3072 bits' }, { v: '4096', l: '4096 bits (slow)' }], def: '3072' },
  { id: 'ed448', name: 'Ed448', group: 'Classical', blurb: 'Edwards curve with ~224-bit security. Not supported by OpenSSH.', ssh: false, cert: true, params: null },
  { id: 'mldsa', name: 'ML-DSA', group: 'Post-quantum', pq: true, blurb: 'FIPS 204 lattice signatures (Dilithium). The general-purpose PQ signature.', ssh: false, cert: true,
    paramLabel: 'Parameter set', params: [{ v: '44', l: 'ML-DSA-44 (NIST level 2)' }, { v: '65', l: 'ML-DSA-65 (NIST level 3)' }, { v: '87', l: 'ML-DSA-87 (NIST level 5)' }], def: '65' },
  { id: 'slhdsa', name: 'SLH-DSA', group: 'Post-quantum', pq: true, blurb: 'FIPS 205 hash-based signatures (SPHINCS+). Conservative assumptions, big signatures.', ssh: false, cert: true,
    paramLabel: 'Parameter set', params: ['sha2', 'shake'].flatMap((h) => [128, 192, 256].flatMap((s) => ['s', 'f'].map((v) =>
      ({ v: `${h}_${s}${v}`, l: `SLH-DSA-${h.toUpperCase()}-${s}${v} (${v === 's' ? 'small sig, slow' : 'fast, larger sig'})`, g: h === 'sha2' ? 'SHA-2' : 'SHAKE' })))), def: 'sha2_128s' },
  { id: 'mlkem', name: 'ML-KEM', group: 'Post-quantum', pq: true, blurb: 'FIPS 203 key encapsulation (Kyber). For key exchange/encryption, not signing — no certificate.', ssh: false, cert: false,
    paramLabel: 'Parameter set', params: [{ v: '512', l: 'ML-KEM-512 (NIST level 1)' }, { v: '768', l: 'ML-KEM-768 (NIST level 3)' }, { v: '1024', l: 'ML-KEM-1024 (NIST level 5)' }], def: '768' },
];

const SLH_NUM = { sha2: { '128s': 20, '128f': 21, '192s': 22, '192f': 23, '256s': 24, '256f': 25 }, shake: { '128s': 26, '128f': 27, '192s': 28, '192f': 29, '256s': 30, '256f': 31 } };
const DSA = { 44: [ml_dsa44, 17], 65: [ml_dsa65, 18], 87: [ml_dsa87, 19] };
const KEM = { 512: [ml_kem512, 1], 768: [ml_kem768, 2], 1024: [ml_kem1024, 3] };
const NIST = '2.16.840.1.101.3.4.';

const pkcs8 = (algIdDer, inner) => seq(int(0), algIdDer, octet(inner));
const spki = (algIdDer, pub) => seq(algIdDer, bitstr(pub));

// Each backend returns { name, spki, pkcs8, sigAlg, sign, jwk, extra:{...}, pubBytes, ssh?, trad? }
async function genEd(family) {
  const [curve, o, n] = family === 'ed25519' ? [ed25519, '1.3.101.112', 'Ed25519'] : [ed448, '1.3.101.113', 'Ed448'];
  const seed = rand(family === 'ed25519' ? 32 : 57);
  const pub = curve.getPublicKey(seed);
  const a = algId(o);
  return {
    name: n, spki: spki(a, pub), pkcs8: pkcs8(a, octet(seed)), sigAlg: a, pubBytes: pub.length, secBits: family === 'ed25519' ? 128 : 224,
    sign: async (m) => curve.sign(m, seed),
    jwk: { kty: 'OKP', crv: n, x: b64url(pub), d: b64url(seed) },
    ssh: family === 'ed25519' ? { type: 'ed25519', pub, seed } : null,
  };
}

const derInt = (bytes) => int(bytes);
async function genEcdsa(curve) {
  const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign', 'verify']);
  const [p8, sp, jwk] = await Promise.all([subtle.exportKey('pkcs8', kp.privateKey), subtle.exportKey('spki', kp.publicKey), subtle.exportKey('jwk', kp.privateKey)]);
  const x = unb64url(jwk.x), y = unb64url(jwk.y), d = unb64url(jwk.d);
  const q = concat(Uint8Array.of(4), x, y);
  const info = { 'P-256': ['1.2.840.10045.3.1.7', '1.2.840.10045.4.3.2', 'SHA-256', 'nistp256', 128], 'P-384': ['1.3.132.0.34', '1.2.840.10045.4.3.3', 'SHA-384', 'nistp384', 192], 'P-521': ['1.3.132.0.35', '1.2.840.10045.4.3.4', 'SHA-512', 'nistp521', 256] }[curve];
  const [curveOid, sigOid, hash, sshName, secBits] = info;
  const half = d.length;
  return {
    name: `ECDSA ${curve}`, spki: new Uint8Array(sp), pkcs8: new Uint8Array(p8), sigAlg: algId(sigOid), pubBytes: q.length, secBits,
    sign: async (m) => {
      const raw = new Uint8Array(await subtle.sign({ name: 'ECDSA', hash }, kp.privateKey, m));
      return seq(derInt(raw.slice(0, half)), derInt(raw.slice(half)));
    },
    jwk: { kty: 'EC', crv: curve, x: jwk.x, y: jwk.y, d: jwk.d },
    // SEC1 ECPrivateKey ("BEGIN EC PRIVATE KEY")
    trad: { label: 'EC PRIVATE KEY', der: seq(int(1), octet(d), explicit(0, oid(curveOid)), explicit(1, bitstr(q))) },
    ssh: { type: 'ecdsa', curve: sshName, q, d },
  };
}

async function genRsa(bits) {
  const hash = bits >= 4096 ? 'SHA-512' : bits >= 3072 ? 'SHA-384' : 'SHA-256';
  const kp = await subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: bits, publicExponent: Uint8Array.of(1, 0, 1), hash }, true, ['sign', 'verify']);
  const [p8, sp, jwk] = await Promise.all([subtle.exportKey('pkcs8', kp.privateKey), subtle.exportKey('spki', kp.publicKey), subtle.exportKey('jwk', kp.privateKey)]);
  const f = Object.fromEntries(['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'].map((k) => [k, unb64url(jwk[k])]));
  const sigOid = { 'SHA-256': '1.2.840.113549.1.1.11', 'SHA-384': '1.2.840.113549.1.1.12', 'SHA-512': '1.2.840.113549.1.1.13' }[hash];
  return {
    name: `RSA ${bits}`, spki: new Uint8Array(sp), pkcs8: new Uint8Array(p8), sigAlg: algId(sigOid, nullv()), pubBytes: f.n.length, secBits: bits >= 3072 ? 128 : 112,
    sign: async (m) => new Uint8Array(await subtle.sign('RSASSA-PKCS1-v1_5', kp.privateKey, m)),
    jwk: { kty: 'RSA', n: jwk.n, e: jwk.e, d: jwk.d, p: jwk.p, q: jwk.q, dp: jwk.dp, dq: jwk.dq, qi: jwk.qi },
    trad: { label: 'RSA PRIVATE KEY', der: seq(int(0), ...['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'].map((k) => int(f[k]))) },
    ssh: { type: 'rsa', ...f },
  };
}

async function genMlDsa(set) {
  const [alg, n] = DSA[set];
  const seed = rand(32);
  const { publicKey, secretKey } = alg.keygen(seed);
  const a = algId(`${NIST}3.${n}`);
  return {
    name: `ML-DSA-${set}`, spki: spki(a, publicKey), pkcs8: pkcs8(a, implicitPrim(0, seed)), sigAlg: a, pubBytes: publicKey.length,
    secBits: { 44: 128, 65: 192, 87: 256 }[set],
    sign: async (m) => alg.sign(m, secretKey),
    jwk: { kty: 'AKP', alg: `ML-DSA-${set}`, pub: b64url(publicKey), priv: b64url(seed) },
  };
}

async function genSlh(set) {
  const [hash, ps] = set.split('_');
  const alg = slh[`slh_dsa_${hash}_${ps}`];
  const { publicKey, secretKey } = alg.keygen();
  const a = algId(`${NIST}3.${SLH_NUM[hash][ps]}`);
  const nm = `SLH-DSA-${hash.toUpperCase()}-${ps}`;
  return {
    name: nm, spki: spki(a, publicKey), pkcs8: pkcs8(a, secretKey), sigAlg: a, pubBytes: publicKey.length,
    secBits: Number(ps.slice(0, -1)),
    sign: async (m) => alg.sign(m, secretKey),
    jwk: { kty: 'AKP', alg: nm, pub: b64url(publicKey), priv: b64url(secretKey) },
  };
}

async function genMlKem(set) {
  const [alg, n] = KEM[set];
  const seed = rand(64);
  const { publicKey } = alg.keygen(seed);
  const a = algId(`${NIST}4.${n}`);
  return {
    name: `ML-KEM-${set}`, spki: spki(a, publicKey), pkcs8: pkcs8(a, implicitPrim(0, seed)), pubBytes: publicKey.length,
    secBits: { 512: 128, 768: 192, 1024: 256 }[set],
    jwk: { kty: 'AKP', alg: `ML-KEM-${set}`, pub: b64url(publicKey), priv: b64url(seed) },
  };
}

// ---------------------------------------------------------------- main entry
/**
 * @param {{family:string, param?:string, comment?:string, baseName?:string,
 *          cert?:{enabled:boolean, subject:object, days:number, san:string[], isCA:boolean}}} req
 */
export async function generateAll(req) {
  const t0 = performance.now();
  const fam = FAMILIES.find((f) => f.id === req.family);
  if (!fam) throw new Error('Unknown algorithm');
  const p = req.param ?? fam.def;
  const k = await {
    ed25519: () => genEd('ed25519'), ed448: () => genEd('ed448'), ecdsa: () => genEcdsa(p), rsa: () => genRsa(Number(p)),
    mldsa: () => genMlDsa(p), slhdsa: () => genSlh(p), mlkem: () => genMlKem(p),
  }[fam.id]();

  const base = (req.baseName || 'key').replace(/[^\w.-]+/g, '_');
  const files = [];
  const add = (f) => files.push({ mime: 'text/plain', ...f });

  add({ group: 'private', title: 'Private key', sub: 'PKCS#8 PEM', filename: `${base}.key.pem`, text: pem('PRIVATE KEY', k.pkcs8), secret: true,
    hint: 'Standard format for OpenSSL, TLS servers, and most tools.' });
  add({ group: 'public', title: 'Public key', sub: 'SPKI PEM', filename: `${base}.pub.pem`, text: pem('PUBLIC KEY', k.spki),
    hint: 'Safe to share. Used to verify signatures or encrypt to you.' });

  let fingerprint = null;
  if (k.ssh) {
    const comment = req.comment ?? '';
    fingerprint = await sshFingerprint(k.ssh);
    add({ group: 'ssh', title: 'SSH private key', sub: 'OpenSSH', filename: `id_${base}`, text: sshPrivatePem(k.ssh, comment), secret: true,
      hint: 'Save as ~/.ssh/id_… and run chmod 600. Add a passphrase later with ssh-keygen -p.' });
    add({ group: 'ssh', title: 'SSH public key', sub: 'authorized_keys line', filename: `id_${base}.pub`, text: sshPublicLine(k.ssh, comment),
      hint: 'Paste into ~/.ssh/authorized_keys, GitHub, GitLab, etc.' });
  }
  if (k.trad) add({ group: 'private', title: 'Private key', sub: k.trad.label === 'RSA PRIVATE KEY' ? 'PKCS#1 PEM (traditional)' : 'SEC1 PEM (traditional)',
    filename: `${base}.traditional.pem`, text: pem(k.trad.label, k.trad.der), secret: true, hint: 'Legacy format some older software still expects.' });
  add({ group: 'private', title: 'Private key', sub: 'JWK', filename: `${base}.jwk.json`, mime: 'application/json', secret: true,
    text: JSON.stringify(k.jwk, null, 2) + '\n', hint: 'JSON Web Key (PQ keys use the draft "AKP" key type).' });
  add({ group: 'public', title: 'Public key', sub: 'JWK', filename: `${base}.pub.jwk.json`, mime: 'application/json',
    text: JSON.stringify(Object.fromEntries(Object.entries(k.jwk).filter(([n]) => !['d', 'p', 'q', 'dp', 'dq', 'qi', 'priv'].includes(n))), null, 2) + '\n' });

  let certInfo = null;
  const c = req.cert;
  if (c?.enabled && fam.cert) {
    const cert = await buildSelfSignedCert({ spki: k.spki, sigAlg: k.sigAlg, sign: k.sign, subject: c.subject, days: c.days, san: c.san, isCA: c.isCA });
    certInfo = { notBefore: cert.notBefore.toISOString(), notAfter: cert.notAfter.toISOString(), serial: cert.serialHex, ca: c.isCA };
    add({ group: 'cert', title: 'Certificate', sub: 'X.509 PEM', filename: `${base}.crt.pem`, text: pem('CERTIFICATE', cert.der),
      hint: c.isCA ? 'Self-signed CA certificate.' : 'Self-signed certificate (serverAuth + clientAuth).' });
    add({ group: 'cert', title: 'Certificate', sub: 'DER (binary, base64)', filename: `${base}.crt.der.b64`, text: b64(cert.der) + '\n',
      hint: 'Raw DER encoded as base64, handy for Windows/Java tooling.' });
  }

  return {
    summary: { name: k.name, pq: !!fam.pq, pubBytes: k.pubBytes, spkiBytes: k.spki.length, secBits: k.secBits, fingerprint, cert: certInfo, ms: Math.round(performance.now() - t0) },
    files,
  };
}
