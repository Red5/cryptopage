// OpenSSH public / private key serialisation (RFC 4251 wire types + openssh-key-v1).
import { concat, enc, b64, sha256, pem } from './der.js';

const u32 = (n) => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
export const sshString = (b) => {
  if (typeof b === 'string') b = enc.encode(b);
  return concat(u32(b.length), b);
};
export const sshMpint = (b) => {
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  b = b.slice(i);
  return sshString(b.length && b[0] & 0x80 ? concat(Uint8Array.of(0), b) : b);
};

/** key = {type:'ed25519'|'ecdsa'|'rsa', ...fields}. Returns the public key blob. */
export function sshPublicBlob(k) {
  switch (k.type) {
    case 'ed25519': return concat(sshString('ssh-ed25519'), sshString(k.pub));
    case 'ecdsa': return concat(sshString(`ecdsa-sha2-${k.curve}`), sshString(k.curve), sshString(k.q));
    case 'rsa': return concat(sshString('ssh-rsa'), sshMpint(k.e), sshMpint(k.n));
  }
}
export const sshAlgName = (k) => (k.type === 'ecdsa' ? `ecdsa-sha2-${k.curve}` : k.type === 'rsa' ? 'ssh-rsa' : 'ssh-ed25519');

export const sshPublicLine = (k, comment) =>
  `${sshAlgName(k)} ${b64(sshPublicBlob(k))}${comment ? ' ' + comment : ''}\n`;

export const sshFingerprint = async (k) =>
  'SHA256:' + b64(await sha256(sshPublicBlob(k))).replace(/=+$/, '');

/** Unencrypted openssh-key-v1 private key. */
export function sshPrivatePem(k, comment = '') {
  let priv;
  if (k.type === 'ed25519') priv = concat(sshString('ssh-ed25519'), sshString(k.pub), sshString(concat(k.seed, k.pub)));
  else if (k.type === 'ecdsa') priv = concat(sshString(`ecdsa-sha2-${k.curve}`), sshString(k.curve), sshString(k.q), sshMpint(k.d));
  else priv = concat(sshString('ssh-rsa'), sshMpint(k.n), sshMpint(k.e), sshMpint(k.d), sshMpint(k.qi), sshMpint(k.p), sshMpint(k.q));
  const check = crypto.getRandomValues(new Uint8Array(4));
  let block = concat(check, check, priv, sshString(comment));
  const pad = (8 - (block.length % 8)) % 8;
  block = concat(block, Uint8Array.from({ length: pad }, (_, i) => i + 1));
  const blob = concat(
    enc.encode('openssh-key-v1\0'),
    sshString('none'), sshString('none'), sshString(new Uint8Array(0)),
    u32(1), sshString(sshPublicBlob(k)), sshString(block),
  );
  return pem('OPENSSH PRIVATE KEY', blob);
}
