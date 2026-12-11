/**
 * Deterministic fingerprints — browser + Node safe (no node:crypto).
 * Public IoCs: sha256; PII: hmac-sha256 with device key_id.
 */

import type { FingerprintRef, NormVersion, SignalKind } from "./types.ts";

const NORM: NormVersion = "norm.v1";
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/* ---- minimal sync SHA-256 / HMAC (Uint8Array) ---- */

function rotr(n: number, x: number): number {
  return (x >>> n) | (x << (32 - n));
}

function sha256Bytes(message: Uint8Array): Uint8Array {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
  ]);
  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const bitLen = message.length * 8;
  const withOne = message.length + 1;
  const padLen = (withOne % 64 <= 56 ? 56 : 120) - (withOne % 64);
  const total = withOne + padLen + 8;
  const buf = new Uint8Array(total);
  buf.set(message);
  buf[message.length] = 0x80;
  const view = new DataView(buf.buffer);
  // big-endian bit length in last 8 bytes (high 32 always 0 for our sizes)
  view.setUint32(total - 4, bitLen >>> 0, false);

  const w = new Uint32Array(64);
  for (let i = 0; i < total; i += 64) {
    for (let j = 0; j < 16; j += 1) {
      w[j] = view.getUint32(i + j * 4, false);
    }
    for (let j = 16; j < 64; j += 1) {
      const s0 = rotr(7, w[j - 15]!) ^ rotr(18, w[j - 15]!) ^ (w[j - 15]! >>> 3);
      const s1 = rotr(17, w[j - 2]!) ^ rotr(19, w[j - 2]!) ^ (w[j - 2]! >>> 10);
      w[j] = (w[j - 16]! + s0 + w[j - 7]! + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let j = 0; j < 64; j += 1) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[j]! + w[j]!) >>> 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

function toHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function utf8(input: string): Uint8Array {
  return new TextEncoder().encode(input);
}

export function sha256Hex(input: string): string {
  return toHex(sha256Bytes(utf8(input)));
}

export function hmacSha256Hex(key: string | Uint8Array, input: string): string {
  const keyBytes = typeof key === "string" ? utf8(key) : key;
  const block = new Uint8Array(64);
  if (keyBytes.length > 64) {
    block.set(sha256Bytes(keyBytes));
  } else {
    block.set(keyBytes);
  }
  const oKey = new Uint8Array(64);
  const iKey = new Uint8Array(64);
  for (let i = 0; i < 64; i += 1) {
    oKey[i] = block[i]! ^ 0x5c;
    iKey[i] = block[i]! ^ 0x36;
  }
  const inner = new Uint8Array(64 + utf8(input).length);
  inner.set(iKey);
  inner.set(utf8(input), 64);
  const innerHash = sha256Bytes(inner);
  const outer = new Uint8Array(64 + 32);
  outer.set(oKey);
  outer.set(innerHash, 64);
  return toHex(sha256Bytes(outer));
}

export function fingerprintMaterial(
  kind: SignalKind | string,
  normalized: string,
  normVersion: NormVersion = NORM,
): string {
  return `${kind}\0${normVersion}\0${normalized}`;
}

export function publicFingerprint(
  kind: SignalKind | string,
  normalized: string,
  normVersion: NormVersion = NORM,
): FingerprintRef {
  return `sha256:${sha256Hex(fingerprintMaterial(kind, normalized, normVersion))}`;
}

export function piiFingerprint(
  kind: SignalKind | string,
  normalized: string,
  key: string | Uint8Array,
  normVersion: NormVersion = NORM,
): FingerprintRef {
  return `hmac-sha256:${hmacSha256Hex(key, fingerprintMaterial(kind, normalized, normVersion))}`;
}

export function sha256Ref(input: string): `sha256:${string}` {
  return `sha256:${sha256Hex(input)}`;
}

export function newUlid(nowMs: number = Date.now()): string {
  let time = nowMs;
  const chars: string[] = [];
  for (let i = 0; i < 10; i += 1) {
    chars.unshift(CROCKFORD[time % 32]!);
    time = Math.floor(time / 32);
  }
  const rand = new Uint8Array(16);
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(rand);
  } else {
    for (let i = 0; i < 16; i += 1) rand[i] = Math.floor(Math.random() * 256);
  }
  for (let i = 0; i < 16; i += 1) chars.push(CROCKFORD[rand[i]! % 32]!);
  return chars.join("");
}

export function newDocId(nowMs?: number): `tdoc_${string}` {
  return `tdoc_${newUlid(nowMs)}`;
}

export function shortHex(input: string, len = 12): string {
  return sha256Hex(input).slice(0, len);
}

export function newSignalId(kind: string, fingerprintHex: string): `sig_${string}` {
  const safeKind = kind.replace(/[^a-z0-9_]/gi, "_").toLowerCase().slice(0, 24);
  return `sig_${safeKind}_${fingerprintHex.slice(0, 12)}`;
}

export function newObsId(seed: string): `obs_${string}` {
  return `obs_${shortHex(seed, 16)}`;
}

export function newEventId(seed: string): `evt_${string}` {
  return `evt_${shortHex(seed, 12)}`;
}

export function newClaimId(seed: string): `cl_${string}` {
  return `cl_${shortHex(seed, 10)}`;
}

export function newHypId(seed: string): `hyp_${string}` {
  return `hyp_${shortHex(seed, 12)}`;
}

const HMAC_STORAGE_KEY = "stit.hmac.v1";

/** Per-device HMAC key for PII fingerprints (localStorage). */
export function getOrCreateDeviceHmacKey(): { key: string; keyId: string } {
  if (typeof localStorage === "undefined") {
    return { key: "stit-dev-hmac-key", keyId: "dev_k1" };
  }
  try {
    const raw = localStorage.getItem(HMAC_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as { key?: string; keyId?: string };
      if (parsed.key && parsed.keyId) return { key: parsed.key, keyId: parsed.keyId };
    }
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    const key = toHex(bytes);
    const keyId = `dev_${shortHex(key, 6)}`;
    localStorage.setItem(HMAC_STORAGE_KEY, JSON.stringify({ key, keyId }));
    return { key, keyId };
  } catch {
    return { key: "stit-dev-hmac-key", keyId: "dev_k1" };
  }
}
