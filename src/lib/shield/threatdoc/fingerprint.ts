/**
 * Deterministic fingerprints with kind + norm_version domain separation.
 * Public IoCs use sha256; PII uses hmac-sha256 with a key_id.
 */

import { createHash, createHmac, randomBytes } from "node:crypto";
import type { FingerprintRef, NormVersion, SignalKind } from "./types.ts";

const NORM: NormVersion = "norm.v1";

export type HashAlg = "sha256" | "hmac-sha256";

export function fingerprintMaterial(
  kind: SignalKind | string,
  normalized: string,
  normVersion: NormVersion = NORM,
): string {
  return `${kind}\0${normVersion}\0${normalized}`;
}

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

export function hmacSha256Hex(key: string | Buffer, input: string): string {
  return createHmac("sha256", key).update(input, "utf8").digest("hex");
}

export function publicFingerprint(
  kind: SignalKind | string,
  normalized: string,
  normVersion: NormVersion = NORM,
): FingerprintRef {
  const hex = sha256Hex(fingerprintMaterial(kind, normalized, normVersion));
  return `sha256:${hex}`;
}

export function piiFingerprint(
  kind: SignalKind | string,
  normalized: string,
  key: string | Buffer,
  normVersion: NormVersion = NORM,
): FingerprintRef {
  const hex = hmacSha256Hex(key, fingerprintMaterial(kind, normalized, normVersion));
  return `hmac-sha256:${hex}`;
}

export function sha256Ref(input: string): `sha256:${string}` {
  return `sha256:${sha256Hex(input)}`;
}

/** Crockford Base32 ULID-ish id (26 chars), no I/L/O/U. */
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function newUlid(nowMs: number = Date.now()): string {
  let time = nowMs;
  const chars: string[] = [];
  for (let i = 0; i < 10; i += 1) {
    chars.unshift(CROCKFORD[time % 32]!);
    time = Math.floor(time / 32);
  }
  const rand = randomBytes(16);
  for (let i = 0; i < 16; i += 1) {
    chars.push(CROCKFORD[rand[i]! % 32]!);
  }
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
