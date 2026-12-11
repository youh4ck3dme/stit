import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { sha256Hex } from "./fingerprint.ts";
import {
  maskIban,
  normalizeDomain,
  normalizeEmail,
  normalizeIban,
  normalizePhone,
  normalizePhrase,
  normalizeUrl,
} from "./normalize.ts";

describe("fingerprint sha256", () => {
  it("matches NIST vector for abc", () => {
    assert.equal(
      sha256Hex("abc"),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });
});

describe("normalize norm.v1", () => {
  it("normalizes domains with punycode host via URL", () => {
    assert.equal(normalizeDomain("HTTPS://WWW.Example.COM./path"), "www.example.com");
    assert.equal(normalizeDomain("posta-sk.top"), "posta-sk.top");
  });

  it("strips tracking params from urls", () => {
    const out = normalizeUrl("https://Evil.Example/a?utm_source=x&b=1&fbclid=zz#frag");
    assert.equal(out.includes("utm_"), false);
    assert.equal(out.includes("fbclid"), false);
    assert.equal(out.includes("b=1"), true);
    assert.equal(out.includes("#"), false);
  });

  it("normalizes SK/CZ phones to E.164", () => {
    assert.equal(normalizePhone("0905 123 456", "sk"), "+421905123456");
    assert.equal(normalizePhone("720 123 456", "cs"), "+420720123456");
    assert.equal(normalizePhone("+421 905 123 456", "sk"), "+421905123456");
  });

  it("validates IBAN with MOD-97", () => {
    assert.equal(normalizeIban("SK31 1200 0000 1987 4263 7541"), "SK3112000000198742637541");
    assert.equal(normalizeIban("SK00 0000 0000 0000 0000 0000"), null);
  });

  it("folds phrases", () => {
    assert.equal(normalizePhrase("  Doplaťte CLO!!! "), "doplatte clo");
  });

  it("normalizes email plus-tags for gmail/seznam", () => {
    assert.equal(normalizeEmail("A.B+tag@gmail.com"), "ab@gmail.com");
    assert.equal(normalizeEmail("User+news@seznam.cz"), "user@seznam.cz");
  });

  it("masks IBAN", () => {
    assert.match(maskIban("SK3112000000198742637541"), /^SK\*\*/);
  });
});
