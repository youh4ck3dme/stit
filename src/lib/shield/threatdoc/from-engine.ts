/**
 * Map today's Analysis / raw text into a ThreatDoc, then score.
 */

import type { Analysis } from "../engine.ts";
import { extractLinks, redactSensitive } from "../engine.ts";
import {
  hmacSha256Hex,
  newClaimId,
  newDocId,
  newEventId,
  newObsId,
  newSignalId,
  piiFingerprint,
  publicFingerprint,
  sha256Ref,
  shortHex,
} from "./fingerprint.ts";
import {
  NORM_V1,
  maskIban,
  maskPhone,
  normalizeDomain,
  normalizeIban,
  normalizePhone,
  normalizePhrase,
  normalizeUrl,
} from "./normalize.ts";
import { applyScore } from "./score.ts";
import type {
  Claim,
  DocEvent,
  Observation,
  Signal,
  ThreatDoc,
} from "./types.ts";
import { DEFAULT_GUARDIAN_FIELDS, SCHEMA_MINOR } from "./types.ts";

export type FromEngineOptions = {
  locale?: string[];
  channel?: ThreatDoc["subject"]["channels"][number];
  hmacKey?: string;
  keyId?: string;
  nowMs?: number;
  storeRawText?: boolean;
  purpose?: ThreatDoc["privacy"]["purpose"];
};

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function emptyRisk(): Signal["risk"] {
  return { score: 0, band: "unknown", confidence: 0 };
}

/**
 * Build a ThreatDoc from raw user text + optional existing Analysis.
 * Always runs stit.rules-shaped observations derived from Analysis links/reasons.
 */
export function threatDocFromText(
  raw: string,
  analysis: Analysis,
  opts: FromEngineOptions = {},
): ThreatDoc {
  const nowMs = opts.nowMs ?? Date.now();
  const locale = opts.locale ?? ["sk"];
  const channel = opts.channel ?? "sms";
  const hmacKey = opts.hmacKey ?? "stit-dev-hmac-key";
  const keyId = opts.keyId ?? "dev_k1";

  const { text, notes } = redactSensitive(raw.trim());
  const links = analysis.links.length ? analysis.links : extractLinks(text);

  const phones: { masked: string; fingerprint: ReturnType<typeof piiFingerprint> }[] = [];
  const ibans: { masked: string; fingerprint: ReturnType<typeof piiFingerprint> }[] = [];
  const phoneMatches = raw.match(/(?:\+|00)?(?:421|420)?[\s-]?\d[\d\s-]{7,14}\d/g) ?? [];
  for (const m of phoneMatches) {
    const e164 = normalizePhone(m, locale[0]);
    if (!e164) continue;
    phones.push({
      masked: maskPhone(e164),
      fingerprint: piiFingerprint("phone", e164, hmacKey),
    });
  }
  const ibanMatches = raw.match(/\b[A-Z]{2}\d{2}(?:\s?\d{4}){3,8}\b/gi) ?? [];
  for (const m of ibanMatches) {
    const iban = normalizeIban(m);
    if (!iban) continue;
    ibans.push({
      masked: maskIban(iban),
      fingerprint: piiFingerprint("iban", iban, hmacKey),
    });
  }

  const signals: Signal[] = [];
  const observations: Observation[] = [];
  const claimsBySignal = new Map<string, Claim[]>();

  for (const link of links) {
    const domain = normalizeDomain(link.host);
    const fp = publicFingerprint("domain", domain);
    const hex = fp.slice("sha256:".length);
    const id = newSignalId("domain", hex);
    const at = iso(nowMs);
    signals.push({
      id,
      kind: "domain",
      value: {
        display: domain,
        normalized: domain,
        norm_version: NORM_V1,
        fingerprint: fp,
      },
      temporal: { first_seen: at, last_seen: at, ttl_sec: 604800 },
      risk: emptyRisk(),
      claims: [],
      relations: [],
    });

    if (link.flag === "lookalike") {
      const obsId = newObsId(`lookalike:${domain}`);
      observations.push({
        id: obsId,
        at,
        ttl_sec: 31_536_000,
        plugin_id: "stit.rules",
        source: {
          system: "stit-engine",
          version: "3.1.0",
          trust_tier: "core_rule",
        },
        assert: {
          code: "LOOKALIKE_DOMAIN",
          polarity: "malicious",
          severity: 0.88,
          evidence_group: "domain.lookalike",
          payload: {
            domain,
            official_domain: guessOfficial(domain),
            tld: domain.split(".").pop() ?? "",
            href: normalizeUrl(link.href),
          },
        },
        targets: [id],
        reliability: 0.9,
        idempotency_key: `stit.rules:LOOKALIKE_DOMAIN:${id}`,
      });
      const claim: Claim = {
        id: newClaimId(`lookalike:${domain}`),
        predicate: "lookalike_of",
        polarity: "malicious",
        object: { kind: "brand", id: "sk.unknown", label: analysis.type },
        weight: 0.9,
        from_observations: [obsId],
        asserted_at: at,
      };
      claimsBySignal.set(id, [...(claimsBySignal.get(id) ?? []), claim]);
    } else if (link.flag === "official") {
      const obsId = newObsId(`official:${domain}`);
      observations.push({
        id: obsId,
        at,
        plugin_id: "stit.rules",
        source: {
          system: "stit-engine",
          version: "3.1.0",
          trust_tier: "core_rule",
        },
        assert: {
          code: "OFFICIAL_DOMAIN_EXACT",
          polarity: "benign",
          severity: 0.7,
          evidence_group: "domain.allowlist",
          payload: { brand_id: domain, domain },
        },
        targets: [id],
        reliability: 0.92,
        idempotency_key: `stit.rules:OFFICIAL_DOMAIN_EXACT:${id}`,
      });
    } else if (link.flag === "suspicious" || link.flag === "shortener") {
      const obsId = newObsId(`susp:${domain}`);
      observations.push({
        id: obsId,
        at,
        plugin_id: "stit.rules",
        source: {
          system: "stit-engine",
          version: "3.1.0",
          trust_tier: "core_rule",
        },
        assert: {
          code: "SUSPICIOUS_TLD_BRAND",
          polarity: "malicious",
          severity: link.flag === "shortener" ? 0.55 : 0.65,
          evidence_group: "domain.heuristics",
          payload: {
            tld: domain.split(".").pop() ?? "",
            matched_brand: analysis.type,
          },
        },
        targets: [id],
        reliability: 0.8,
        idempotency_key: `stit.rules:SUSPICIOUS_TLD_BRAND:${id}`,
      });
    }
  }

  // Phrase signal from folded text when family/urgency patterns appear in type/reasons
  const phrase = normalizePhrase(text).slice(0, 120);
  if (phrase) {
    const fp = publicFingerprint("phrase", phrase);
    const id = newSignalId("phrase", fp.slice("sha256:".length));
    const at = iso(nowMs);
    signals.push({
      id,
      kind: "phrase",
      value: {
        display: phrase.slice(0, 80),
        normalized: phrase,
        norm_version: NORM_V1,
        fingerprint: fp,
      },
      temporal: { first_seen: at, last_seen: at },
      risk: emptyRisk(),
      claims: [],
      relations: [],
    });

    const family =
      /ahoj mami|nove cislo|rozbil sa mi mobil|posli mi|na ucet/.test(phrase);
    const urgency = /doplat|clo|ihned|okamzit|do \d+ hod/.test(phrase);
    if (family) {
      const obsId = newObsId(`family:${shortHex(phrase)}`);
      observations.push({
        id: obsId,
        at,
        plugin_id: "stit.rules",
        source: {
          system: "stit-engine",
          version: "3.1.0",
          trust_tier: "core_rule",
        },
        assert: {
          code: "FAMILY_IMPERSONATION_TRANSFER",
          polarity: "malicious",
          severity: 0.78,
          evidence_group: "content.impersonation",
          payload: { triggers: ["parent_greeting", "new_number", "urgent_iban"] },
        },
        targets: [id, ...signals.filter((s) => s.kind === "iban").map((s) => s.id)].slice(0, 8),
        reliability: 0.85,
        idempotency_key: `stit.rules:FAMILY_IMPERSONATION_TRANSFER:${id}`,
      });
    } else if (urgency && analysis.score >= 40) {
      const obsId = newObsId(`urgency:${shortHex(phrase)}`);
      observations.push({
        id: obsId,
        at,
        plugin_id: "stit.rules",
        source: {
          system: "stit-engine",
          version: "3.1.0",
          trust_tier: "core_rule",
        },
        assert: {
          code: "URGENCY_PAYMENT_PRESSURE",
          polarity: "malicious",
          severity: 0.7,
          evidence_group: "content.urgency",
          payload: { triggers: ["urgency", "payment"], amount_mentioned: /eur|\d/.test(phrase) },
        },
        targets: [id],
        reliability: 0.82,
        idempotency_key: `stit.rules:URGENCY_PAYMENT_PRESSURE:${id}`,
      });
    }
  }

  for (const phone of phones) {
    const hex = phone.fingerprint.replace(/^hmac-sha256:/, "");
    const id = newSignalId("phone", hex);
    const at = iso(nowMs);
    signals.push({
      id,
      kind: "phone",
      value: {
        display: phone.masked,
        normalized: null,
        norm_version: NORM_V1,
        fingerprint: phone.fingerprint,
      },
      temporal: { first_seen: at, last_seen: at },
      risk: emptyRisk(),
      claims: [],
      relations: [],
    });
  }
  for (const iban of ibans) {
    const hex = iban.fingerprint.replace(/^hmac-sha256:/, "");
    const id = newSignalId("iban", hex);
    const at = iso(nowMs);
    signals.push({
      id,
      kind: "iban",
      value: {
        display: iban.masked,
        normalized: null,
        norm_version: NORM_V1,
        fingerprint: iban.fingerprint,
      },
      temporal: { first_seen: at, last_seen: at },
      risk: emptyRisk(),
      claims: [],
      relations: [],
    });
  }

  const withClaims = signals.map((s) => ({
    ...s,
    claims: claimsBySignal.get(s.id) ?? [],
  }));

  const subjectMaterial = `message\0${NORM_V1}\0${normalizePhrase(text)}`;
  const subjectFp = hmacSha256Hex(hmacKey, subjectMaterial);

  const docId = newDocId(nowMs);
  const initHash = sha256Ref(`init:${docId}`);
  const patches: DocEvent[] = [
    {
      seq: 1,
      id: newEventId(`init:${docId}`),
      at: iso(nowMs),
      op: "init_subject",
      target_id: "subject",
      payload: { kind: "message", channels: [channel] },
      parent_hash: null,
      snapshot_hash: initHash,
      plugin_id: null,
      actor: "system",
      visibility: "self",
      idempotency_key: `init:${docId}`,
    },
  ];

  const redactedCounts: {
    card?: number;
    iban?: number;
    rodne_cislo?: number;
    phone?: number;
  } = {};
  if (notes.includes("karta")) redactedCounts.card = 1;
  if (notes.includes("IBAN")) redactedCounts.iban = Math.max(1, ibans.length);
  if (notes.includes("rodné číslo")) redactedCounts.rodne_cislo = 1;
  if (phones.length) redactedCounts.phone = phones.length;

  let doc: ThreatDoc = {
    $schema: "https://stit.app/schemas/threatdoc.v1.1.json",
    doc_id: docId,
    schema: { id: "stit.threatdoc", major: 1, minor: SCHEMA_MINOR, compat: "1.x" },
    revision: 1,
    snapshot_hash: initHash,
    created_at: iso(nowMs),
    updated_at: iso(nowMs),
    subject: {
      kind: "message",
      fingerprint: {
        alg: "hmac-sha256",
        key_id: keyId,
        norm_version: NORM_V1,
        value: subjectFp,
      },
      locale,
      channels: [channel],
      raw_redacted: text.slice(0, 4000),
      raw_ref: null,
      extracted: {
        urls: links.map((l) => normalizeUrl(l.href)),
        domains: [...new Set(links.map((l) => normalizeDomain(l.host)))],
        phones,
        emails: [],
        ibans,
        signal_ids: withClaims.map((s) => s.id),
      },
    },
    signals: withClaims,
    entities: [],
    observations,
    hypotheses: [],
    verdict: {
      band: "v-poriadku",
      score: 0,
      confidence: 0.1,
      conflict: "none",
      type_code: "empty",
      type: { sk: analysis.type },
      policy_version: "pending",
      offline_degraded: false,
      explain: [
        {
          code: "PENDING",
          polarity: "neutral",
          weight_pct: 100,
          text: { sk: "pending" },
          obs_ids: ["obs_pending"],
        },
      ],
      steps: [],
      compromised: [],
      decided_at: iso(nowMs),
      from_hypotheses: [],
    },
    patches,
    plugins: [
      {
        id: "stit.rules",
        version: "3.1.0",
        role: "detector",
        status: "ok",
        latency_ms: 0,
        ran_at: iso(nowMs),
      },
    ],
    privacy: {
      profile: "ephemeral_full",
      pii_redacted: true,
      redaction_version: "redact.v1",
      redacted_counts: redactedCounts,
      store_raw_text: Boolean(opts.storeRawText),
      retention_days: 30,
      expires_at: iso(nowMs + 30 * 86_400_000),
      purpose: opts.purpose ?? "scam_detection",
      legal_basis: "legitimate_interest",
      visibility: "family",
      guardian_fields: [...DEFAULT_GUARDIAN_FIELDS],
    },
    ext: {},
  };

  doc = applyScore(doc, nowMs);

  const verdictEvent: DocEvent = {
    seq: 2,
    id: newEventId(`verdict:${docId}`),
    at: iso(nowMs),
    op: "recompute_verdict",
    target_id: "verdict",
    payload: {
      band: doc.verdict.band,
      score: doc.verdict.score,
      type_code: doc.verdict.type_code,
    },
    parent_hash: initHash,
    snapshot_hash: sha256Ref(
      JSON.stringify({
        band: doc.verdict.band,
        score: doc.verdict.score,
        type_code: doc.verdict.type_code,
        obs: doc.observations.map((o) => o.id),
      }),
    ),
    plugin_id: null,
    actor: "system",
    visibility: "family",
    idempotency_key: `verdict:${docId}:2`,
  };

  return {
    ...doc,
    revision: 2,
    snapshot_hash: verdictEvent.snapshot_hash,
    patches: [...patches, verdictEvent],
    updated_at: iso(nowMs),
  };
}

function guessOfficial(domain: string): string {
  if (domain.includes("posta")) return "posta.sk";
  if (domain.includes("slsp") || domain.includes("sporitel")) return "slsp.sk";
  if (domain.includes("tatra")) return "tatrabanka.sk";
  if (domain.includes("vub")) return "vub.sk";
  if (domain.includes("csob")) return "csob.sk";
  return "";
}
