/**
 * stit.rules — core_rule detector plugin (local JS).
 * Emits lookalike / family / urgency observations from raw text.
 */

import { extractLinks, redactSensitive } from "../../engine.ts";
import { newSignalId, publicFingerprint } from "../fingerprint.ts";
import type { HostPluginResult } from "../host.ts";
import {
  NORM_V1,
  normalizeDomain,
  normalizePhrase,
  normalizeUrl,
} from "../normalize.ts";
import type { PluginManifest, ThreatDoc } from "../types.ts";

export const STIT_RULES_MANIFEST: PluginManifest = {
  id: "stit.rules",
  version: "3.1.0",
  schema_compat: "1.x",
  role: "detector",
  trust_tier: "core_rule",
  execution: {
    mode: "local_js",
    offline_capable: true,
    timeout_ms: 200,
    fail_open: true,
    circuit_breaker: { failure_threshold: 10, cooldown_sec: 30 },
  },
  inputs: {
    signal_kinds: ["domain", "url", "phrase", "iban"],
    requires_raw_redacted: true,
    pii_policy: "redacted_text",
  },
  capabilities: {
    allowed_assert_codes: [
      "LOOKALIKE_DOMAIN",
      "SUSPICIOUS_TLD_BRAND",
      "URGENCY_PAYMENT_PRESSURE",
      "FAMILY_IMPERSONATION_TRANSFER",
      "OFFICIAL_DOMAIN_EXACT",
    ],
    allowed_evidence_groups: [
      "domain.lookalike",
      "domain.heuristics",
      "domain.allowlist",
      "content.urgency",
      "content.impersonation",
    ],
    can_upsert_entities: false,
  },
  limits: {
    max_observations_per_run: 20,
    max_payload_bytes: 4096,
    rate_limit_rpm: 6000,
  },
  integrity: {
    owner: "stit",
    signed_by: "stit-core",
  },
};

export function runStitRules(
  doc: ThreatDoc,
  rawText?: string,
): HostPluginResult {
  const started = Date.now();
  const text = redactSensitive(rawText ?? doc.subject.raw_redacted ?? "").text;
  const links = extractLinks(text);
  const phrase = normalizePhrase(text);
  const observations: HostPluginResult["observations"] = [];
  const signals_upsert: NonNullable<HostPluginResult["signals_upsert"]> = [];

  for (const link of links) {
    const domain = normalizeDomain(link.host);
    const fp = publicFingerprint("domain", domain);
    const sigId = newSignalId("domain", fp.slice("sha256:".length));
    const at = new Date().toISOString();

    if (!doc.signals.some((s) => s.id === sigId)) {
      signals_upsert.push({
        id: sigId,
        kind: "domain",
        value: {
          display: domain,
          normalized: domain,
          norm_version: NORM_V1,
          fingerprint: fp,
        },
        temporal: { first_seen: at, last_seen: at, ttl_sec: 604800 },
        relations: [],
      });
    }

    if (link.flag === "lookalike") {
      observations.push({
        at,
        ttl_sec: 31_536_000,
        assert: {
          code: "LOOKALIKE_DOMAIN",
          polarity: "malicious",
          severity: 0.88,
          evidence_group: "domain.lookalike",
          payload: {
            domain,
            official_domain: domain.includes("posta") ? "posta.sk" : "",
            tld: domain.split(".").pop() ?? "",
            href: normalizeUrl(link.href),
          },
        },
        targets: [sigId],
        reliability: 0.9,
        idempotency_key: `stit.rules:LOOKALIKE_DOMAIN:${sigId}`,
      });
    } else if (link.flag === "official") {
      observations.push({
        at,
        assert: {
          code: "OFFICIAL_DOMAIN_EXACT",
          polarity: "benign",
          severity: 0.7,
          evidence_group: "domain.allowlist",
          payload: { brand_id: domain, domain },
        },
        targets: [sigId],
        reliability: 0.92,
        idempotency_key: `stit.rules:OFFICIAL_DOMAIN_EXACT:${sigId}`,
      });
    }
  }

  if (/ahoj mami|nove cislo|rozbil sa mi mobil/.test(phrase)) {
    const fp = publicFingerprint("phrase", phrase.slice(0, 80));
    const sigId = newSignalId("phrase", fp.slice("sha256:".length));
    observations.push({
      at: new Date().toISOString(),
      assert: {
        code: "FAMILY_IMPERSONATION_TRANSFER",
        polarity: "malicious",
        severity: 0.78,
        evidence_group: "content.impersonation",
        payload: { triggers: ["parent_greeting", "new_number"] },
      },
      targets: [sigId],
      reliability: 0.85,
      idempotency_key: `stit.rules:FAMILY_IMPERSONATION_TRANSFER:${sigId}`,
    });
  } else if (/doplatte clo|zasielka zadrzana|doplat.*clo/.test(phrase)) {
    const fp = publicFingerprint("phrase", phrase.slice(0, 80));
    const sigId = newSignalId("phrase", fp.slice("sha256:".length));
    observations.push({
      at: new Date().toISOString(),
      assert: {
        code: "URGENCY_PAYMENT_PRESSURE",
        polarity: "malicious",
        severity: 0.72,
        evidence_group: "content.urgency",
        payload: { triggers: ["clo", "urgency"], amount_mentioned: true },
      },
      targets: [sigId],
      reliability: 0.82,
      idempotency_key: `stit.rules:URGENCY_PAYMENT_PRESSURE:${sigId}`,
    });
  }

  return {
    plugin_id: "stit.rules",
    plugin_version: STIT_RULES_MANIFEST.version,
    doc_id: doc.doc_id,
    status: observations.length ? "ok" : "no_match",
    latency_ms: Date.now() - started,
    observations,
    signals_upsert: signals_upsert.length ? signals_upsert : undefined,
  };
}
