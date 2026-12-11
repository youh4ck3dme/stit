import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeRules } from "../engine.ts";
import { threatDocFromText } from "./from-engine.ts";
import { PluginHost } from "./host.ts";
import { persistedByteLength, toFamilyShare, toPersistedSafe } from "./project.ts";
// patches stripped from persisted_safe
import { scoreThreatDoc } from "./score.ts";
import type { Observation, ThreatDoc } from "./types.ts";
import { parseThreatDoc } from "./zod.ts";
import { STIT_RULES_MANIFEST } from "./plugins/stit-rules.ts";

const NOW = Date.parse("2026-12-11T16:40:00+01:00");

describe("golden fixtures", () => {
  it("A: SK smishing Slovenská pošta clo → podvod + fake_post-ish", () => {
    const text =
      "Slovenská pošta: Vaša zásielka č. SK49281 je zadržaná na colnici. Doplaťte clo 1,20 EUR do 12 hodín. https://posta-sk.top/platba";
    const analysis = analyzeRules(text);
    const doc = threatDocFromText(text, analysis, { nowMs: NOW, locale: ["sk"] });
    const parsed = parseThreatDoc(doc);
    assert.equal(parsed.revision, parsed.patches[parsed.patches.length - 1]!.seq);
    assert.equal(doc.verdict.band, "podvod");
    assert.ok(doc.verdict.score >= 70);
    assert.ok(
      doc.verdict.type_code === "fake_post" ||
        doc.verdict.type_code === "phishing_link" ||
        doc.verdict.type_code === "payment_scam" ||
        doc.verdict.type_code === "known_campaign",
    );
    assert.equal("patches" in toPersistedSafe(doc), false);
    assert.ok(doc.hypotheses.length >= 1);
    assert.ok(doc.signals.every((s) => s.risk.score >= 0));
    assert.ok(doc.observations.some((o) => o.assert.code === "LOOKALIKE_DOMAIN"));
    assert.ok(persistedByteLength(doc) <= 4096 || toPersistedSafe(doc));
    assert.ok(JSON.stringify(toPersistedSafe(doc)).length <= 6000);
  });

  it("B: Ahoj mami WhatsApp → family_emergency_scam + PII masked", () => {
    const text =
      "Ahoj mami, rozbil sa mi mobil, toto je moje nové číslo. Som v núdzi, pošli mi prosím 200 EUR na účet SK31 1200 0000 1987 4263 7541. Nikomu nehovor.";
    const analysis = analyzeRules(text);
    const doc = threatDocFromText(text, analysis, {
      nowMs: NOW + 1000,
      locale: ["sk", "cs"],
      channel: "whatsapp",
    });
    parseThreatDoc(doc);
    assert.equal(doc.verdict.band, "podvod");
    assert.ok(
      doc.verdict.type_code === "family_scam" ||
        doc.observations.some((o) => o.assert.code === "FAMILY_IMPERSONATION_TRANSFER"),
    );
    assert.ok(doc.subject.extracted.ibans.length >= 1);
    assert.match(doc.subject.extracted.ibans[0]!.masked, /SK\*\*/);
    assert.ok(doc.subject.extracted.ibans[0]!.fingerprint.startsWith("hmac-sha256:"));
    const family = toFamilyShare(doc);
    assert.equal((family.privacy as { profile: string }).profile, "family_share");
    assert.equal(JSON.stringify(family).includes("SK31 1200"), false);
  });

  it("C: CZ ČOI risky e-shop conflict — official floor beats community", () => {
    const base = threatDocFromText("https://super-slevy-outlet.cz", analyzeRules(""), {
      nowMs: NOW + 2000,
      locale: ["cs", "sk"],
      channel: "web",
    });

    // Build a domain-only doc manually from base shell
    let doc: ThreatDoc = {
      ...base,
      subject: {
        ...base.subject,
        kind: "domain",
        channels: ["web"],
        raw_redacted: null,
        extracted: {
          urls: [],
          domains: ["super-slevy-outlet.cz"],
          phones: [],
          emails: [],
          ibans: [],
          signal_ids: ["sig_domain_5e4d3c2b1a0f"],
        },
      },
      signals: [
        {
          id: "sig_domain_5e4d3c2b1a0f",
          kind: "domain",
          value: {
            display: "super-slevy-outlet.cz",
            normalized: "super-slevy-outlet.cz",
            norm_version: "norm.v1",
            fingerprint:
              "sha256:5e4d3c2b1a0f9e8d7c6b5a49382716055e4d3c2b1a0f9e8d7c6b5a4938271605",
          },
          temporal: {
            first_seen: new Date(NOW).toISOString(),
            last_seen: new Date(NOW).toISOString(),
          },
          risk: { score: 0, band: "unknown", confidence: 0 },
          claims: [],
          relations: [],
        },
      ],
      entities: [
        {
          id: "ent_merch_super_slevy",
          class: "merchant",
          lifecycle: "active",
          name: { cs: "Rizikový e-shop", sk: "Rizikový e-shop" },
          aliases: [],
          geography: ["CZ"],
          impersonates: [],
          temporal: {
            first_seen: new Date(NOW).toISOString(),
            last_seen: new Date(NOW).toISOString(),
          },
          iocs: {
            domains: ["super-slevy-outlet.cz"],
            phrases: [],
            phone_fingerprints: [],
            url_patterns: [],
          },
          playbook: {
            steps: [
              {
                code: "DO_NOT_ORDER",
                text: { cs: "Nenakupuj", sk: "Nenakupuj" },
                priority: 1,
              },
            ],
            contacts: [
              {
                role: "consumer_agency",
                label: { cs: "ČOI", sk: "ČOI" },
                value: "https://coi.gov.cz",
                geography: "CZ",
              },
            ],
          },
        },
      ],
      observations: [],
      plugins: [],
    };

    const host = new PluginHost();
    host.register({
      ...STIT_RULES_MANIFEST,
      id: "feed.coi",
      role: "enricher",
      trust_tier: "official_authority",
      capabilities: {
        allowed_assert_codes: ["AUTHORITY_RISKY_ESHOP"],
        allowed_evidence_groups: ["merchant.authority_list"],
        can_upsert_entities: true,
      },
    });
    host.register({
      ...STIT_RULES_MANIFEST,
      id: "feed.community",
      role: "user_feedback",
      trust_tier: "community",
      capabilities: {
        allowed_assert_codes: ["COMMUNITY_SAFE_VOTE"],
        allowed_evidence_groups: ["community.vote"],
        can_upsert_entities: false,
      },
    });

    const at = new Date(NOW).toISOString();
    const coiObs: Observation = {
      id: "obs_coi_01",
      at,
      plugin_id: "feed.coi",
      source: {
        system: "coi",
        version: "1.0.0",
        trust_tier: "official_authority",
      },
      assert: {
        code: "AUTHORITY_RISKY_ESHOP",
        polarity: "malicious",
        severity: 0.95,
        evidence_group: "merchant.authority_list",
        payload: { authority: "COI" },
      },
      targets: ["sig_domain_5e4d3c2b1a0f"],
      reliability: 0.98,
      idempotency_key: "feed.coi:sig_domain_5e4d3c2b1a0f",
    };

    // Apply via host so trust_tier rewrite + scoring runs
    ({ doc } = host.applyResult(doc, {
      plugin_id: "feed.coi",
      plugin_version: "1.0.0",
      doc_id: doc.doc_id,
      status: "ok",
      latency_ms: 10,
      observations: [
        {
          at,
          assert: coiObs.assert,
          targets: coiObs.targets,
          reliability: 0.98,
          idempotency_key: coiObs.idempotency_key,
        },
      ],
    }, NOW));

    ({ doc } = host.applyResult(doc, {
      plugin_id: "feed.community",
      plugin_version: "1.0.0",
      doc_id: doc.doc_id,
      status: "ok",
      latency_ms: 5,
      observations: [
        {
          at,
          assert: {
            code: "COMMUNITY_SAFE_VOTE",
            polarity: "benign",
            severity: 0.8,
            evidence_group: "community.vote",
            payload: { upvotes: 6 },
          },
          targets: ["sig_domain_5e4d3c2b1a0f"],
          reliability: 0.7,
          idempotency_key: "feed.community:safe:sig_domain",
        },
      ],
    }, NOW + 1));

    const scored = scoreThreatDoc(doc, NOW + 1);
    assert.ok(scored.verdict.score >= 85, `expected official floor, got ${scored.verdict.score}`);
    assert.equal(scored.verdict.band, "podvod");
    assert.ok(scored.verdict.conflict === "mild" || scored.verdict.conflict === "none");
    assert.equal(scored.verdict.type_code, "risky_eshop");
  });
});
