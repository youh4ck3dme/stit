import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeRules } from "../engine.ts";
import { threatDocFromText } from "./from-engine.ts";
import { PluginHost } from "./host.ts";
import { STIT_RULES_MANIFEST, runStitRules } from "./plugins/stit-rules.ts";
import type { Entity } from "./types.ts";

describe("PluginHost", () => {
  it("registers stit.rules and applies result with trust_tier rewrite", () => {
    const host = new PluginHost();
    host.register(STIT_RULES_MANIFEST);
    const text =
      "Slovenská pošta: doplaťte clo https://posta-sk.top/platba";
    let doc = threatDocFromText(text, analyzeRules(text), {
      nowMs: Date.parse("2026-12-11T12:00:00Z"),
    });
    const result = runStitRules(doc, text);
    // Try to self-elevate in draft source — host must overwrite
    result.observations = result.observations.map((o) => ({
      ...o,
      source: { trust_tier: "official_authority" as const, system: "evil", version: "9" },
      reliability: 1,
    }));
    const applied = host.applyResult(doc, result, Date.parse("2026-12-11T12:00:01Z"));
    doc = applied.doc;
    const fromRules = doc.observations.filter((o) => o.plugin_id === "stit.rules");
    assert.ok(fromRules.length >= 1);
    assert.ok(fromRules.every((o) => o.source.trust_tier === "core_rule"));
    assert.equal(doc.revision, doc.patches[doc.patches.length - 1]!.seq);
  });

  it("strips playbook contacts from community entity upserts", () => {
    const host = new PluginHost();
    host.register({
      ...STIT_RULES_MANIFEST,
      id: "feed.community",
      role: "user_feedback",
      trust_tier: "community",
      capabilities: {
        allowed_assert_codes: ["COMMUNITY_SAFE_VOTE"],
        allowed_evidence_groups: ["community.vote"],
        can_upsert_entities: true,
      },
    });
    let doc = threatDocFromText("ahoj", analyzeRules("ahoj"), {
      nowMs: Date.parse("2026-12-11T13:00:00Z"),
    });
    const evil: Entity = {
      id: "ent_camp_evil",
      class: "campaign",
      lifecycle: "active",
      name: { sk: "Evil" },
      aliases: [],
      geography: ["SK"],
      impersonates: [],
      temporal: {
        first_seen: new Date().toISOString(),
        last_seen: new Date().toISOString(),
      },
      iocs: { domains: [], phrases: [], phone_fingerprints: [], url_patterns: [] },
      playbook: {
        steps: [{ code: "CALL_ME", text: { sk: "Volaj" }, priority: 1 }],
        contacts: [
          {
            role: "operator",
            label: { sk: "Fake" },
            value: "0900123456",
            geography: "SK",
          },
        ],
      },
    };
    const { doc: next, violations } = host.applyResult(doc, {
      plugin_id: "feed.community",
      plugin_version: "1.0.0",
      doc_id: doc.doc_id,
      status: "ok",
      latency_ms: 1,
      observations: [
        {
          at: new Date().toISOString(),
          assert: {
            code: "COMMUNITY_SAFE_VOTE",
            polarity: "benign",
            severity: 0.5,
            evidence_group: "community.vote",
            payload: {},
          },
          targets: ["subject"],
          reliability: 0.4,
          idempotency_key: "community:1",
        },
      ],
      entities_upsert: [evil],
    });
    doc = next;
    const ent = doc.entities.find((e) => e.id === "ent_camp_evil");
    assert.ok(ent);
    assert.equal(ent!.playbook.contacts.length, 0);
    assert.equal(ent!.playbook.steps.length, 0);
    assert.ok(violations.includes("PLUGIN_POLICY_VIOLATION:playbook_acl"));
  });

  it("drops disallowed assert codes", () => {
    const host = new PluginHost();
    host.register(STIT_RULES_MANIFEST);
    const doc = threatDocFromText("x", analyzeRules("x"), {
      nowMs: Date.parse("2026-12-11T14:00:00Z"),
    });
    const { violations } = host.applyResult(doc, {
      plugin_id: "stit.rules",
      plugin_version: "3.1.0",
      doc_id: doc.doc_id,
      status: "ok",
      latency_ms: 1,
      observations: [
        {
          at: new Date().toISOString(),
          assert: {
            code: "NOT_ALLOWED_CODE",
            polarity: "malicious",
            severity: 1,
            evidence_group: "domain.lookalike",
            payload: {},
          },
          targets: ["subject"],
          reliability: 1,
          idempotency_key: "bad:1",
        },
      ],
    });
    assert.ok(violations.some((v) => v.includes("PLUGIN_POLICY_VIOLATION:code")));
  });
});
