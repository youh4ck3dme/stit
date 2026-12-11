/**
 * Smoke: dual-write CheckRecord + persisted ThreatDoc via store API shape.
 * (Zustand store needs window; we exercise the helpers the store persists.)
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeRules } from "../engine.ts";
import { appendAiObservation } from "./ai-refine.ts";
import { threatDocFromText } from "./from-engine.ts";
import { toCheckRecord, toPersistedSafe } from "./project.ts";

describe("dual-write smoke", () => {
  it("builds CheckRecord + persisted doc without patches for localStorage", () => {
    const text =
      "Slovenská pošta: doplaťte clo 1,20 EUR https://posta-sk.top/platba";
    const rules = analyzeRules(text);
    const full = threatDocFromText(text, rules, {
      hmacKey: "test-key",
      keyId: "test_k1",
      nowMs: Date.parse("2026-12-11T18:00:00Z"),
    });
    const checkId = "chk_smoke_posta_01";
    const record = toCheckRecord(full, { id: checkId, pendingAi: true, text: undefined });
    const persisted = toPersistedSafe(full);

    assert.equal(record.id, checkId);
    assert.equal(record.verdict, rules.verdict);
    assert.ok(record.score >= 70);
    assert.equal("patches" in persisted, false);
    assert.ok(persisted.revision >= 1);
    assert.ok(persisted.snapshot_hash.startsWith("sha256:"));
    assert.ok(JSON.stringify(persisted).length <= 6000);

    // Simulate store map
    const docs: Record<string, typeof persisted> = { [checkId]: persisted };
    assert.equal(docs[checkId]?.verdict.type_code.length! > 0, true);
  });

  it("AI refine appends stit.ai observation then re-scores", () => {
    const text = "Ahoj mami, rozbil sa mi mobil, pošli 200 EUR.";
    const rules = analyzeRules(text);
    const base = threatDocFromText(text, rules, {
      hmacKey: "test-key",
      keyId: "test_k1",
      nowMs: Date.parse("2026-12-11T18:05:00Z"),
    });
    const refined = appendAiObservation(base, {
      ...rules,
      source: "ai",
      score: Math.max(rules.score, 80),
      verdict: "podvod",
    });
    assert.ok(refined.observations.some((o) => o.plugin_id === "stit.ai"));
    assert.ok(refined.plugins.some((p) => p.id === "stit.ai" && p.status === "ok"));
    assert.equal(refined.revision, refined.patches.at(-1)?.seq);
    const safe = toPersistedSafe(refined);
    assert.equal("patches" in safe, false);
    assert.ok(safe.observations.some((o) => o.plugin_id === "stit.ai"));
  });
});
