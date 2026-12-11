/**
 * Merge a stit.ai stub observation into an existing ThreatDoc, then re-score.
 * Used by kontrola refineLater — plugins never write verdict directly.
 */

import type { Analysis } from "../engine.ts";
import { newObsId, sha256Ref, newEventId } from "./fingerprint.ts";
import { applyScore } from "./score.ts";
import type { DocEvent, Observation, ThreatDoc } from "./types.ts";

export function appendAiObservation(
  doc: ThreatDoc,
  analysis: Analysis,
  nowMs: number = Date.now(),
): ThreatDoc {
  const at = new Date(nowMs).toISOString();
  const benign = analysis.verdict === "v-poriadku";
  const code = benign ? "AI_BENIGN_CONTEXT" : "AI_SOCIAL_ENGINEERING";
  const idempotency_key = `stit.ai:${code}:${doc.doc_id}`;

  if (doc.observations.some((o) => o.idempotency_key === idempotency_key)) {
    return applyScore(doc, nowMs);
  }

  const obs: Observation = {
    id: newObsId(idempotency_key),
    at,
    ttl_sec: 2_592_000,
    decay_half_life_days: 30,
    plugin_id: "stit.ai",
    source: {
      system: "stit-ai-refiner",
      version: "2.0.1",
      trust_tier: "ai_model",
    },
    assert: {
      code,
      polarity: benign ? "benign" : "malicious",
      severity: Math.min(0.95, Math.max(0.4, analysis.score / 100)),
      evidence_group: "ai.semantic",
      payload: {
        tactic: benign ? "benign_context" : "model_refine",
        model_conf: analysis.score / 100,
        type_hint: analysis.type,
      },
    },
    targets: ["subject", ...doc.subject.extracted.signal_ids.slice(0, 8)],
    reliability: 0.8,
    idempotency_key,
  };

  const seq = (doc.patches.at(-1)?.seq ?? 0) + 1;
  const parent = doc.snapshot_hash;
  const snap = sha256Ref(`ai:${doc.doc_id}:${seq}:${code}`);
  const evt: DocEvent = {
    seq,
    id: newEventId(`ai:${obs.id}`),
    at,
    op: "append_observation",
    target_id: obs.id,
    payload: { code },
    parent_hash: parent,
    snapshot_hash: snap,
    plugin_id: "stit.ai",
    actor: "plugin",
    visibility: "self",
    idempotency_key: `evt:${idempotency_key}`,
  };

  let next: ThreatDoc = {
    ...doc,
    observations: [...doc.observations, obs],
    patches: [...doc.patches, evt],
    revision: seq,
    snapshot_hash: snap,
    plugins: upsertPlugin(doc.plugins, {
      id: "stit.ai",
      version: "2.0.1",
      role: "ai_refiner",
      status: "ok",
      latency_ms: 0,
      ran_at: at,
    }),
    updated_at: at,
  };

  next = applyScore(next, nowMs);

  const vSeq = (next.patches.at(-1)?.seq ?? 0) + 1;
  const vSnap = sha256Ref(
    JSON.stringify({
      band: next.verdict.band,
      score: next.verdict.score,
      type: next.verdict.type_code,
      rev: vSeq,
    }),
  );
  const vEvt: DocEvent = {
    seq: vSeq,
    id: newEventId(`verdict:ai:${doc.doc_id}:${vSeq}`),
    at: new Date(nowMs).toISOString(),
    op: "recompute_verdict",
    target_id: "verdict",
    payload: {
      band: next.verdict.band,
      score: next.verdict.score,
      type_code: next.verdict.type_code,
    },
    parent_hash: next.snapshot_hash,
    snapshot_hash: vSnap,
    plugin_id: null,
    actor: "system",
    visibility: "family",
    idempotency_key: `verdict:ai:${doc.doc_id}:${vSeq}`,
  };

  return {
    ...next,
    patches: [...next.patches, vEvt],
    revision: vSeq,
    snapshot_hash: vSnap,
  };
}

function upsertPlugin(
  plugins: readonly ThreatDoc["plugins"][number][],
  run: ThreatDoc["plugins"][number],
): ThreatDoc["plugins"][number][] {
  const idx = plugins.findIndex((p) => p.id === run.id);
  if (idx < 0) return [...plugins, run];
  const next = [...plugins];
  next[idx] = run;
  return next;
}
