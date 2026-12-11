/**
 * Stub plugin host — registers manifests, applies PluginResult with policy guards.
 * Plugins never write verdict / hypotheses / signal.risk.
 */

import {
  newClaimId,
  newEventId,
  newObsId,
  sha256Ref,
} from "./fingerprint.ts";
import { applyScore } from "./score.ts";
import type {
  Claim,
  DocEvent,
  DraftObservation,
  Entity,
  Observation,
  PluginManifest,
  PluginResult,
  Signal,
  ThreatDoc,
  TrustTier,
} from "./types.ts";
import { PLAYBOOK_WRITE_TIERS } from "./types.ts";
import { PluginManifestSchema } from "./zod.ts";

export type HostPluginResult = {
  plugin_id: string;
  plugin_version: string;
  doc_id: `tdoc_${string}`;
  status: PluginResult["status"];
  latency_ms: number;
  error_code?: string;
  observations: DraftObservation[];
  claims_append?: {
    signal_id: `sig_${string}`;
    claim: Omit<Claim, "id" | "from_observations"> & {
      id?: Claim["id"];
      from_observations?: readonly string[];
    };
  }[];
  signals_upsert?: Omit<Signal, "risk" | "claims">[];
  entities_upsert?: Entity[];
  ext_patch?: Record<string, unknown>;
};

type CircuitState = { failures: number; openUntilMs: number };

export class PluginHost {
  private manifests = new Map<string, PluginManifest>();
  private circuits = new Map<string, CircuitState>();

  register(manifest: PluginManifest): void {
    PluginManifestSchema.parse(manifest);
    this.manifests.set(manifest.id, manifest);
  }

  getManifest(id: string): PluginManifest | undefined {
    return this.manifests.get(id);
  }

  list(): PluginManifest[] {
    return [...this.manifests.values()];
  }

  /**
   * Merge a plugin result into the doc.
   * 1) Assign obs ids
   * 2) Rewrite trust_tier / plugin_id from manifest
   * 3) Drop disallowed assert codes / evidence groups
   * 4) Wire claim.from_observations
   * 5) Gate entity playbook writes
   * 6) Recompute score
   */
  applyResult(
    doc: ThreatDoc,
    result: HostPluginResult,
    nowMs: number = Date.now(),
  ): { doc: ThreatDoc; violations: string[] } {
    const manifest = this.manifests.get(result.plugin_id);
    const violations: string[] = [];
    if (!manifest) {
      return {
        doc: this.recordPlugin(doc, {
          id: result.plugin_id,
          version: result.plugin_version,
          role: "enricher",
          status: "error",
          latency_ms: result.latency_ms,
          ran_at: new Date(nowMs).toISOString(),
          error_code: "UNKNOWN_PLUGIN",
        }),
        violations: ["UNKNOWN_PLUGIN"],
      };
    }

    const circuit = this.circuits.get(manifest.id) ?? { failures: 0, openUntilMs: 0 };
    if (circuit.openUntilMs > nowMs) {
      return {
        doc: this.recordPlugin(doc, {
          id: manifest.id,
          version: manifest.version,
          role: manifest.role,
          status: "circuit_open",
          latency_ms: 0,
          ran_at: new Date(nowMs).toISOString(),
          error_code: "CIRCUIT_OPEN",
        }),
        violations: ["CIRCUIT_OPEN"],
      };
    }

    if (result.status === "error" || result.latency_ms > manifest.execution.timeout_ms) {
      circuit.failures += 1;
      const threshold = manifest.execution.circuit_breaker?.failure_threshold ?? 5;
      const cooldown = (manifest.execution.circuit_breaker?.cooldown_sec ?? 60) * 1000;
      if (circuit.failures >= threshold) {
        circuit.openUntilMs = nowMs + cooldown;
        circuit.failures = 0;
      }
      this.circuits.set(manifest.id, circuit);
      const status = result.latency_ms > manifest.execution.timeout_ms ? "timeout" : "error";
      return {
        doc: this.recordPlugin(doc, {
          id: manifest.id,
          version: manifest.version,
          role: manifest.role,
          status,
          latency_ms: result.latency_ms,
          ran_at: new Date(nowMs).toISOString(),
          error_code: result.error_code ?? status.toUpperCase(),
        }),
        violations: [status.toUpperCase()],
      };
    }

    const allowedCodes = new Set(manifest.capabilities.allowed_assert_codes);
    const allowedGroups = new Set(manifest.capabilities.allowed_evidence_groups);

    const newObs: Observation[] = [];
    const obsIdByKey = new Map<string, `obs_${string}`>();

    for (const draft of result.observations.slice(0, manifest.limits.max_observations_per_run)) {
      if (!allowedCodes.has(draft.assert.code)) {
        violations.push(`PLUGIN_POLICY_VIOLATION:code:${draft.assert.code}`);
        continue;
      }
      if (!allowedGroups.has(draft.assert.evidence_group)) {
        violations.push(`PLUGIN_POLICY_VIOLATION:group:${draft.assert.evidence_group}`);
        continue;
      }
      const payloadBytes = JSON.stringify(draft.assert.payload).length;
      if (payloadBytes > manifest.limits.max_payload_bytes) {
        violations.push("PLUGIN_POLICY_VIOLATION:payload_size");
        continue;
      }

      const id = newObsId(`${manifest.id}:${draft.idempotency_key}`);
      obsIdByKey.set(draft.idempotency_key, id);

      // Dedup by idempotency_key
      if (doc.observations.some((o) => o.idempotency_key === draft.idempotency_key)) {
        continue;
      }

      newObs.push({
        ...draft,
        id,
        plugin_id: manifest.id,
        source: {
          system: draft.source?.system ?? manifest.id,
          version: draft.source?.version ?? manifest.version,
          feed_snapshot: draft.source?.feed_snapshot,
          trust_tier: manifest.trust_tier, // host rewrite — plugins cannot self-elevate
        },
        reliability: Math.min(
          draft.reliability,
          trustCap(manifest.trust_tier) + 0.05,
        ),
      });
    }

    let signals = [...doc.signals];
    if (result.signals_upsert?.length) {
      for (const upsert of result.signals_upsert) {
        const idx = signals.findIndex((s) => s.id === upsert.id);
        const next: Signal = {
          ...upsert,
          risk: { score: 0, band: "unknown", confidence: 0 },
          claims: idx >= 0 ? signals[idx]!.claims : [],
        };
        if (idx >= 0) signals[idx] = next;
        else signals.push(next);
      }
    }

    // Wire claims after obs ids exist
    if (result.claims_append?.length) {
      for (const item of result.claims_append) {
        const sigIdx = signals.findIndex((s) => s.id === item.signal_id);
        if (sigIdx < 0) {
          violations.push(`CLAIM_ORPHAN_SIGNAL:${item.signal_id}`);
          continue;
        }
        const fromObs =
          item.claim.from_observations && item.claim.from_observations.length > 0
            ? item.claim.from_observations
            : newObs.length > 0
              ? [newObs[0]!.id]
              : [];
        if (fromObs.length === 0) {
          violations.push("CLAIM_MISSING_OBSERVATIONS");
          continue;
        }
        const claim: Claim = {
          ...item.claim,
          id: item.claim.id ?? newClaimId(`${item.signal_id}:${item.claim.predicate}`),
          from_observations: fromObs,
        };
        const sig = signals[sigIdx]!;
        signals[sigIdx] = { ...sig, claims: [...sig.claims, claim] };
      }
    }

    let entities = [...doc.entities];
    if (result.entities_upsert?.length) {
      if (!manifest.capabilities.can_upsert_entities) {
        violations.push("PLUGIN_POLICY_VIOLATION:entities");
      } else {
        for (const ent of result.entities_upsert) {
          const gated = gatePlaybook(ent, manifest.trust_tier, violations);
          const idx = entities.findIndex((e) => e.id === gated.id);
          if (idx >= 0) entities[idx] = gated;
          else entities.push(gated);
        }
      }
    }

    const ext = { ...doc.ext };
    if (result.ext_patch) {
      ext[manifest.id] = {
        ...(ext[manifest.id] ?? {}),
        ...result.ext_patch,
      };
    }

    // Dedup observations already in doc
    const existingKeys = new Set(doc.observations.map((o) => o.idempotency_key));
    const mergedObs = [
      ...doc.observations,
      ...newObs.filter((o) => !existingKeys.has(o.idempotency_key)),
    ];

    const parentHash = doc.snapshot_hash;
    const nextSeq = (doc.patches[doc.patches.length - 1]?.seq ?? 0) + 1;
    const events: DocEvent[] = newObs.map((o, i) => ({
      seq: nextSeq + i,
      id: newEventId(`obs:${o.id}`),
      at: new Date(nowMs).toISOString(),
      op: "append_observation" as const,
      target_id: o.id,
      payload: { code: o.assert.code, plugin: manifest.id },
      parent_hash: i === 0 ? parentHash : sha256Ref(`evt:${nextSeq + i - 1}`),
      snapshot_hash: sha256Ref(`snap:${doc.doc_id}:${nextSeq + i}`),
      plugin_id: manifest.id,
      actor: "plugin" as const,
      visibility: "family" as const,
      idempotency_key: `evt:${o.idempotency_key}`,
    }));

    let next: ThreatDoc = {
      ...doc,
      signals,
      entities,
      observations: mergedObs,
      patches: [...doc.patches, ...events],
      revision: events.length ? events[events.length - 1]!.seq : doc.revision,
      snapshot_hash: events.length ? events[events.length - 1]!.snapshot_hash : doc.snapshot_hash,
      ext,
      plugins: upsertPluginRun(doc.plugins, {
        id: manifest.id,
        version: manifest.version,
        role: manifest.role,
        status: "ok",
        latency_ms: result.latency_ms,
        ran_at: new Date(nowMs).toISOString(),
      }),
      updated_at: new Date(nowMs).toISOString(),
    };

    next = applyScore(next, nowMs);

    const verdictSeq = (next.patches[next.patches.length - 1]?.seq ?? 0) + 1;
    const verdictEvt: DocEvent = {
      seq: verdictSeq,
      id: newEventId(`verdict:${next.doc_id}:${verdictSeq}`),
      at: new Date(nowMs).toISOString(),
      op: "recompute_verdict",
      target_id: "verdict",
      payload: {
        band: next.verdict.band,
        score: next.verdict.score,
        type_code: next.verdict.type_code,
      },
      parent_hash: next.snapshot_hash,
      snapshot_hash: sha256Ref(
        JSON.stringify({
          band: next.verdict.band,
          score: next.verdict.score,
          type: next.verdict.type_code,
          rev: verdictSeq,
        }),
      ),
      plugin_id: null,
      actor: "system",
      visibility: "family",
      idempotency_key: `verdict:${next.doc_id}:${verdictSeq}`,
    };

    circuit.failures = 0;
    this.circuits.set(manifest.id, circuit);

    return {
      doc: {
        ...next,
        patches: [...next.patches, verdictEvt],
        revision: verdictEvt.seq,
        snapshot_hash: verdictEvt.snapshot_hash,
      },
      violations,
    };
  }

  private recordPlugin(
    doc: ThreatDoc,
    run: ThreatDoc["plugins"][number],
  ): ThreatDoc {
    return {
      ...doc,
      plugins: upsertPluginRun(doc.plugins, run),
      updated_at: new Date().toISOString(),
    };
  }
}

function trustCap(tier: TrustTier): number {
  const caps: Record<TrustTier, number> = {
    official_authority: 0.98,
    core_rule: 0.92,
    curated_feed: 0.9,
    partner_api: 0.85,
    ai_model: 0.72,
    community: 0.45,
  };
  return caps[tier];
}

function gatePlaybook(
  entity: Entity,
  tier: TrustTier,
  violations: string[],
): Entity {
  if (PLAYBOOK_WRITE_TIERS.includes(tier)) return entity;
  if (entity.playbook.contacts.length > 0 || entity.playbook.steps.length > 0) {
    violations.push("PLUGIN_POLICY_VIOLATION:playbook_acl");
  }
  return {
    ...entity,
    playbook: { steps: [], contacts: [] },
  };
}

function upsertPluginRun(
  plugins: readonly ThreatDoc["plugins"][number][],
  run: ThreatDoc["plugins"][number],
): ThreatDoc["plugins"][number][] {
  const idx = plugins.findIndex((p) => p.id === run.id);
  if (idx < 0) return [...plugins, run];
  const next = [...plugins];
  next[idx] = run;
  return next;
}

export function createDefaultHost(): PluginHost {
  const host = new PluginHost();
  return host;
}
