/**
 * Storage projections: ephemeral_full → persisted_safe / family_share / CheckRecord.
 */

import type { CheckRecord } from "../store.ts";
import type { LinkFlag, Verdict } from "../engine.ts";
import type { ThreatDoc, VisibilityScope } from "./types.ts";
import { DEFAULT_GUARDIAN_FIELDS } from "./types.ts";

const MAX_PERSISTED_BYTES = 4096;

export function toPersistedSafe(doc: ThreatDoc): ThreatDoc {
  const explainObs = new Set(doc.verdict.explain.flatMap((e) => e.obs_ids));
  const observations = doc.observations
    .filter((o) => explainObs.has(o.id))
    .slice(0, 8)
    .map((o) => ({
      ...o,
      assert: {
        ...o.assert,
        payload: trimPayload(o.assert.payload, 256),
      },
    }));

  const winner = doc.hypotheses.find((h) => doc.verdict.from_hypotheses.includes(h.id));
  const hypotheses = winner ? [winner] : doc.hypotheses.slice(0, 1);

  const lastPatch = doc.patches[doc.patches.length - 1];
  const patches = lastPatch
    ? [
        {
          ...lastPatch,
          op: "compact_snapshot" as const,
          target_id: "snapshot",
          payload: { from_revision: doc.revision },
          seq: lastPatch.seq,
        },
      ]
    : [];

  const out: ThreatDoc = {
    ...doc,
    subject: {
      ...doc.subject,
      raw_redacted: doc.privacy.store_raw_text
        ? (doc.subject.raw_redacted ?? null)?.slice(0, 500) ?? null
        : null,
      raw_ref: null,
      extracted: {
        urls: [],
        domains: doc.subject.extracted.domains.slice(0, 8),
        phones: doc.subject.extracted.phones.slice(0, 4),
        emails: doc.subject.extracted.emails.slice(0, 4),
        ibans: doc.subject.extracted.ibans.slice(0, 4),
        signal_ids: doc.subject.extracted.signal_ids.slice(0, 32),
      },
    },
    signals: doc.signals.map((s) => ({
      ...s,
      value: {
        display: s.value.display,
        normalized: s.kind === "phone" || s.kind === "iban" || s.kind === "email" ? null : s.value.normalized,
        norm_version: s.value.norm_version,
        fingerprint: s.value.fingerprint,
      },
      claims: [],
      relations: [],
    })),
    entities: doc.entities.map((e) => ({
      ...e,
      aliases: e.aliases.slice(0, 4),
      iocs: {
        domains: e.iocs.domains.slice(0, 8),
        phrases: [],
        phone_fingerprints: [],
        url_patterns: [],
      },
      playbook: {
        steps: e.playbook.steps.slice(0, 3),
        contacts: e.playbook.contacts.slice(0, 4),
      },
    })),
    observations,
    hypotheses,
    patches,
    revision: patches[0]?.seq ?? 0,
    plugins: doc.plugins.map((p) => ({
      id: p.id,
      version: p.version,
      role: p.role,
      status: p.status,
      latency_ms: p.latency_ms,
      ran_at: p.ran_at,
    })),
    privacy: {
      ...doc.privacy,
      profile: "persisted_safe",
    },
    ext: {},
  };

  // Soft budget: drop entity IoCs further if still large
  let json = JSON.stringify(out);
  if (json.length > MAX_PERSISTED_BYTES) {
    return {
      ...out,
      signals: out.signals.slice(0, 6),
      entities: out.entities.slice(0, 2),
      observations: out.observations.slice(0, 4),
    };
  }
  return out;
}

function trimPayload(
  payload: Record<string, unknown>,
  maxBytes: number,
): Record<string, string | number | boolean | null | readonly (string | number | boolean)[]> {
  const entries = Object.entries(payload).slice(0, 8);
  const out: Record<string, string | number | boolean | null | readonly (string | number | boolean)[]> =
    {};
  let size = 2;
  for (const [key, value] of entries) {
    if (
      typeof value === "string" ||
      typeof value === "number" ||
      typeof value === "boolean" ||
      value === null ||
      Array.isArray(value)
    ) {
      const next = { ...out, [key]: value as never };
      const nextSize = JSON.stringify(next).length;
      if (nextSize > maxBytes) break;
      out[key] = value as never;
      size = nextSize;
      void size;
    }
  }
  return out;
}

export function toFamilyShare(doc: ThreatDoc): Record<string, unknown> {
  const fields = new Set(doc.privacy.guardian_fields.length ? doc.privacy.guardian_fields : DEFAULT_GUARDIAN_FIELDS);
  const pick = (path: string, value: unknown) => (fields.has(path) ? value : undefined);

  const familyPatches = doc.patches.filter((p) => p.visibility === "family");

  return {
    doc_id: pick("doc_id", doc.doc_id),
    created_at: pick("created_at", doc.created_at),
    subject: {
      kind: pick("subject.kind", doc.subject.kind),
      channels: pick("subject.channels", doc.subject.channels),
      ...(doc.privacy.visibility === "none" ? {} : {}),
    },
    verdict: {
      band: pick("verdict.band", doc.verdict.band),
      score: pick("verdict.score", doc.verdict.score),
      type: pick("verdict.type", doc.verdict.type),
      steps: pick("verdict.steps", doc.verdict.steps),
      compromised: pick("verdict.compromised", doc.verdict.compromised),
      decided_at: doc.verdict.decided_at,
    },
    patches: familyPatches.map((p) => ({
      seq: p.seq,
      id: p.id,
      op: p.op,
      at: p.at,
      visibility: p.visibility as VisibilityScope,
      payload: p.op === "recompute_verdict" ? p.payload : {},
    })),
    privacy: {
      profile: "family_share",
      visibility: doc.privacy.visibility,
      expires_at: doc.privacy.expires_at,
    },
  };
}

export function toCheckRecord(
  doc: ThreatDoc,
  extras?: { text?: string; pendingAi?: boolean },
): CheckRecord {
  const linkHosts = doc.subject.extracted.domains.slice();
  const linkFlags: LinkFlag[] = doc.signals
    .filter((s) => s.kind === "domain" || s.kind === "url")
    .map((s) => {
      if (s.risk.band === "scam") return "lookalike" as LinkFlag;
      if (s.claims.some((c) => c.predicate === "benign_verified")) return "official" as LinkFlag;
      if (s.risk.band === "suspicious") return "suspicious" as LinkFlag;
      return "unknown" as LinkFlag;
    });

  return {
    id: doc.doc_id.replace(/^tdoc_/, "chk_").slice(0, 40),
    at: Date.parse(doc.created_at) || Date.now(),
    verdict: doc.verdict.band as Verdict,
    score: doc.verdict.score,
    type: doc.verdict.type.sk ?? doc.verdict.type.cs ?? doc.verdict.type_code,
    reasons: doc.verdict.explain.slice(0, 3).map((e) => e.text.sk ?? e.text.cs ?? e.code),
    steps: doc.verdict.steps.slice(0, 3).map((s) => s.text.sk ?? s.text.cs ?? s.code),
    compromised: doc.verdict.compromised.map(String),
    source: doc.plugins.some((p) => p.id === "stit.ai" && p.status === "ok") ? "ai" : "pravidla",
    linkHosts,
    linkFlags,
    pendingAi: extras?.pendingAi,
    text: extras?.text ?? (doc.privacy.store_raw_text ? doc.subject.raw_redacted ?? undefined : undefined),
  };
}

export function persistedByteLength(doc: ThreatDoc): number {
  return JSON.stringify(toPersistedSafe(doc)).length;
}
