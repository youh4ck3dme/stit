/**
 * Zod runtime source of truth for ThreatDoc v1.1.1 (subset used by producers).
 * Full JSON Schema remains the published mirror; consumers validate what they need.
 */

import { z } from "zod";

const unit = z.number().min(0).max(1);
const iso = z.string().min(10);
const pluginId = z.string().regex(/^[a-z0-9][a-z0-9._-]{1,63}$/);
const sha256Ref = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const fingerprintRef = z.string().regex(/^(sha256|hmac-sha256):[0-9a-f]{64}$/);
const localized = z.record(z.string(), z.string().min(1).max(500));
const polarity = z.enum(["malicious", "benign", "neutral"]);
const trustTier = z.enum([
  "official_authority",
  "core_rule",
  "curated_feed",
  "partner_api",
  "ai_model",
  "community",
]);
const visibility = z.enum(["self", "family", "none"]);

export const MaskedValueSchema = z.object({
  masked: z.string().min(1).max(128),
  fingerprint: fingerprintRef,
});

export const ObservationSchema = z.object({
  id: z.string().regex(/^obs_[a-zA-Z0-9_-]{3,40}$/),
  at: iso,
  ttl_sec: z.number().int().min(60).optional(),
  expires_at: iso.optional(),
  decay_half_life_days: z.number().positive().optional(),
  plugin_id: pluginId,
  source: z.object({
    system: z.string().min(1).max(64),
    version: z.string().min(1).max(64),
    feed_snapshot: z.string().max(64).optional(),
    trust_tier: trustTier,
  }),
  assert: z.object({
    code: z.string().regex(/^[A-Z][A-Z0-9_]{2,63}$/),
    polarity,
    severity: unit,
    evidence_group: z.string().regex(/^[a-z0-9_]+\.[a-z0-9_]+$/),
    payload: z.record(
      z.string(),
      z.union([
        z.string(),
        z.number(),
        z.boolean(),
        z.null(),
        z.array(z.union([z.string(), z.number(), z.boolean()])),
      ]),
    ),
  }),
  targets: z.array(z.string()).min(1).max(32),
  reliability: unit,
  idempotency_key: z.string().min(8).max(128),
});

export const ClaimSchema = z.object({
  id: z.string().regex(/^cl_[a-zA-Z0-9_-]{3,32}$/),
  predicate: z.string().min(1),
  polarity,
  object: z.object({
    kind: z.string().min(1).max(48),
    id: z.string().min(1).max(128),
    label: z.string().max(160).optional(),
    meta: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
  }),
  weight: unit,
  from_observations: z.array(z.string()).min(1).max(32),
  asserted_at: iso,
  expires_at: iso.optional(),
});

export const SignalSchema = z.object({
  id: z.string().regex(/^sig_[a-z0-9_]{2,24}_[0-9a-f]{12,16}$/),
  kind: z.string().min(1),
  value: z.object({
    display: z.string().min(1).max(512),
    normalized: z.string().max(512).nullable().optional(),
    norm_version: z.string().regex(/^norm\.v[0-9]+$/),
    fingerprint: fingerprintRef,
  }),
  temporal: z.object({
    first_seen: iso,
    last_seen: iso,
    ttl_sec: z.number().int().min(60).optional(),
  }),
  risk: z.object({
    score: z.number().int().min(0).max(100),
    band: z.enum(["scam", "suspicious", "benign", "unknown"]),
    confidence: unit,
  }),
  claims: z.array(ClaimSchema).max(64),
  relations: z
    .array(
      z.object({
        type: z.string(),
        target: z.string().min(3).max(128),
        confidence: unit,
        from_observations: z.array(z.string()).min(1),
      }),
    )
    .max(64),
});

export const EntitySchema = z.object({
  id: z.string().regex(/^ent_[a-z0-9_.-]{3,64}$/),
  class: z.string().min(1),
  lifecycle: z.enum(["emerging", "active", "dormant", "retired"]),
  name: localized,
  aliases: z.array(z.string().max(128)).max(32),
  geography: z.array(z.string().regex(/^[A-Z]{2}$/)).max(32),
  impersonates: z.array(z.string().max(64)).max(16),
  temporal: z.object({ first_seen: iso, last_seen: iso }),
  iocs: z.object({
    domains: z.array(z.string()),
    phrases: z.array(z.string()),
    phone_fingerprints: z.array(fingerprintRef),
    url_patterns: z.array(z.string()),
  }),
  playbook: z.object({
    steps: z.array(
      z.object({
        code: z.string().regex(/^[A-Z0-9_]{2,48}$/),
        text: localized,
        priority: z.number().int().min(1).max(99),
      }),
    ),
    contacts: z.array(
      z.object({
        role: z.enum(["police", "bank", "cert", "consumer_agency", "operator"]),
        label: localized,
        value: z.string().max(128),
        geography: z.string().regex(/^[A-Z]{2}$/),
      }),
    ),
  }),
});

export const VerdictSchema = z.object({
  band: z.enum(["podvod", "podozrive", "v-poriadku"]),
  score: z.number().int().min(0).max(100),
  confidence: unit,
  conflict: z.enum(["none", "mild", "high"]),
  type_code: z.string().regex(/^[a-z0-9_]{2,48}$/),
  type: localized,
  policy_version: z.string().max(64),
  offline_degraded: z.boolean(),
  explain: z
    .array(
      z.object({
        code: z.string(),
        polarity,
        weight_pct: z.number().int().min(0).max(100),
        text: localized,
        obs_ids: z.array(z.string()).min(1),
      }),
    )
    .max(8),
  steps: z
    .array(
      z.object({
        code: z.string(),
        text: localized,
      }),
    )
    .max(10),
  compromised: z.array(z.string()),
  decided_at: iso,
  from_hypotheses: z.array(z.string()),
});

export const DocEventSchema = z.object({
  seq: z.number().int().min(1),
  id: z.string().regex(/^evt_[a-zA-Z0-9_-]{4,40}$/),
  at: iso,
  op: z.enum([
    "init_subject",
    "upsert_signal",
    "append_observation",
    "upsert_claim",
    "upsert_entity",
    "recompute_verdict",
    "redact_subject",
    "set_user_feedback",
    "compact_snapshot",
  ]),
  target_id: z.string().min(1).max(128),
  payload: z.record(z.string(), z.unknown()),
  parent_hash: z.union([sha256Ref, z.null()]),
  snapshot_hash: sha256Ref,
  plugin_id: z.union([pluginId, z.null()]),
  actor: z.enum(["system", "plugin", "user", "guardian"]),
  visibility,
  idempotency_key: z.string().min(6).max(128),
});

export const PluginManifestSchema = z.object({
  id: pluginId,
  version: z.string().regex(/^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$/),
  schema_compat: z.literal("1.x"),
  role: z.enum(["detector", "enricher", "ai_refiner", "user_feedback"]),
  trust_tier: trustTier,
  execution: z.object({
    mode: z.enum(["local_wasm", "local_js", "remote_http"]),
    offline_capable: z.boolean(),
    timeout_ms: z.number().int().min(50).max(5000),
    fail_open: z.boolean(),
    circuit_breaker: z
      .object({
        failure_threshold: z.number().int().min(1).max(50),
        cooldown_sec: z.number().int().min(10).max(3600),
      })
      .optional(),
  }),
  inputs: z.object({
    signal_kinds: z.array(z.string()).min(1),
    requires_raw_redacted: z.boolean(),
    pii_policy: z.enum(["none", "fingerprints_only", "redacted_text"]),
  }),
  capabilities: z.object({
    allowed_assert_codes: z.array(z.string()).min(1),
    allowed_evidence_groups: z.array(z.string()).min(1),
    can_upsert_entities: z.boolean(),
  }),
  limits: z.object({
    max_observations_per_run: z.number().int().min(1).max(50),
    max_payload_bytes: z.number().int().min(512).max(65536),
    rate_limit_rpm: z.number().int().min(1).max(6000),
  }),
  integrity: z.object({
    owner: z.string().max(64),
    signed_by: z.string().max(64),
    sri_sha256: sha256Ref.optional(),
  }),
});

export const ThreatDocSchema = z
  .object({
    $schema: z.string().optional(),
    doc_id: z.string().regex(/^tdoc_[0-9A-HJKMNP-TV-Z]{26}$/),
    schema: z.object({
      id: z.literal("stit.threatdoc"),
      major: z.literal(1),
      minor: z.number().int().min(1),
      compat: z.literal("1.x"),
    }),
    revision: z.number().int().min(0),
    snapshot_hash: sha256Ref,
    created_at: iso,
    updated_at: iso,
    subject: z.object({
      kind: z.string(),
      fingerprint: z.object({
        alg: z.enum(["sha256", "hmac-sha256"]),
        key_id: z.string().optional(),
        norm_version: z.string().regex(/^norm\.v[0-9]+$/),
        value: z.string().regex(/^[0-9a-f]{64}$/),
      }),
      locale: z.array(z.string()).min(1).max(8),
      channels: z.array(z.string()).min(1).max(8),
      raw_redacted: z.string().max(4000).nullable().optional(),
      raw_ref: z.string().max(256).nullable().optional(),
      extracted: z.object({
        urls: z.array(z.string()).max(32),
        domains: z.array(z.string()).max(32),
        phones: z.array(MaskedValueSchema).max(16),
        emails: z.array(MaskedValueSchema).max(16),
        ibans: z.array(MaskedValueSchema).max(16),
        signal_ids: z.array(z.string()).max(200),
      }),
    }),
    signals: z.array(SignalSchema).max(200),
    entities: z.array(EntitySchema).max(50),
    observations: z.array(ObservationSchema).max(500),
    hypotheses: z
      .array(
        z.object({
          id: z.string().regex(/^hyp_[a-zA-Z0-9_-]{3,32}$/),
          label: z.string(),
          prior: unit,
          posterior: unit,
          log_odds_prior: z.number(),
          log_odds_posterior: z.number(),
          supporting_observations: z.array(z.string()),
          contradicting_observations: z.array(z.string()),
          conflict_score: unit,
          decided_by_policy: z.string().max(64),
        }),
      )
      .max(32),
    verdict: VerdictSchema,
    patches: z.array(DocEventSchema).max(1000),
    plugins: z
      .array(
        z.object({
          id: pluginId,
          version: z.string().min(1).max(32),
          role: z.enum(["detector", "enricher", "ai_refiner", "user_feedback"]),
          status: z.enum(["ok", "timeout", "error", "skipped_offline", "circuit_open"]),
          latency_ms: z.number().int().min(0),
          ran_at: iso,
          error_code: z.string().max(64).optional(),
        }),
      )
      .max(64),
    privacy: z.object({
      profile: z.enum(["ephemeral_full", "persisted_safe", "family_share"]),
      pii_redacted: z.boolean(),
      redaction_version: z.string().regex(/^redact\.v[0-9]+$/),
      redacted_counts: z.record(z.string(), z.number().int().min(0)),
      store_raw_text: z.boolean(),
      retention_days: z.number().int().min(0).max(365),
      expires_at: iso,
      purpose: z.enum(["scam_detection", "family_alert", "user_history", "anon_telemetry"]),
      legal_basis: z.enum(["consent", "contract", "legitimate_interest"]),
      visibility,
      guardian_fields: z.array(z.string().max(64)),
    }),
    ext: z.record(z.string(), z.record(z.string(), z.unknown())),
  })
  .superRefine((doc, ctx) => {
    // v1.1.1: revision === last patch seq (or 0 if empty)
    if (doc.patches.length === 0) {
      if (doc.revision !== 0) {
        ctx.addIssue({
          code: "custom",
          message: "revision must be 0 when patches is empty",
          path: ["revision"],
        });
      }
    } else {
      const last = doc.patches[doc.patches.length - 1]!;
      if (doc.revision !== last.seq) {
        ctx.addIssue({
          code: "custom",
          message: `revision must equal last patches.seq (${last.seq})`,
          path: ["revision"],
        });
      }
    }
  });

export type ThreatDocParsed = z.infer<typeof ThreatDocSchema>;

export function parseThreatDoc(input: unknown): ThreatDocParsed {
  return ThreatDocSchema.parse(input);
}

export function safeParseThreatDoc(input: unknown) {
  return ThreatDocSchema.safeParse(input);
}
