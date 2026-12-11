/**
 * ThreatDoc v1.1.1 — canonical forensic document for Štít.
 *
 * Changelog vs draft v1.1:
 * - revision MUST equal last patches[].seq (or 0 if no patches)
 * - plugins never write signal.risk / verdict / hypotheses
 * - playbook/contacts upsert only for official_authority | core_rule
 * - scoreThreatDoc MUST emit per-signal risk + ≥1 hypothesis + type_code
 * - Zod is runtime source of truth; JSON Schema is a published mirror
 */

export type ExtToken = `x.${string}.${string}`;
export type PluginId = string;
export type Sha256Ref = `sha256:${string}`;
export type FingerprintRef = `sha256:${string}` | `hmac-sha256:${string}`;
export type IsoDateTime = string;
export type NormVersion = `norm.v${number}`;
export type RedactVersion = `redact.v${number}`;

export type Polarity = "malicious" | "benign" | "neutral";
export type TrustTier =
  | "official_authority"
  | "core_rule"
  | "curated_feed"
  | "partner_api"
  | "ai_model"
  | "community";
export type VisibilityScope = "self" | "family" | "none";
export type VerdictBand = "podvod" | "podozrive" | "v-poriadku";
export type ConflictLevel = "none" | "mild" | "high";

/** BCP-47-ish map; producers SHOULD include sk and/or cs. */
export type LocalizedText = Record<string, string>;

export interface MaskedValue {
  readonly masked: string;
  readonly fingerprint: FingerprintRef;
}

export type SubjectKind =
  | "message"
  | "url"
  | "domain"
  | "phone"
  | "email"
  | "screenshot"
  | "qr"
  | "unknown"
  | ExtToken;

export type ChannelKind =
  | "sms"
  | "whatsapp"
  | "viber"
  | "messenger"
  | "email"
  | "web"
  | "call"
  | "qr"
  | "unknown"
  | ExtToken;

export interface SubjectFingerprint {
  readonly alg: "sha256" | "hmac-sha256";
  readonly key_id?: string;
  readonly norm_version: NormVersion;
  readonly value: string;
}

export interface Subject {
  readonly kind: SubjectKind;
  readonly fingerprint: SubjectFingerprint;
  readonly locale: readonly string[];
  readonly channels: readonly ChannelKind[];
  readonly raw_redacted?: string | null;
  readonly raw_ref?: string | null;
  readonly extracted: {
    readonly urls: readonly string[];
    readonly domains: readonly string[];
    readonly phones: readonly MaskedValue[];
    readonly emails: readonly MaskedValue[];
    readonly ibans: readonly MaskedValue[];
    readonly signal_ids: readonly string[];
  };
}

export type SignalKind =
  | "domain"
  | "url"
  | "phone"
  | "iban"
  | "email"
  | "phrase"
  | "brand"
  | "handle"
  | "ip"
  | "image_hash"
  | "account_ref"
  | ExtToken;

export type ClaimPredicate =
  | "impersonates"
  | "lookalike_of"
  | "listed_in"
  | "matches_pattern"
  | "suspicious_tld"
  | "newly_registered"
  | "requests_payment"
  | "requests_credential"
  | "urgency_pressure"
  | "risky_merchant"
  | "hijacked_identity"
  | "benign_verified"
  | "contradicts"
  | ExtToken;

export interface Claim {
  readonly id: `cl_${string}`;
  readonly predicate: ClaimPredicate;
  readonly polarity: Polarity;
  readonly object: {
    readonly kind: string;
    readonly id: string;
    readonly label?: string;
    readonly meta?: Readonly<Record<string, string | number | boolean>>;
  };
  readonly weight: number;
  readonly from_observations: readonly string[];
  readonly asserted_at: IsoDateTime;
  readonly expires_at?: IsoDateTime;
}

export type RelationType =
  | "part_of"
  | "resolves_to"
  | "redirects_to"
  | "impersonates_entity"
  | "related_to"
  | ExtToken;

export interface Relation {
  readonly type: RelationType;
  readonly target: string;
  readonly confidence: number;
  readonly from_observations: readonly string[];
}

export interface Signal {
  readonly id: `sig_${string}`;
  readonly kind: SignalKind;
  readonly value: {
    readonly display: string;
    readonly normalized?: string | null;
    readonly norm_version: NormVersion;
    readonly fingerprint: FingerprintRef;
  };
  readonly temporal: {
    readonly first_seen: IsoDateTime;
    readonly last_seen: IsoDateTime;
    readonly ttl_sec?: number;
  };
  readonly risk: {
    readonly score: number;
    readonly band: "scam" | "suspicious" | "benign" | "unknown";
    readonly confidence: number;
  };
  readonly claims: readonly Claim[];
  readonly relations: readonly Relation[];
}

export type EntityClass =
  | "campaign"
  | "brand"
  | "merchant"
  | "actor"
  | "infrastructure"
  | ExtToken;

export interface Entity {
  readonly id: `ent_${string}`;
  readonly class: EntityClass;
  readonly lifecycle: "emerging" | "active" | "dormant" | "retired";
  readonly name: LocalizedText;
  readonly aliases: readonly string[];
  readonly geography: readonly string[];
  readonly impersonates: readonly string[];
  readonly temporal: {
    readonly first_seen: IsoDateTime;
    readonly last_seen: IsoDateTime;
  };
  readonly iocs: {
    readonly domains: readonly string[];
    readonly phrases: readonly string[];
    readonly phone_fingerprints: readonly FingerprintRef[];
    readonly url_patterns: readonly string[];
  };
  readonly playbook: {
    readonly steps: readonly {
      readonly code: string;
      readonly text: LocalizedText;
      readonly priority: number;
    }[];
    readonly contacts: readonly {
      readonly role: "police" | "bank" | "cert" | "consumer_agency" | "operator";
      readonly label: LocalizedText;
      readonly value: string;
      readonly geography: string;
    }[];
  };
}

export type AssertPayloadValue =
  | string
  | number
  | boolean
  | null
  | readonly (string | number | boolean)[];

export interface Observation {
  readonly id: `obs_${string}`;
  readonly at: IsoDateTime;
  readonly ttl_sec?: number;
  readonly expires_at?: IsoDateTime;
  readonly decay_half_life_days?: number;
  readonly plugin_id: PluginId;
  readonly source: {
    readonly system: string;
    readonly version: string;
    readonly feed_snapshot?: string;
    readonly trust_tier: TrustTier;
  };
  readonly assert: {
    readonly code: string;
    readonly polarity: Polarity;
    readonly severity: number;
    readonly evidence_group: `${string}.${string}`;
    readonly payload: Readonly<Record<string, AssertPayloadValue>>;
  };
  readonly targets: readonly string[];
  readonly reliability: number;
  readonly idempotency_key: string;
}

export interface Hypothesis {
  readonly id: `hyp_${string}`;
  readonly label: string;
  readonly prior: number;
  readonly posterior: number;
  readonly log_odds_prior: number;
  readonly log_odds_posterior: number;
  readonly supporting_observations: readonly string[];
  readonly contradicting_observations: readonly string[];
  readonly conflict_score: number;
  readonly decided_by_policy: string;
}

export type CompromisedAsset =
  | "card"
  | "iban"
  | "credentials"
  | "device"
  | "identity"
  | "money_sent"
  | ExtToken;

export interface Verdict {
  readonly band: VerdictBand;
  readonly score: number;
  readonly confidence: number;
  readonly conflict: ConflictLevel;
  readonly type_code: string;
  readonly type: LocalizedText;
  readonly policy_version: string;
  readonly offline_degraded: boolean;
  readonly explain: readonly {
    readonly code: string;
    readonly polarity: Polarity;
    readonly weight_pct: number;
    readonly text: LocalizedText;
    readonly obs_ids: readonly string[];
  }[];
  readonly steps: readonly {
    readonly code: string;
    readonly text: LocalizedText;
  }[];
  readonly compromised: readonly CompromisedAsset[];
  readonly decided_at: IsoDateTime;
  readonly from_hypotheses: readonly string[];
}

export type DocEventOp =
  | "init_subject"
  | "upsert_signal"
  | "append_observation"
  | "upsert_claim"
  | "upsert_entity"
  | "recompute_verdict"
  | "redact_subject"
  | "set_user_feedback"
  | "compact_snapshot";

export interface DocEvent {
  readonly seq: number;
  readonly id: `evt_${string}`;
  readonly at: IsoDateTime;
  readonly op: DocEventOp;
  readonly target_id: string;
  readonly payload: Readonly<Record<string, unknown>>;
  readonly parent_hash: Sha256Ref | null;
  readonly snapshot_hash: Sha256Ref;
  readonly plugin_id: PluginId | null;
  readonly actor: "system" | "plugin" | "user" | "guardian";
  readonly visibility: VisibilityScope;
  readonly idempotency_key: string;
}

export interface PluginRunRecord {
  readonly id: PluginId;
  readonly version: string;
  readonly role: "detector" | "enricher" | "ai_refiner" | "user_feedback";
  readonly status: "ok" | "timeout" | "error" | "skipped_offline" | "circuit_open";
  readonly latency_ms: number;
  readonly ran_at: IsoDateTime;
  readonly error_code?: string;
}

export interface PrivacyPolicy {
  readonly profile: "ephemeral_full" | "persisted_safe" | "family_share";
  readonly pii_redacted: boolean;
  readonly redaction_version: RedactVersion;
  readonly redacted_counts: {
    readonly card?: number;
    readonly iban?: number;
    readonly rodne_cislo?: number;
    readonly phone?: number;
    readonly email?: number;
    readonly name?: number;
  };
  readonly store_raw_text: boolean;
  readonly retention_days: number;
  readonly expires_at: IsoDateTime;
  readonly purpose: "scam_detection" | "family_alert" | "user_history" | "anon_telemetry";
  readonly legal_basis: "consent" | "contract" | "legitimate_interest";
  readonly visibility: VisibilityScope;
  readonly guardian_fields: readonly string[];
}

/** Only escape hatch — namespaced by plugin id. */
export type ExtMap = Record<PluginId, Record<string, unknown>>;

export interface ThreatDoc {
  readonly $schema?: string;
  readonly doc_id: `tdoc_${string}`;
  readonly schema: {
    readonly id: "stit.threatdoc";
    readonly major: 1;
    readonly minor: number;
    readonly compat: "1.x";
  };
  readonly revision: number;
  readonly snapshot_hash: Sha256Ref;
  readonly created_at: IsoDateTime;
  readonly updated_at: IsoDateTime;
  readonly subject: Subject;
  readonly signals: readonly Signal[];
  readonly entities: readonly Entity[];
  readonly observations: readonly Observation[];
  readonly hypotheses: readonly Hypothesis[];
  readonly verdict: Verdict;
  readonly patches: readonly DocEvent[];
  readonly plugins: readonly PluginRunRecord[];
  readonly privacy: PrivacyPolicy;
  readonly ext: ExtMap;
}

export type PluginRole = PluginRunRecord["role"];

export interface PluginManifest {
  readonly id: PluginId;
  readonly version: string;
  readonly schema_compat: "1.x";
  readonly role: PluginRole;
  readonly trust_tier: TrustTier;
  readonly execution: {
    readonly mode: "local_wasm" | "local_js" | "remote_http";
    readonly offline_capable: boolean;
    readonly timeout_ms: number;
    readonly fail_open: boolean;
    readonly circuit_breaker?: {
      readonly failure_threshold: number;
      readonly cooldown_sec: number;
    };
  };
  readonly inputs: {
    readonly signal_kinds: readonly string[];
    readonly requires_raw_redacted: boolean;
    readonly pii_policy: "none" | "fingerprints_only" | "redacted_text";
  };
  readonly capabilities: {
    readonly allowed_assert_codes: readonly string[];
    readonly allowed_evidence_groups: readonly string[];
    readonly can_upsert_entities: boolean;
  };
  readonly limits: {
    readonly max_observations_per_run: number;
    readonly max_payload_bytes: number;
    readonly rate_limit_rpm: number;
  };
  readonly integrity: {
    readonly owner: string;
    readonly signed_by: string;
    readonly sri_sha256?: Sha256Ref;
  };
}

/** Draft observation before host assigns id / trust_tier. */
export type DraftObservation = Omit<Observation, "id" | "plugin_id" | "source"> & {
  readonly source?: Partial<Observation["source"]>;
};

/**
 * Append-only plugin output. Host assigns obs ids, rewrites trust_tier from
 * manifest, then wires claim.from_observations before merging.
 */
export interface PluginResult {
  readonly plugin_id: PluginId;
  readonly plugin_version: string;
  readonly doc_id: `tdoc_${string}`;
  readonly status: "ok" | "partial" | "no_match" | "error";
  readonly latency_ms: number;
  readonly error_code?: string;
  readonly observations: readonly DraftObservation[];
  readonly claims_append?: readonly {
    readonly signal_id: `sig_${string}`;
    readonly claim: Omit<Claim, "from_observations"> & {
      readonly from_observations?: readonly string[];
    };
  }[];
  readonly signals_upsert?: readonly Omit<Signal, "risk" | "claims">[];
  readonly entities_upsert?: readonly Entity[];
  readonly ext_patch?: Record<string, unknown>;
}

/** Trust tiers allowed to write entity playbook contacts. */
export const PLAYBOOK_WRITE_TIERS: readonly TrustTier[] = [
  "official_authority",
  "core_rule",
];

export const POLICY_VERSION = "stit-policy@1.1.1";
export const SCHEMA_MINOR = 1;
export const DEFAULT_GUARDIAN_FIELDS = [
  "doc_id",
  "created_at",
  "subject.kind",
  "subject.channels",
  "verdict.band",
  "verdict.score",
  "verdict.type",
  "verdict.steps",
  "verdict.compromised",
] as const;
