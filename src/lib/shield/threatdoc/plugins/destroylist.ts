/**
 * feed.destroylist — curated_feed enricher via Destroy API /v1/check.
 * Caches per-domain verdicts in localStorage; never crashes the kontrola path.
 */

import { newSignalId, publicFingerprint, sha256Ref } from "../fingerprint.ts";
import type { HostPluginResult } from "../host.ts";
import { NORM_V1, normalizeDomain } from "../normalize.ts";
import type { PluginManifest, ThreatDoc } from "../types.ts";
import {
  createLocalStorageDestroyListCache,
  type DestroyListCacheEntry,
  type DestroyListCacheStore,
} from "./destroylist-cache.ts";

export const DESTROYLIST_API = "https://api.destroy.tools/v1/check";
export const DESTROYLIST_PLUGIN_ID = "feed.destroylist";
export const DESTROYLIST_VERSION = "1.0.0";

export const DESTROYLIST_MANIFEST: PluginManifest = {
  id: DESTROYLIST_PLUGIN_ID,
  version: DESTROYLIST_VERSION,
  schema_compat: "1.x",
  role: "enricher",
  trust_tier: "curated_feed",
  execution: {
    mode: "remote_http",
    offline_capable: false,
    timeout_ms: 3500,
    fail_open: true,
    circuit_breaker: { failure_threshold: 5, cooldown_sec: 120 },
  },
  inputs: {
    signal_kinds: ["domain", "url"],
    requires_raw_redacted: false,
    pii_policy: "fingerprints_only",
  },
  capabilities: {
    allowed_assert_codes: ["DOMAIN_IN_BLOCKLIST"],
    allowed_evidence_groups: ["feed.destroylist"],
    can_upsert_entities: false,
  },
  limits: {
    max_observations_per_run: 10,
    max_payload_bytes: 2048,
    rate_limit_rpm: 60,
  },
  integrity: {
    owner: "phishdestroy",
    signed_by: "stit-plugin-registry",
  },
};

export type DestroyCheckResponse = {
  domain?: string;
  threat?: boolean;
  whitelisted?: boolean;
  matched_domain?: string;
  lists?: Record<string, boolean>;
  severity?: string;
  risk_score?: number;
  listed_since?: string | null;
  checked_at?: string;
  error?: string;
};

export type RunDestroyListOptions = {
  fetchImpl?: typeof fetch;
  cache?: DestroyListCacheStore;
  nowMs?: number;
  /** Max concurrent domain lookups per run. */
  maxDomains?: number;
};

type DomainTarget = {
  domain: string;
  signalId: `sig_${string}`;
};

function domainsFromDoc(doc: ThreatDoc): DomainTarget[] {
  const out: DomainTarget[] = [];
  const seen = new Set<string>();
  for (const sig of doc.signals) {
    if (sig.kind !== "domain") continue;
    const domain = normalizeDomain(sig.value.normalized || sig.value.display);
    if (!domain || seen.has(domain)) continue;
    seen.add(domain);
    out.push({ domain, signalId: sig.id });
  }
  return out;
}

function severityScore(entry: DestroyListCacheEntry): number {
  if (typeof entry.risk_score === "number") {
    return Math.min(0.95, Math.max(0.55, entry.risk_score / 100));
  }
  if (entry.severity === "critical") return 0.92;
  if (entry.severity === "high") return 0.85;
  if (entry.severity === "medium") return 0.72;
  return 0.8;
}

function entryFromResponse(
  domain: string,
  body: DestroyCheckResponse,
  nowMs: number,
): DestroyListCacheEntry {
  return {
    domain,
    threat: body.threat === true,
    matched_domain: body.matched_domain,
    lists: body.lists,
    severity: body.severity,
    risk_score: body.risk_score,
    listed_since: body.listed_since,
    checked_at: body.checked_at ?? new Date(nowMs).toISOString(),
    fetchedAt: nowMs,
  };
}

async function fetchCheck(
  domain: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  nowMs: number,
): Promise<DestroyListCacheEntry> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const url = `${DESTROYLIST_API}?domain=${encodeURIComponent(domain)}`;
    const res = await fetchImpl(url, {
      method: "GET",
      signal: ctrl.signal,
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      throw new Error(`HTTP_${res.status}`);
    }
    const body = (await res.json()) as DestroyCheckResponse;
    if (typeof body.threat !== "boolean") {
      throw new Error("BAD_PAYLOAD");
    }
    return entryFromResponse(domain, body, nowMs);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Look up domain signals against DestroyList (API + cache).
 * Offline / network errors → status error|partial, never throw.
 */
export async function runDestroyList(
  doc: ThreatDoc,
  opts: RunDestroyListOptions = {},
): Promise<HostPluginResult> {
  const wallStart = Date.now();
  const nowMs = opts.nowMs ?? wallStart;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const cache = opts.cache ?? createLocalStorageDestroyListCache();
  const maxDomains = opts.maxDomains ?? 5;
  const targets = domainsFromDoc(doc).slice(0, maxDomains);

  if (targets.length === 0) {
    return {
      plugin_id: DESTROYLIST_PLUGIN_ID,
      plugin_version: DESTROYLIST_VERSION,
      doc_id: doc.doc_id,
      status: "no_match",
      latency_ms: Math.max(0, Date.now() - wallStart),
      observations: [],
    };
  }

  const observations: HostPluginResult["observations"] = [];
  const signals_upsert: NonNullable<HostPluginResult["signals_upsert"]> = [];
  const claims_append: NonNullable<HostPluginResult["claims_append"]> = [];
  let networkErrors = 0;
  let hits = 0;

  for (const target of targets) {
    let entry = cache.get(target.domain, nowMs);
    if (!entry) {
      try {
        entry = await fetchCheck(
          target.domain,
          fetchImpl,
          DESTROYLIST_MANIFEST.execution.timeout_ms,
          nowMs,
        );
        cache.set(entry);
      } catch {
        networkErrors += 1;
        continue;
      }
    }

    if (!entry.threat) continue;
    hits += 1;

    const at = new Date(nowMs).toISOString();
    const matched = entry.matched_domain ?? target.domain;
    const fp = publicFingerprint("domain", matched);
    const sigId =
      matched === target.domain
        ? target.signalId
        : newSignalId("domain", fp.slice("sha256:".length));

    if (matched !== target.domain && !doc.signals.some((s) => s.id === sigId)) {
      signals_upsert.push({
        id: sigId,
        kind: "domain",
        value: {
          display: matched,
          normalized: matched,
          norm_version: NORM_V1,
          fingerprint: fp,
        },
        temporal: { first_seen: at, last_seen: at, ttl_sec: 604800 },
        relations: [],
      });
    }

    const feedSnap = sha256Ref(
      JSON.stringify({
        d: matched,
        lists: entry.lists ?? {},
        at: entry.checked_at,
      }),
    );

    observations.push({
      at,
      ttl_sec: 7_776_000,
      source: {
        system: "destroy.tools",
        version: DESTROYLIST_VERSION,
        feed_snapshot: feedSnap,
      },
      assert: {
        code: "DOMAIN_IN_BLOCKLIST",
        polarity: "malicious",
        severity: severityScore(entry),
        evidence_group: "feed.destroylist",
        payload: {
          domain: target.domain,
          matched_domain: matched,
          lists: Object.entries(entry.lists ?? {})
            .filter(([, on]) => on)
            .map(([name]) => name),
          severity: entry.severity ?? null,
          risk_score: entry.risk_score ?? null,
          listed_since: entry.listed_since ?? null,
          source: "destroy.tools/v1/check",
        },
      },
      targets: [sigId],
      reliability: 0.88,
      idempotency_key: `${DESTROYLIST_PLUGIN_ID}:DOMAIN_IN_BLOCKLIST:${sigId}`,
    });

    claims_append.push({
      signal_id: sigId,
      claim: {
        predicate: "listed_in",
        polarity: "malicious",
        object: {
          kind: "blocklist",
          id: "destroylist.primary",
          label: "DestroyList",
        },
        weight: 0.9,
        asserted_at: at,
      },
    });
  }

  const latency_ms = Math.max(0, Date.now() - wallStart);

  if (hits === 0 && networkErrors === targets.length) {
    return {
      plugin_id: DESTROYLIST_PLUGIN_ID,
      plugin_version: DESTROYLIST_VERSION,
      doc_id: doc.doc_id,
      status: "error",
      latency_ms,
      error_code: "NETWORK",
      observations: [],
    };
  }

  if (hits === 0 && networkErrors > 0) {
    return {
      plugin_id: DESTROYLIST_PLUGIN_ID,
      plugin_version: DESTROYLIST_VERSION,
      doc_id: doc.doc_id,
      status: "partial",
      latency_ms,
      error_code: "PARTIAL_NETWORK",
      observations: [],
    };
  }

  if (hits === 0) {
    return {
      plugin_id: DESTROYLIST_PLUGIN_ID,
      plugin_version: DESTROYLIST_VERSION,
      doc_id: doc.doc_id,
      status: "no_match",
      latency_ms,
      observations: [],
    };
  }

  return {
    plugin_id: DESTROYLIST_PLUGIN_ID,
    plugin_version: DESTROYLIST_VERSION,
    doc_id: doc.doc_id,
    status: networkErrors > 0 ? "partial" : "ok",
    latency_ms,
    error_code: networkErrors > 0 ? "PARTIAL_NETWORK" : undefined,
    observations,
    signals_upsert: signals_upsert.length ? signals_upsert : undefined,
    claims_append: claims_append.length ? claims_append : undefined,
  };
}
