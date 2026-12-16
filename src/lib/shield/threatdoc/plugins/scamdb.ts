/**
 * feed.scamdb — curated_feed enricher via scamdb.dev SK/CZ catalogues.
 * Phrase hits → PATTERN_MATCH; domain hits from example texts → DOMAIN_IN_BLOCKLIST.
 * Idempotency keys stay plugin-scoped so destroylist + scamdb can both fire.
 */

import { publicFingerprint, sha256Ref } from "../fingerprint.ts";
import type { HostPluginResult } from "../host.ts";
import { normalizeDomain, normalizePhrase, normalizeUrl } from "../normalize.ts";
import type { PluginManifest, ThreatDoc } from "../types.ts";
import {
  createLocalStorageScamdbCache,
  type ScamdbCacheStore,
  type ScamdbCatalogueIndex,
  type ScamdbDomainHit,
  type ScamdbPhraseHit,
} from "./scamdb-cache.ts";

export const SCAMDB_BASE = "https://scamdb.dev/v1";
export const SCAMDB_PLUGIN_ID = "feed.scamdb";
export const SCAMDB_VERSION = "1.0.0";
export const SCAMDB_COUNTRIES = ["sk", "cz"] as const;

/** News / publisher hosts that appear in sources — never treat as phishing IOCs. */
const PUBLISHER_SUFFIXES = [
  "teraz.sk",
  "noviny.sk",
  "pravda.sk",
  "sita.sk",
  "ta3.com",
  "startitup.sk",
  "touchit.sk",
  "aktuality.sk",
  "sme.sk",
  "denik.cz",
  "novinky.cz",
  "idnes.cz",
  "seznam.cz",
  "irozhlas.cz",
  "ct24.ceskatelevize.cz",
  "wikipedia.org",
  "scamdb.dev",
];

export const SCAMDB_MANIFEST: PluginManifest = {
  id: SCAMDB_PLUGIN_ID,
  version: SCAMDB_VERSION,
  schema_compat: "1.x",
  role: "enricher",
  trust_tier: "curated_feed",
  execution: {
    mode: "remote_http",
    offline_capable: true, // after first catalogue cache fill
    timeout_ms: 4000,
    fail_open: true,
    circuit_breaker: { failure_threshold: 5, cooldown_sec: 120 },
  },
  inputs: {
    signal_kinds: ["domain", "url", "phrase"],
    requires_raw_redacted: true,
    pii_policy: "redacted_text",
  },
  capabilities: {
    allowed_assert_codes: [
      "PATTERN_MATCH",
      "DOMAIN_IN_BLOCKLIST",
      "URL_IN_BLOCKLIST",
    ],
    allowed_evidence_groups: ["feed.scamdb"],
    can_upsert_entities: false,
  },
  limits: {
    max_observations_per_run: 8,
    max_payload_bytes: 2048,
    rate_limit_rpm: 30,
  },
  integrity: {
    owner: "scamdb.dev",
    signed_by: "stit-plugin-registry",
  },
};

export type ScamdbEnvelope<T> = {
  license?: string;
  attribution?: string;
  version?: string;
  data?: T;
};

export type ScamdbRawEntry = {
  id?: string;
  country?: string;
  status?: string;
  name?: Record<string, string>;
  phrases?: Record<string, string[]>;
  examples?: { text?: Record<string, string> }[];
  steps?: { text?: Record<string, string> }[];
  how?: Record<string, string>;
};

export type RunScamdbOptions = {
  fetchImpl?: typeof fetch;
  cache?: ScamdbCacheStore;
  nowMs?: number;
  countries?: readonly string[];
};

function isPublisher(domain: string): boolean {
  const d = domain.toLowerCase();
  return PUBLISHER_SUFFIXES.some(
    (suf) => d === suf || d.endsWith(`.${suf}`),
  );
}

function pickName(name: Record<string, string> | undefined, country: string): string {
  if (!name) return country;
  return name.sk || name.cs || name.en || Object.values(name)[0] || country;
}

function extractHostsFromText(text: string): string[] {
  const out: string[] = [];
  const urlRe = /https?:\/\/[^\s"'<>]+/gi;
  let m: RegExpExecArray | null;
  while ((m = urlRe.exec(text))) {
    try {
      const host = normalizeDomain(new URL(normalizeUrl(m[0])).hostname);
      if (host && !isPublisher(host)) out.push(host);
    } catch {
      /* ignore */
    }
  }
  return out;
}

/** Build searchable index from raw country catalogues. */
export function buildScamdbIndex(
  catalogues: { country: string; version: string; entries: ScamdbRawEntry[] }[],
  fetchedAt: number,
): ScamdbCatalogueIndex {
  const phrases: ScamdbPhraseHit[] = [];
  const domains: ScamdbDomainHit[] = [];
  const seenPhrase = new Set<string>();
  const seenDomain = new Set<string>();
  let version = "";

  for (const cat of catalogues) {
    version = cat.version || version;
    for (const entry of cat.entries) {
      if (!entry?.id || entry.status === "archived") continue;
      const scam_id = entry.id;
      const country = entry.country || cat.country;
      const name = pickName(entry.name, country);

      for (const list of Object.values(entry.phrases ?? {})) {
        for (const raw of list ?? []) {
          const phrase = normalizePhrase(raw);
          if (phrase.length < 8) continue;
          const key = `${scam_id}:${phrase}`;
          if (seenPhrase.has(key)) continue;
          seenPhrase.add(key);
          phrases.push({ scam_id, country, name, phrase });
        }
      }

      const blobs: string[] = [];
      for (const ex of entry.examples ?? []) {
        for (const t of Object.values(ex.text ?? {})) blobs.push(t);
      }
      for (const st of entry.steps ?? []) {
        for (const t of Object.values(st.text ?? {})) blobs.push(t);
      }
      for (const t of Object.values(entry.how ?? {})) blobs.push(t);

      for (const blob of blobs) {
        for (const domain of extractHostsFromText(blob)) {
          const key = `${scam_id}:${domain}`;
          if (seenDomain.has(key)) continue;
          seenDomain.add(key);
          domains.push({ scam_id, country, name, domain });
        }
      }
    }
  }

  return {
    version: version || "unknown",
    fetchedAt,
    countries: catalogues.map((c) => c.country),
    phrases,
    domains,
  };
}

async function fetchCatalogue(
  country: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<{ country: string; version: string; entries: ScamdbRawEntry[] }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(`${SCAMDB_BASE}/${country}/scams.json`, {
      method: "GET",
      signal: ctrl.signal,
      headers: { Accept: "application/json" },
    });
    if (!res.ok) throw new Error(`HTTP_${res.status}`);
    const body = (await res.json()) as ScamdbEnvelope<ScamdbRawEntry[]>;
    const entries = Array.isArray(body.data) ? body.data : [];
    return {
      country,
      version: body.version ?? "unknown",
      entries,
    };
  } finally {
    clearTimeout(timer);
  }
}

async function loadIndex(
  opts: RunScamdbOptions,
  nowMs: number,
): Promise<{ index: ScamdbCatalogueIndex; fromNetwork: boolean } | { error: string }> {
  const cache = opts.cache ?? createLocalStorageScamdbCache();
  const cached = cache.getCatalogue(nowMs);
  if (cached) return { index: cached, fromNetwork: false };

  const fetchImpl = opts.fetchImpl ?? fetch;
  const countries = opts.countries ?? SCAMDB_COUNTRIES;
  try {
    const catalogues = await Promise.all(
      countries.map((c) =>
        fetchCatalogue(c, fetchImpl, SCAMDB_MANIFEST.execution.timeout_ms),
      ),
    );
    const index = buildScamdbIndex(catalogues, nowMs);
    cache.setCatalogue(index);
    return { index, fromNetwork: true };
  } catch {
    return { error: "NETWORK" };
  }
}

function messageText(doc: ThreatDoc): string {
  const raw = doc.subject.raw_redacted ?? "";
  const phrases = doc.signals
    .filter((s) => s.kind === "phrase")
    .map((s) => s.value.display)
    .join(" ");
  return normalizePhrase(`${raw} ${phrases}`);
}

function domainsFromDoc(doc: ThreatDoc): { domain: string; signalId: `sig_${string}` }[] {
  const out: { domain: string; signalId: `sig_${string}` }[] = [];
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

function urlsFromDoc(doc: ThreatDoc): { href: string; signalId: `sig_${string}` }[] {
  const out: { href: string; signalId: `sig_${string}` }[] = [];
  for (const sig of doc.signals) {
    if (sig.kind !== "url") continue;
    const href = normalizeUrl(sig.value.normalized || sig.value.display);
    if (!href) continue;
    out.push({ href, signalId: sig.id });
  }
  return out;
}

function scorePhraseHit(message: string, phrase: string): number {
  if (!phrase || phrase.length < 8) return 0;
  if (message.includes(phrase)) return 1;
  // Token overlap — require ≥3 significant tokens
  const msgTokens = new Set(message.split(" ").filter((t) => t.length >= 3));
  const phraseTokens = phrase.split(" ").filter((t) => t.length >= 3);
  if (phraseTokens.length < 3) return 0;
  let hit = 0;
  for (const t of phraseTokens) if (msgTokens.has(t)) hit += 1;
  const ratio = hit / phraseTokens.length;
  return ratio >= 0.7 ? ratio : 0;
}

/**
 * Match doc against scamdb SK/CZ catalogues (cached). Fail-open on network.
 */
export async function runScamdb(
  doc: ThreatDoc,
  opts: RunScamdbOptions = {},
): Promise<HostPluginResult> {
  const wallStart = Date.now();
  const nowMs = opts.nowMs ?? wallStart;
  const loaded = await loadIndex(opts, nowMs);

  if ("error" in loaded) {
    return {
      plugin_id: SCAMDB_PLUGIN_ID,
      plugin_version: SCAMDB_VERSION,
      doc_id: doc.doc_id,
      status: "error",
      latency_ms: Math.max(0, Date.now() - wallStart),
      error_code: loaded.error,
      observations: [],
    };
  }

  const { index } = loaded;
  const message = messageText(doc);
  const at = new Date(nowMs).toISOString();
  const observations: HostPluginResult["observations"] = [];
  const feedSnap = sha256Ref(
    JSON.stringify({ v: index.version, c: index.countries }),
  );

  // Phrase / pattern hits
  const phraseHits: { hit: ScamdbPhraseHit; score: number }[] = [];
  for (const hit of index.phrases) {
    const score = scorePhraseHit(message, hit.phrase);
    if (score > 0) phraseHits.push({ hit, score });
  }
  phraseHits.sort((a, b) => b.score - a.score);
  const bestByScam = new Map<string, (typeof phraseHits)[number]>();
  for (const row of phraseHits) {
    if (!bestByScam.has(row.hit.scam_id)) bestByScam.set(row.hit.scam_id, row);
  }

  for (const row of [...bestByScam.values()].slice(0, 3)) {
    const fp = publicFingerprint("phrase", row.hit.phrase.slice(0, 80));
    observations.push({
      at,
      ttl_sec: 2_592_000,
      source: {
        system: "scamdb.dev",
        version: index.version,
        feed_snapshot: feedSnap,
      },
      assert: {
        code: "PATTERN_MATCH",
        polarity: "malicious",
        severity: Math.min(0.9, 0.62 + row.score * 0.25),
        evidence_group: "feed.scamdb",
        payload: {
          scam_id: row.hit.scam_id,
          country: row.hit.country,
          name: row.hit.name.slice(0, 160),
          phrase: row.hit.phrase.slice(0, 120),
          match_score: Number(row.score.toFixed(3)),
          source: "scamdb.dev/catalogue",
        },
      },
      targets: [`sig_phrase_${fp.slice("sha256:".length, "sha256:".length + 12)}`],
      reliability: 0.82,
      idempotency_key: `${SCAMDB_PLUGIN_ID}:PATTERN_MATCH:${row.hit.scam_id}`,
    });
  }

  // Domain hits from example/how texts (rare; kept for dual-feed domain overlap)
  const docDomains = domainsFromDoc(doc);
  for (const target of docDomains) {
    const hits = index.domains.filter((d) => d.domain === target.domain);
    if (!hits.length) continue;
    const hit = hits[0]!;
    observations.push({
      at,
      ttl_sec: 2_592_000,
      source: {
        system: "scamdb.dev",
        version: index.version,
        feed_snapshot: feedSnap,
      },
      assert: {
        code: "DOMAIN_IN_BLOCKLIST",
        polarity: "malicious",
        severity: 0.78,
        evidence_group: "feed.scamdb",
        payload: {
          domain: target.domain,
          scam_id: hit.scam_id,
          country: hit.country,
          name: hit.name.slice(0, 160),
          source: "scamdb.dev/catalogue",
        },
      },
      targets: [target.signalId],
      reliability: 0.8,
      idempotency_key: `${SCAMDB_PLUGIN_ID}:DOMAIN_IN_BLOCKLIST:${target.signalId}`,
    });
  }

  // URL hits — host of URL signal equals indexed domain
  for (const url of urlsFromDoc(doc)) {
    let host = "";
    try {
      host = normalizeDomain(new URL(url.href).hostname);
    } catch {
      continue;
    }
    const hit = index.domains.find((d) => d.domain === host);
    if (!hit) continue;
    observations.push({
      at,
      ttl_sec: 2_592_000,
      source: {
        system: "scamdb.dev",
        version: index.version,
        feed_snapshot: feedSnap,
      },
      assert: {
        code: "URL_IN_BLOCKLIST",
        polarity: "malicious",
        severity: 0.8,
        evidence_group: "feed.scamdb",
        payload: {
          url: url.href.slice(0, 200),
          domain: host,
          scam_id: hit.scam_id,
          country: hit.country,
          source: "scamdb.dev/catalogue",
        },
      },
      targets: [url.signalId],
      reliability: 0.8,
      idempotency_key: `${SCAMDB_PLUGIN_ID}:URL_IN_BLOCKLIST:${url.signalId}`,
    });
  }

  const capped = observations.slice(
    0,
    SCAMDB_MANIFEST.limits.max_observations_per_run,
  );
  const latency_ms = Math.max(0, Date.now() - wallStart);

  if (!capped.length) {
    return {
      plugin_id: SCAMDB_PLUGIN_ID,
      plugin_version: SCAMDB_VERSION,
      doc_id: doc.doc_id,
      status: "no_match",
      latency_ms,
      observations: [],
      ext_patch: {
        dataset_version: index.version,
        countries: index.countries,
      },
    };
  }

  return {
    plugin_id: SCAMDB_PLUGIN_ID,
    plugin_version: SCAMDB_VERSION,
    doc_id: doc.doc_id,
    status: "ok",
    latency_ms,
    observations: capped,
    ext_patch: {
      dataset_version: index.version,
      countries: index.countries,
      hits: capped.length,
    },
  };
}
