/**
 * Optional remote enrichers after threatDocFromText.
 * Fail-open: network errors leave the base doc intact (+ plugin error record).
 * Order: feed.destroylist → feed.scamdb (independent evidence groups).
 */

import { PluginHost } from "./host.ts";
import {
  DESTROYLIST_MANIFEST,
  runDestroyList,
  type RunDestroyListOptions,
} from "./plugins/destroylist.ts";
import type { DestroyListCacheStore } from "./plugins/destroylist-cache.ts";
import {
  SCAMDB_MANIFEST,
  runScamdb,
  type RunScamdbOptions,
} from "./plugins/scamdb.ts";
import type { ScamdbCacheStore } from "./plugins/scamdb-cache.ts";
import type { ThreatDoc } from "./types.ts";

export type EnrichOptions = {
  fetchImpl?: typeof fetch;
  nowMs?: number;
  /** Skip all remote enrichers. */
  skipRemote?: boolean;
  /** Skip only destroylist. */
  skipDestroyList?: boolean;
  /** Skip only scamdb. */
  skipScamdb?: boolean;
  destroyListCache?: DestroyListCacheStore;
  scamdbCache?: ScamdbCacheStore;
  maxDomains?: number;
  scamdbCountries?: readonly string[];
};

function applyFailOpen(
  host: PluginHost,
  doc: ThreatDoc,
  plugin: { id: string; version: string },
  nowMs: number,
  error_code: string,
): ThreatDoc {
  return host.applyResult(
    doc,
    {
      plugin_id: plugin.id,
      plugin_version: plugin.version,
      doc_id: doc.doc_id,
      status: "error",
      latency_ms: 0,
      error_code,
      observations: [],
    },
    nowMs,
  ).doc;
}

/**
 * Run remote enrichers and merge via PluginHost.
 * UI CheckRecord score is never updated here.
 */
export async function enrichThreatDoc(
  doc: ThreatDoc,
  opts: EnrichOptions = {},
): Promise<ThreatDoc> {
  if (opts.skipRemote) return doc;

  const host = new PluginHost();
  host.register(DESTROYLIST_MANIFEST);
  host.register(SCAMDB_MANIFEST);
  const nowMs = opts.nowMs ?? Date.now();
  let next = doc;

  if (!opts.skipDestroyList) {
    const destroyOpts: RunDestroyListOptions = {
      fetchImpl: opts.fetchImpl,
      cache: opts.destroyListCache,
      nowMs,
      maxDomains: opts.maxDomains,
    };
    try {
      const result = await runDestroyList(next, destroyOpts);
      next = host.applyResult(next, result, nowMs).doc;
    } catch {
      next = applyFailOpen(
        host,
        next,
        DESTROYLIST_MANIFEST,
        nowMs,
        "ENRICH_THROW",
      );
    }
  }

  if (!opts.skipScamdb) {
    const scamOpts: RunScamdbOptions = {
      fetchImpl: opts.fetchImpl,
      cache: opts.scamdbCache,
      nowMs,
      countries: opts.scamdbCountries,
    };
    try {
      const result = await runScamdb(next, scamOpts);
      next = host.applyResult(next, result, nowMs).doc;
    } catch {
      next = applyFailOpen(host, next, SCAMDB_MANIFEST, nowMs, "ENRICH_THROW");
    }
  }

  return next;
}
