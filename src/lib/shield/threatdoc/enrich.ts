/**
 * Optional remote enrichers after threatDocFromText.
 * Fail-open: network errors leave the base doc intact (+ plugin error record).
 */

import { PluginHost } from "./host.ts";
import {
  DESTROYLIST_MANIFEST,
  runDestroyList,
  type RunDestroyListOptions,
} from "./plugins/destroylist.ts";
import type { ThreatDoc } from "./types.ts";

export type EnrichOptions = RunDestroyListOptions & {
  /** Skip remote enrichers (tests / offline). Default false. */
  skipRemote?: boolean;
};

/**
 * Run feed.destroylist against domain signals and merge via PluginHost.
 * UI CheckRecord score is never updated here.
 */
export async function enrichThreatDoc(
  doc: ThreatDoc,
  opts: EnrichOptions = {},
): Promise<ThreatDoc> {
  if (opts.skipRemote) return doc;

  const host = new PluginHost();
  host.register(DESTROYLIST_MANIFEST);
  const nowMs = opts.nowMs ?? Date.now();

  try {
    const result = await runDestroyList(doc, opts);
    return host.applyResult(doc, result, nowMs).doc;
  } catch {
    // Absolute fail-open — should be rare (runDestroyList already catches network).
    return host.applyResult(
      doc,
      {
        plugin_id: DESTROYLIST_MANIFEST.id,
        plugin_version: DESTROYLIST_MANIFEST.version,
        doc_id: doc.doc_id,
        status: "error",
        latency_ms: 0,
        error_code: "ENRICH_THROW",
        observations: [],
      },
      nowMs,
    ).doc;
  }
}
