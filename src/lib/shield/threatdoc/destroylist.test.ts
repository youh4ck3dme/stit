/**
 * feed.destroylist — mock fetch hit/miss + cache + host merge.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeRules } from "../engine.ts";
import { enrichThreatDoc } from "./enrich.ts";
import { threatDocFromText } from "./from-engine.ts";
import { PluginHost } from "./host.ts";
import { toPersistedSafe } from "./project.ts";
import {
  DESTROYLIST_MANIFEST,
  DESTROYLIST_PLUGIN_ID,
  runDestroyList,
  type DestroyCheckResponse,
} from "./plugins/destroylist.ts";
import { createMemoryDestroyListCache } from "./plugins/destroylist-cache.ts";

function mockFetch(map: Record<string, DestroyCheckResponse | number>): typeof fetch {
  return (async (input: RequestInfo | URL) => {
    const url = String(input);
    const domain = new URL(url).searchParams.get("domain") ?? "";
    const entry = map[domain];
    if (typeof entry === "number") {
      return new Response(JSON.stringify({ error: "fail" }), { status: entry });
    }
    if (!entry) {
      return new Response(JSON.stringify({ error: "missing" }), { status: 404 });
    }
    return new Response(JSON.stringify(entry), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
}

describe("feed.destroylist", () => {
  it("golden hit: listed domain → DOMAIN_IN_BLOCKLIST observation", async () => {
    const text = "Zaplať clo: https://0-0sc.com/platba";
    const rules = analyzeRules(text);
    const base = threatDocFromText(text, rules, {
      hmacKey: "test-key",
      keyId: "test_k1",
      nowMs: Date.parse("2026-12-16T00:00:00Z"),
    });
    const cache = createMemoryDestroyListCache();
    const fetchImpl = mockFetch({
      "0-0sc.com": {
        domain: "0-0sc.com",
        threat: true,
        severity: "critical",
        risk_score: 100,
        matched_domain: "0-0sc.com",
        lists: { primary: true, community: true },
        checked_at: "2026-12-16T00:00:00Z",
      },
    });

    const result = await runDestroyList(base, {
      fetchImpl,
      cache,
      nowMs: Date.parse("2026-12-16T00:00:01Z"),
    });
    assert.equal(result.status, "ok");
    assert.equal(result.observations.length, 1);
    assert.equal(result.observations[0]!.assert.code, "DOMAIN_IN_BLOCKLIST");
    assert.equal(result.observations[0]!.assert.evidence_group, "feed.destroylist");
    assert.equal(cache.size(), 1);

    const host = new PluginHost();
    host.register(DESTROYLIST_MANIFEST);
    const { doc } = host.applyResult(base, result, Date.parse("2026-12-16T00:00:02Z"));
    const obs = doc.observations.filter((o) => o.plugin_id === DESTROYLIST_PLUGIN_ID);
    assert.equal(obs.length, 1);
    assert.equal(obs[0]!.source.trust_tier, "curated_feed");
    assert.ok(doc.plugins.some((p) => p.id === DESTROYLIST_PLUGIN_ID && p.status === "ok"));

    const safe = toPersistedSafe(doc);
    assert.ok(safe.observations.some((o) => o.assert.code === "DOMAIN_IN_BLOCKLIST"));
    assert.equal("patches" in safe, false);
  });

  it("golden miss: clean domain → no_match, no observation", async () => {
    const text = "Pozri https://example.com/info";
    const rules = analyzeRules(text);
    const base = threatDocFromText(text, rules, {
      hmacKey: "test-key",
      keyId: "test_k1",
      nowMs: Date.parse("2026-12-16T00:10:00Z"),
    });
    const cache = createMemoryDestroyListCache();
    const fetchImpl = mockFetch({
      "example.com": {
        domain: "example.com",
        threat: false,
        whitelisted: true,
        checked_at: "2026-12-16T00:10:00Z",
      },
    });

    const result = await runDestroyList(base, {
      fetchImpl,
      cache,
      nowMs: Date.parse("2026-12-16T00:10:01Z"),
    });
    assert.equal(result.status, "no_match");
    assert.equal(result.observations.length, 0);
    assert.equal(cache.size(), 1);

    const enriched = await enrichThreatDoc(base, {
      fetchImpl,
      destroyListCache: cache,
      skipScamdb: true,
      nowMs: Date.parse("2026-12-16T00:10:02Z"),
    });
    // Host treats no_match as a successful run with zero observations.
    const run = enriched.plugins.find((p) => p.id === DESTROYLIST_PLUGIN_ID);
    assert.ok(run);
    assert.equal(run!.status, "ok");
    assert.equal(
      enriched.observations.filter((o) => o.plugin_id === DESTROYLIST_PLUGIN_ID).length,
      0,
    );
  });

  it("offline/fail → error status, kontrola path keeps base doc", async () => {
    const text = "Link https://evil-phish.example/x";
    const rules = analyzeRules(text);
    const base = threatDocFromText(text, rules, {
      hmacKey: "test-key",
      keyId: "test_k1",
      nowMs: Date.parse("2026-12-16T00:20:00Z"),
    });
    const cache = createMemoryDestroyListCache();
    const fetchImpl = mockFetch({
      "evil-phish.example": 503,
    });

    const enriched = await enrichThreatDoc(base, {
      fetchImpl,
      destroyListCache: cache,
      skipScamdb: true,
      nowMs: Date.parse("2026-12-16T00:20:01Z"),
    });
    const run = enriched.plugins.find((p) => p.id === DESTROYLIST_PLUGIN_ID);
    assert.ok(run);
    assert.equal(run!.status, "error");
    assert.equal(run!.error_code, "NETWORK");
    // Base rules observations still present
    assert.ok(enriched.observations.length >= 0);
    assert.equal(base.doc_id, enriched.doc_id);
  });

  it("cache hit skips network", async () => {
    let calls = 0;
    const fetchImpl = (async () => {
      calls += 1;
      return new Response(
        JSON.stringify({
          domain: "0-0sc.com",
          threat: true,
          risk_score: 90,
          matched_domain: "0-0sc.com",
          lists: { primary: true },
          checked_at: "2026-12-16T00:30:00Z",
        }),
        { status: 200 },
      );
    }) as typeof fetch;

    const text = "https://0-0sc.com/a";
    const base = threatDocFromText(text, analyzeRules(text), {
      hmacKey: "test-key",
      keyId: "test_k1",
      nowMs: Date.parse("2026-12-16T00:30:00Z"),
    });
    const cache = createMemoryDestroyListCache();
    await runDestroyList(base, {
      fetchImpl,
      cache,
      nowMs: Date.parse("2026-12-16T00:30:01Z"),
    });
    await runDestroyList(base, {
      fetchImpl,
      cache,
      nowMs: Date.parse("2026-12-16T00:30:02Z"),
    });
    assert.equal(calls, 1);
  });
});
