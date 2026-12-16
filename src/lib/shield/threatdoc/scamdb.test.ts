/**
 * feed.scamdb — mock catalogue hit/miss + dual-feed evidence separation.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeRules } from "../engine.ts";
import { enrichThreatDoc } from "./enrich.ts";
import { threatDocFromText } from "./from-engine.ts";
import { PluginHost } from "./host.ts";
import { toPersistedSafe } from "./project.ts";
import { createMemoryDestroyListCache } from "./plugins/destroylist-cache.ts";
import {
  SCAMDB_MANIFEST,
  SCAMDB_PLUGIN_ID,
  buildScamdbIndex,
  runScamdb,
} from "./plugins/scamdb.ts";
import { createMemoryScamdbCache } from "./plugins/scamdb-cache.ts";

function catalogueFetch(map: Record<string, unknown>): typeof fetch {
  return (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/sk/scams.json")) {
      return new Response(JSON.stringify(map.sk), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.includes("/cz/scams.json")) {
      return new Response(JSON.stringify(map.cz), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    // destroylist check — default miss so enrich can chain
    if (url.includes("api.destroy.tools")) {
      const domain = new URL(url).searchParams.get("domain") ?? "";
      return new Response(
        JSON.stringify({
          domain,
          threat: domain === "phish-scamdb.example",
          matched_domain: domain,
          lists: domain === "phish-scamdb.example" ? { primary: true } : {},
          checked_at: "2026-12-16T01:00:00Z",
        }),
        { status: 200 },
      );
    }
    return new Response(JSON.stringify({ error: "missing" }), { status: 404 });
  }) as typeof fetch;
}

const FIXTURE_SK = {
  license: "CC BY 4.0",
  attribution: "scamdb.dev · CC BY 4.0",
  version: "test-sk",
  data: [
    {
      id: "sk/ahoj-mami-new-number",
      country: "sk",
      status: "active",
      name: { sk: "Ahoj mami nové číslo", en: "Hi mum new number" },
      phrases: {
        sk: [
          "ahoj mami nové číslo",
          "rozbil sa mi mobil pošli peniaze",
          "syn nové číslo whatsapp platba",
        ],
        en: ["hi mum new number", "broken phone send money"],
      },
      examples: [
        {
          text: {
            sk: "Ahoj mami, rozbil sa mi mobil, toto je nové číslo, pošli 200 EUR na https://phish-scamdb.example/pay",
          },
        },
      ],
      how: { sk: "Prosba o peniaze z nového čísla." },
      steps: [],
    },
  ],
};

const FIXTURE_CZ = {
  license: "CC BY 4.0",
  attribution: "scamdb.dev · CC BY 4.0",
  version: "test-cz",
  data: [
    {
      id: "cz/parcel-fee",
      country: "cz",
      status: "active",
      name: { cs: "Poplatek za balík", en: "Parcel fee" },
      phrases: {
        cs: ["doplaťte clo zásilka odkaz", "balík držen ve skladu poplatek"],
        en: ["pay customs fee parcel link"],
      },
      examples: [],
      how: {},
      steps: [],
    },
  ],
};

describe("feed.scamdb", () => {
  it("golden hit: family phrase → PATTERN_MATCH with feed.scamdb", async () => {
    const text =
      "Ahoj mami, rozbil sa mi mobil, toto je moje nové číslo, pošli 200 EUR.";
    const base = threatDocFromText(text, analyzeRules(text), {
      hmacKey: "test-key",
      keyId: "test_k1",
      nowMs: Date.parse("2026-12-16T01:00:00Z"),
      storeRawText: true,
    });
    const cache = createMemoryScamdbCache();
    const fetchImpl = catalogueFetch({ sk: FIXTURE_SK, cz: FIXTURE_CZ });

    const result = await runScamdb(base, {
      fetchImpl,
      cache,
      nowMs: Date.parse("2026-12-16T01:00:01Z"),
    });
    assert.equal(result.status, "ok");
    assert.ok(result.observations.some((o) => o.assert.code === "PATTERN_MATCH"));
    assert.ok(
      result.observations.every((o) => o.assert.evidence_group === "feed.scamdb"),
    );

    const host = new PluginHost();
    host.register(SCAMDB_MANIFEST);
    const { doc } = host.applyResult(
      base,
      result,
      Date.parse("2026-12-16T01:00:02Z"),
    );
    const obs = doc.observations.filter((o) => o.plugin_id === SCAMDB_PLUGIN_ID);
    assert.ok(obs.length >= 1);
    assert.equal(obs[0]!.source.trust_tier, "curated_feed");
    assert.ok(
      obs.some((o) => o.idempotency_key.startsWith("feed.scamdb:PATTERN_MATCH:")),
    );
  });

  it("golden miss: benign text → no_match", async () => {
    const text = "Ahoj, stretneme sa zajtra o piatej pri knižnici.";
    const base = threatDocFromText(text, analyzeRules(text), {
      hmacKey: "test-key",
      keyId: "test_k1",
      nowMs: Date.parse("2026-12-16T01:10:00Z"),
      storeRawText: true,
    });
    const cache = createMemoryScamdbCache();
    const result = await runScamdb(base, {
      fetchImpl: catalogueFetch({ sk: FIXTURE_SK, cz: FIXTURE_CZ }),
      cache,
      nowMs: Date.parse("2026-12-16T01:10:01Z"),
    });
    assert.equal(result.status, "no_match");
    assert.equal(result.observations.length, 0);
  });

  it("domain overlap keeps separate evidence_group / idempotency from destroylist", async () => {
    const text =
      "Ahoj mami, rozbil sa mi mobil, pošli 200 EUR na https://phish-scamdb.example/pay";
    const base = threatDocFromText(text, analyzeRules(text), {
      hmacKey: "test-key",
      keyId: "test_k1",
      nowMs: Date.parse("2026-12-16T01:20:00Z"),
      storeRawText: true,
    });

    const enriched = await enrichThreatDoc(base, {
      fetchImpl: catalogueFetch({ sk: FIXTURE_SK, cz: FIXTURE_CZ }),
      destroyListCache: createMemoryDestroyListCache(),
      scamdbCache: createMemoryScamdbCache(),
      nowMs: Date.parse("2026-12-16T01:20:01Z"),
    });

    const destroyObs = enriched.observations.filter(
      (o) => o.plugin_id === "feed.destroylist",
    );
    const scamObs = enriched.observations.filter(
      (o) => o.plugin_id === SCAMDB_PLUGIN_ID,
    );
    assert.ok(destroyObs.length >= 1, "destroylist should hit phish domain");
    assert.ok(scamObs.length >= 1, "scamdb should match phrase and/or domain");
    assert.ok(destroyObs.every((o) => o.assert.evidence_group === "feed.destroylist"));
    assert.ok(scamObs.every((o) => o.assert.evidence_group === "feed.scamdb"));

    const keys = new Set(enriched.observations.map((o) => o.idempotency_key));
    assert.equal(keys.size, enriched.observations.length);

    const safe = toPersistedSafe(enriched);
    assert.ok(safe.observations.some((o) => o.plugin_id === "feed.destroylist"));
    assert.ok(safe.observations.some((o) => o.plugin_id === SCAMDB_PLUGIN_ID));
  });

  it("offline catalogue fetch → error, base doc preserved", async () => {
    const text = "Ahoj mami nové číslo";
    const base = threatDocFromText(text, analyzeRules(text), {
      hmacKey: "test-key",
      keyId: "test_k1",
      nowMs: Date.parse("2026-12-16T01:30:00Z"),
      storeRawText: true,
    });
    const fetchImpl = (async () =>
      new Response("nope", { status: 503 })) as typeof fetch;
    const enriched = await enrichThreatDoc(base, {
      fetchImpl,
      destroyListCache: createMemoryDestroyListCache(),
      scamdbCache: createMemoryScamdbCache(),
      skipDestroyList: true,
      nowMs: Date.parse("2026-12-16T01:30:01Z"),
    });
    const run = enriched.plugins.find((p) => p.id === SCAMDB_PLUGIN_ID);
    assert.ok(run);
    assert.equal(run!.status, "error");
    assert.equal(enriched.doc_id, base.doc_id);
  });

  it("buildScamdbIndex extracts phishing host from examples, skips publishers", () => {
    const index = buildScamdbIndex(
      [
        {
          country: "sk",
          version: "t",
          entries: [
            {
              id: "sk/x",
              country: "sk",
              status: "active",
              name: { sk: "X" },
              phrases: { sk: ["dlha fraza na testovanie podvodu"] },
              examples: [
                {
                  text: {
                    sk: "klikni https://evil-demo.top/x a citaj https://www.teraz.sk/clanok",
                  },
                },
              ],
            },
          ],
        },
      ],
      Date.now(),
    );
    assert.ok(index.domains.some((d) => d.domain === "evil-demo.top"));
    assert.ok(!index.domains.some((d) => d.domain.includes("teraz.sk")));
  });
});
