/**
 * Cached scamdb.dev catalogue index (SK/CZ) in localStorage — TTL + size budget.
 */

export const SCAMDB_CACHE_KEY = "stit.scamdb.v1";
/** Full catalogue refresh cadence. */
export const SCAMDB_CATALOGUE_TTL_MS = 24 * 60 * 60 * 1000;
/** Soft budget on indexed phrase+domain rows. */
export const SCAMDB_INDEX_BUDGET = 2_000;

export type ScamdbPhraseHit = {
  scam_id: string;
  country: string;
  name: string;
  phrase: string;
};

export type ScamdbDomainHit = {
  scam_id: string;
  country: string;
  name: string;
  domain: string;
};

export type ScamdbCatalogueIndex = {
  version: string;
  fetchedAt: number;
  countries: string[];
  phrases: ScamdbPhraseHit[];
  domains: ScamdbDomainHit[];
};

type CacheBlob = {
  v: 1;
  catalogue: ScamdbCatalogueIndex | null;
};

export type ScamdbCacheStore = {
  getCatalogue(nowMs?: number): ScamdbCatalogueIndex | undefined;
  setCatalogue(index: ScamdbCatalogueIndex): void;
  clear(): void;
};

function readBlob(): CacheBlob {
  if (typeof localStorage === "undefined") return { v: 1, catalogue: null };
  try {
    const raw = localStorage.getItem(SCAMDB_CACHE_KEY);
    if (!raw) return { v: 1, catalogue: null };
    const parsed = JSON.parse(raw) as CacheBlob;
    if (parsed?.v !== 1) return { v: 1, catalogue: null };
    return { v: 1, catalogue: parsed.catalogue ?? null };
  } catch {
    return { v: 1, catalogue: null };
  }
}

function writeBlob(blob: CacheBlob): void {
  if (typeof localStorage === "undefined") return;
  try {
    localStorage.setItem(SCAMDB_CACHE_KEY, JSON.stringify(blob));
  } catch {
    try {
      localStorage.removeItem(SCAMDB_CACHE_KEY);
      localStorage.setItem(SCAMDB_CACHE_KEY, JSON.stringify(blob));
    } catch {
      /* ignore quota */
    }
  }
}

function isFresh(index: ScamdbCatalogueIndex, nowMs: number): boolean {
  return nowMs - index.fetchedAt < SCAMDB_CATALOGUE_TTL_MS;
}

function trimIndex(index: ScamdbCatalogueIndex): ScamdbCatalogueIndex {
  const total = index.phrases.length + index.domains.length;
  if (total <= SCAMDB_INDEX_BUDGET) return index;
  const phraseKeep = Math.min(
    index.phrases.length,
    Math.floor(SCAMDB_INDEX_BUDGET * 0.85),
  );
  const domainKeep = Math.min(
    index.domains.length,
    SCAMDB_INDEX_BUDGET - phraseKeep,
  );
  return {
    ...index,
    phrases: index.phrases.slice(0, phraseKeep),
    domains: index.domains.slice(0, domainKeep),
  };
}

export function createMemoryScamdbCache(
  seed: ScamdbCatalogueIndex | null = null,
): ScamdbCacheStore {
  let catalogue = seed;
  return {
    getCatalogue(nowMs = Date.now()) {
      if (!catalogue || !isFresh(catalogue, nowMs)) return undefined;
      return catalogue;
    },
    setCatalogue(index) {
      catalogue = trimIndex(index);
    },
    clear() {
      catalogue = null;
    },
  };
}

export function createLocalStorageScamdbCache(): ScamdbCacheStore {
  return {
    getCatalogue(nowMs = Date.now()) {
      const blob = readBlob();
      if (!blob.catalogue || !isFresh(blob.catalogue, nowMs)) return undefined;
      return blob.catalogue;
    },
    setCatalogue(index) {
      writeBlob({ v: 1, catalogue: trimIndex(index) });
    },
    clear() {
      if (typeof localStorage === "undefined") return;
      localStorage.removeItem(SCAMDB_CACHE_KEY);
    },
  };
}
