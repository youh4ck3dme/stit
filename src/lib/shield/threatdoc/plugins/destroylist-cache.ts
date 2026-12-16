/**
 * Per-domain DestroyList check cache in localStorage (TTL + entry budget).
 */

export const DESTROYLIST_CACHE_KEY = "stit.destroylist.v1";

/** Hit cache lives longer; misses refresh sooner. */
export const DESTROYLIST_TTL_HIT_MS = 6 * 60 * 60 * 1000;
export const DESTROYLIST_TTL_MISS_MS = 60 * 60 * 1000;
export const DESTROYLIST_CACHE_BUDGET = 200;

export type DestroyListCacheEntry = {
  domain: string;
  threat: boolean;
  matched_domain?: string;
  lists?: Record<string, boolean>;
  severity?: string;
  risk_score?: number;
  listed_since?: string | null;
  checked_at: string;
  /** Wall-clock when we stored this entry. */
  fetchedAt: number;
};

type CacheBlob = {
  v: 1;
  entries: Record<string, DestroyListCacheEntry>;
};

export type DestroyListCacheStore = {
  get(domain: string, nowMs?: number): DestroyListCacheEntry | undefined;
  set(entry: DestroyListCacheEntry): void;
  clear(): void;
  size(): number;
};

function readBlob(): CacheBlob {
  if (typeof localStorage === "undefined") return { v: 1, entries: {} };
  try {
    const raw = localStorage.getItem(DESTROYLIST_CACHE_KEY);
    if (!raw) return { v: 1, entries: {} };
    const parsed = JSON.parse(raw) as CacheBlob;
    if (parsed?.v !== 1 || typeof parsed.entries !== "object" || !parsed.entries) {
      return { v: 1, entries: {} };
    }
    return parsed;
  } catch {
    return { v: 1, entries: {} };
  }
}

function writeBlob(blob: CacheBlob): void {
  if (typeof localStorage === "undefined") return;
  try {
    localStorage.setItem(DESTROYLIST_CACHE_KEY, JSON.stringify(blob));
  } catch {
    // Quota exceeded — drop oldest half and retry once
    const entries = Object.entries(blob.entries).sort(
      (a, b) => a[1].fetchedAt - b[1].fetchedAt,
    );
    const kept = Object.fromEntries(entries.slice(Math.floor(entries.length / 2)));
    try {
      localStorage.setItem(
        DESTROYLIST_CACHE_KEY,
        JSON.stringify({ v: 1, entries: kept }),
      );
    } catch {
      /* ignore */
    }
  }
}

function ttlFor(entry: DestroyListCacheEntry): number {
  return entry.threat ? DESTROYLIST_TTL_HIT_MS : DESTROYLIST_TTL_MISS_MS;
}

function isFresh(entry: DestroyListCacheEntry, nowMs: number): boolean {
  return nowMs - entry.fetchedAt < ttlFor(entry);
}

function trimBudget(entries: Record<string, DestroyListCacheEntry>): void {
  const keys = Object.keys(entries);
  if (keys.length <= DESTROYLIST_CACHE_BUDGET) return;
  const sorted = keys.sort(
    (a, b) => entries[a]!.fetchedAt - entries[b]!.fetchedAt,
  );
  const drop = sorted.length - DESTROYLIST_CACHE_BUDGET;
  for (let i = 0; i < drop; i++) {
    delete entries[sorted[i]!];
  }
}

/** In-memory store for tests (no localStorage). */
export function createMemoryDestroyListCache(
  seed: Record<string, DestroyListCacheEntry> = {},
): DestroyListCacheStore {
  const entries: Record<string, DestroyListCacheEntry> = { ...seed };
  return {
    get(domain, nowMs = Date.now()) {
      const hit = entries[domain];
      if (!hit || !isFresh(hit, nowMs)) return undefined;
      return hit;
    },
    set(entry) {
      entries[entry.domain] = entry;
      trimBudget(entries);
    },
    clear() {
      for (const k of Object.keys(entries)) delete entries[k];
    },
    size() {
      return Object.keys(entries).length;
    },
  };
}

export function createLocalStorageDestroyListCache(): DestroyListCacheStore {
  return {
    get(domain, nowMs = Date.now()) {
      const blob = readBlob();
      const hit = blob.entries[domain];
      if (!hit || !isFresh(hit, nowMs)) return undefined;
      return hit;
    },
    set(entry) {
      const blob = readBlob();
      blob.entries[entry.domain] = entry;
      trimBudget(blob.entries);
      writeBlob(blob);
    },
    clear() {
      if (typeof localStorage === "undefined") return;
      localStorage.removeItem(DESTROYLIST_CACHE_KEY);
    },
    size() {
      return Object.keys(readBlob().entries).length;
    },
  };
}
