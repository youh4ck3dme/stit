/**
 * norm.v1 — SK/CZ-first normalization without libphonenumber.
 */

export const NORM_V1 = "norm.v1" as const;

export function foldDiacritics(value: string): string {
  return value
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

export function normalizeDomain(raw: string): string {
  let host = raw.trim().toLowerCase();
  host = host.replace(/^https?:\/\//, "");
  host = host.split("/")[0] ?? host;
  host = host.split("?")[0] ?? host;
  host = host.split("#")[0] ?? host;
  host = host.replace(/:\d+$/, "");
  host = host.replace(/\.$/, "");
  // Keep www. in fingerprint material (strip only for lookalike compare).
  try {
    // Punycode via URL when possible
    const url = new URL(`https://${host}`);
    return url.hostname.toLowerCase();
  } catch {
    return host;
  }
}

export function domainForLookalike(host: string): string {
  return normalizeDomain(host).replace(/^www\./, "");
}

const TRACKING_QUERY = /^(utm_|fbclid$|gclid$|mc_|yclid$|msclkid$)/i;

export function normalizeUrl(raw: string): string {
  let href = raw.trim();
  try {
    const url = new URL(href);
    url.hash = "";
    url.protocol = url.protocol.toLowerCase();
    url.hostname = url.hostname.toLowerCase();
    if (
      (url.protocol === "http:" && url.port === "80") ||
      (url.protocol === "https:" && url.port === "443")
    ) {
      url.port = "";
    }
    const params = [...url.searchParams.entries()]
      .filter(([key]) => !TRACKING_QUERY.test(key))
      .sort(([a], [b]) => a.localeCompare(b));
    url.search = "";
    for (const [key, value] of params) url.searchParams.append(key, value);
    let out = url.toString();
    if (out.endsWith("/") && url.pathname === "/") out = out.slice(0, -1);
    return out;
  } catch {
    return href.toLowerCase();
  }
}

/**
 * SK/CZ phone → E.164 when possible.
 * Defaults: locale sk → +421, cs → +420.
 */
export function normalizePhone(raw: string, locale = "sk"): string | null {
  const digits = raw.replace(/[^\d+]/g, "");
  let d = digits;
  if (d.startsWith("00")) d = `+${d.slice(2)}`;
  if (d.startsWith("+")) {
    const n = d.slice(1).replace(/\D/g, "");
    return n.length >= 10 && n.length <= 15 ? `+${n}` : null;
  }
  const only = d.replace(/\D/g, "");
  const cc = locale.toLowerCase().startsWith("cs") ? "420" : "421";
  if (only.startsWith(cc) && only.length >= 12) return `+${only}`;
  if (only.startsWith("0") && only.length >= 10) return `+${cc}${only.slice(1)}`;
  if (only.length === 9) return `+${cc}${only}`;
  return null;
}

export function normalizeIban(raw: string): string | null {
  const compact = raw.replace(/[\s-]/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(compact)) return null;
  // MOD-97
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  const expanded = rearranged.replace(/[A-Z]/g, (ch) => String(ch.charCodeAt(0) - 55));
  let remainder = 0;
  for (const ch of expanded) {
    remainder = (remainder * 10 + (ch.charCodeAt(0) - 48)) % 97;
  }
  return remainder === 1 ? compact : null;
}

export function normalizeEmail(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase();
  const at = trimmed.lastIndexOf("@");
  if (at < 1) return null;
  let local = trimmed.slice(0, at);
  let domain = trimmed.slice(at + 1);
  try {
    domain = new URL(`https://${domain}`).hostname;
  } catch {
    return null;
  }
  if (domain === "gmail.com" || domain === "googlemail.com" || domain === "seznam.cz") {
    local = local.split("+")[0] ?? local;
    if (domain === "gmail.com" || domain === "googlemail.com") {
      local = local.replace(/\./g, "");
      domain = "gmail.com";
    }
  }
  return `${local}@${domain}`;
}

export function normalizePhrase(raw: string): string {
  return foldDiacritics(raw)
    .replace(/[^\p{L}\p{N}\s]+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

export function maskPhone(e164: string): string {
  const digits = e164.replace(/\D/g, "");
  if (digits.length < 6) return "+***";
  const ccLen = e164.startsWith("+420") || e164.startsWith("+421") ? 3 : 2;
  const cc = digits.slice(0, ccLen);
  const last = digits.slice(-3);
  return `+${cc} ${"*".repeat(Math.max(2, digits.length - ccLen - 3))} ${last}`.replace(
    /(\*{3,})/g,
    "***",
  );
}

export function maskIban(iban: string): string {
  if (iban.length < 8) return "****";
  return `${iban.slice(0, 2)}** **** **** **** **** ${iban.slice(-4)}`;
}

export function maskEmail(email: string): string {
  const [local, domain] = email.split("@");
  if (!local || !domain) return "***@***";
  const head = local.slice(0, Math.min(2, local.length));
  return `${head}***@${domain}`;
}
