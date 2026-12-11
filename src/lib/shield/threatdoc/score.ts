/**
 * Deterministic ThreatDoc scorer (policy 1.1.1).
 * Emits: updated signal.risk, ≥1 hypothesis, type_code, verdict.
 * Plugins never write these fields — only this function does.
 */

import { newHypId } from "./fingerprint.ts";
import type {
  ConflictLevel,
  Hypothesis,
  LocalizedText,
  Observation,
  Signal,
  ThreatDoc,
  TrustTier,
  Verdict,
  VerdictBand,
} from "./types.ts";
import { POLICY_VERSION } from "./types.ts";

const TRUST_CAP: Record<TrustTier, number> = {
  official_authority: 0.98,
  core_rule: 0.92,
  curated_feed: 0.9,
  partner_api: 0.85,
  ai_model: 0.72,
  community: 0.45,
};

const DEFAULT_HALF_LIFE_DAYS: Record<TrustTier, number> = {
  official_authority: 365,
  core_rule: 365,
  curated_feed: 90,
  partner_api: 60,
  ai_model: 30,
  community: 14,
};

const K_MALICIOUS = 2.4;
const K_BENIGN = 1.8;
const GROUP_DECAY = 0.35;

/** assert.code → type_code (dominant evidence map). */
export const ASSERT_TYPE_CODE: Record<string, string> = {
  LOOKALIKE_DOMAIN: "fake_post",
  SUSPICIOUS_TLD_BRAND: "fake_brand",
  URGENCY_PAYMENT_PRESSURE: "payment_pressure",
  FAMILY_IMPERSONATION_TRANSFER: "family_emergency_scam",
  OFFICIAL_DOMAIN_EXACT: "ok_official",
  PATTERN_MATCH: "known_campaign",
  DOMAIN_IN_BLOCKLIST: "phishing_domain",
  URL_IN_BLOCKLIST: "phishing_url",
  OPENPHISH_ACTIVE_URL: "phishing_url",
  OPENPHISH_DOMAIN_HIT: "phishing_domain",
  AUTHORITY_RISKY_ESHOP: "risky_eshop",
  ESHOP_TRUST_LOW: "risky_eshop",
  ESHOP_TRUST_HIGH: "ok_merchant",
  AI_SOCIAL_ENGINEERING: "social_engineering",
  AI_BRAND_IMPERSONATION: "fake_brand",
  AI_BENIGN_CONTEXT: "ok_context",
  COMMUNITY_SAFE_VOTE: "community_benign",
  CAMPAIGN_IOC_HIT: "known_campaign",
  SAFEBROWSING_THREAT: "phishing_url",
  PHONE_SPAM_SCORE: "spam_phone",
  CERT_ADVISORY_IOC: "cert_advisory",
};

const TYPE_LABELS: Record<string, LocalizedText> = {
  fake_post: { sk: "Falošná pošta", cs: "Falešná pošta" },
  fake_brand: { sk: "Falošná značka", cs: "Falešná značka" },
  payment_pressure: { sk: "Nátlak na platbu", cs: "Nátlak na platbu" },
  family_emergency_scam: { sk: "Podvod „Ahoj mami“", cs: "Podvod „Ahoj mami“" },
  known_campaign: { sk: "Známa podvodná kampaň", cs: "Známá podvodná kampaň" },
  phishing_domain: { sk: "Phishingová doména", cs: "Phishingová doména" },
  phishing_url: { sk: "Phishingový odkaz", cs: "Phishingový odkaz" },
  risky_eshop: { sk: "Rizikový e-shop", cs: "Rizikový e-shop" },
  social_engineering: { sk: "Sociálne inžinierstvo", cs: "Sociální inženýrství" },
  cert_advisory: { sk: "Varovanie CERT", cs: "Varování CERT" },
  spam_phone: { sk: "Podozrivé číslo", cs: "Podezřelé číslo" },
  ok_official: { sk: "Oficiálny odkaz", cs: "Oficiální odkaz" },
  ok_merchant: { sk: "Dôveryhodný obchod", cs: "Důvěryhodný obchod" },
  ok_context: { sk: "Bežná správa", cs: "Běžná zpráva" },
  community_benign: { sk: "Komunita: v poriadku", cs: "Komunita: v pořádku" },
  unknown_scam: { sk: "Podozrivá správa", cs: "Podezřelá zpráva" },
  empty: { sk: "Prázdna správa", cs: "Prázdná zpráva" },
};

const DEFAULT_STEPS: Record<VerdictBand, { code: string; text: LocalizedText }[]> = {
  podvod: [
    { code: "DO_NOT_CLICK", text: { sk: "Neklikaj na odkaz", cs: "Neklikej na odkaz" } },
    { code: "DELETE_MSG", text: { sk: "Zmaž správu", cs: "Smaž zprávu" } },
    {
      code: "CALL_BANK_CARD",
      text: {
        sk: "Ak si zadal kartu, okamžite volaj banku",
        cs: "Pokud jsi zadal kartu, ihned volej banku",
      },
    },
  ],
  podozrive: [
    {
      code: "VERIFY_OFFICIAL",
      text: {
        sk: "Over odosielateľa cez oficiálny kontakt",
        cs: "Ověř odesílatele přes oficiální kontakt",
      },
    },
    {
      code: "DO_NOT_PAY",
      text: { sk: "Zatiaľ nič neplať", cs: "Zatím nic neplať" },
    },
  ],
  "v-poriadku": [
    {
      code: "STILL_CAREFUL",
      text: {
        sk: "Aj tak nič neplať, ak správu nečakáš",
        cs: "I tak nic neplať, pokud zprávu nečekáš",
      },
    },
  ],
};

function logit(p: number): number {
  const x = Math.min(0.999, Math.max(0.001, p));
  return Math.log(x / (1 - x));
}

function sigmoid(x: number): number {
  return 1 / (1 + Math.exp(-x));
}

function clamp(x: number, lo: number, hi: number): number {
  return Math.min(hi, Math.max(lo, x));
}

function bandOf(score: number): VerdictBand {
  if (score >= 70) return "podvod";
  if (score >= 35) return "podozrive";
  return "v-poriadku";
}

function riskBand(score: number): Signal["risk"]["band"] {
  if (score >= 70) return "scam";
  if (score >= 35) return "suspicious";
  if (score <= 15) return "benign";
  return "unknown";
}

type Active = {
  obs: Observation;
  rEff: number;
  effStrength: number;
};

function activeObservations(doc: ThreatDoc, nowMs: number): Active[] {
  return doc.observations
    .filter((o) => !o.expires_at || Date.parse(o.expires_at) > nowMs)
    .map((o) => {
      const tier = o.source.trust_tier;
      const ageDays = Math.max(0, (nowMs - Date.parse(o.at)) / 86_400_000);
      const halfLife = o.decay_half_life_days ?? DEFAULT_HALF_LIFE_DAYS[tier];
      const decay = Math.pow(0.5, ageDays / halfLife);
      const rEff = Math.min(o.reliability, TRUST_CAP[tier]) * decay;
      const sign =
        o.assert.polarity === "malicious" ? 1 : o.assert.polarity === "benign" ? -1 : 0;
      return { obs: o, rEff, effStrength: rEff * o.assert.severity * sign };
    });
}

function explainText(code: string, payload: Observation["assert"]["payload"]): LocalizedText {
  const domain = typeof payload.domain === "string" ? payload.domain : "";
  const official =
    typeof payload.official_domain === "string" ? payload.official_domain : "";
  switch (code) {
    case "LOOKALIKE_DOMAIN":
      return {
        sk: `Doména ${domain} napodobňuje oficiálnu ${official || "značku"}`,
        cs: `Doména ${domain} napodobuje oficiální ${official || "značku"}`,
      };
    case "DOMAIN_IN_BLOCKLIST":
      return {
        sk: "Doména je evidovaná v phishingovom blockliste",
        cs: "Doména je vedena v phishingovém blocklistu",
      };
    case "PATTERN_MATCH":
      return {
        sk: "Text zodpovedá známej podvodnej kampani",
        cs: "Text odpovídá známé podvodné kampani",
      };
    case "FAMILY_IMPERSONATION_TRANSFER":
      return {
        sk: "Vydáva sa za člena rodiny a žiada prevod",
        cs: "Vydává se za člena rodiny a žádá převod",
      };
    case "AUTHORITY_RISKY_ESHOP":
      return {
        sk: "E-shop je na oficiálnom zozname rizikových e-shopov",
        cs: "E-shop je na oficiálním seznamu rizikových e-shopů",
      };
    case "ESHOP_TRUST_LOW":
      return {
        sk: "Veľmi nízka dôveryhodnosť e-shopu",
        cs: "Velmi nízká důvěryhodnost e-shopu",
      };
    case "COMMUNITY_SAFE_VOTE":
      return {
        sk: "Existujú protichodné používateľské hlasy",
        cs: "Existují rozporuplné uživatelské hlasy",
      };
    case "OFFICIAL_DOMAIN_EXACT":
      return {
        sk: "Odkaz sedí s oficiálnou stránkou",
        cs: "Odkaz sedí s oficiální stránkou",
      };
    case "AI_SOCIAL_ENGINEERING":
      return {
        sk: "Jazyková analýza potvrdila sociálne inžinierstvo",
        cs: "Jazyková analýza potvrdila sociální inženýrství",
      };
    default:
      return { sk: code, cs: code };
  }
}

/**
 * type_code priority:
 * 1) entity.campaign linked from strongest malicious obs
 * 2) dominant assert.code map by |deltaL|
 * 3) unknown_scam / empty
 */
export function selectTypeCode(input: {
  doc: ThreatDoc;
  topCodes: string[];
  band: VerdictBand;
}): { type_code: string; type: LocalizedText; hyp_label: string } {
  const { doc, topCodes, band } = input;
  const campaign = doc.entities.find((e) => e.class === "campaign" && e.lifecycle === "active");
  if (campaign && band !== "v-poriadku") {
    const fromName = campaign.id.replace(/^ent_camp_/, "").replace(/_/g, ".");
    const code =
      campaign.id.includes("posta")
        ? "fake_post"
        : campaign.id.includes("ahoj") || campaign.id.includes("mami")
          ? "family_emergency_scam"
          : campaign.id.includes("slevy") || campaign.id.includes("eshop")
            ? "risky_eshop"
            : ASSERT_TYPE_CODE[topCodes[0] ?? ""] ?? "known_campaign";
    return {
      type_code: code,
      type: campaign.name,
      hyp_label: fromName.includes(".") ? fromName : `campaign.${fromName}`,
    };
  }

  for (const code of topCodes) {
    const mapped = ASSERT_TYPE_CODE[code];
    if (mapped && !mapped.startsWith("ok_") && !mapped.startsWith("community_")) {
      return {
        type_code: mapped,
        type: TYPE_LABELS[mapped] ?? TYPE_LABELS.unknown_scam!,
        hyp_label: `assert.${code.toLowerCase()}`,
      };
    }
  }

  if (band === "v-poriadku") {
    const benign = topCodes.map((c) => ASSERT_TYPE_CODE[c]).find((c) => c?.startsWith("ok_"));
    const type_code = benign ?? "ok_context";
    return {
      type_code,
      type: TYPE_LABELS[type_code] ?? TYPE_LABELS.ok_context!,
      hyp_label: "benign.default",
    };
  }

  if (!doc.subject.raw_redacted && doc.subject.kind === "message" && doc.signals.length === 0) {
    return { type_code: "empty", type: TYPE_LABELS.empty!, hyp_label: "empty" };
  }

  return {
    type_code: "unknown_scam",
    type: TYPE_LABELS.unknown_scam!,
    hyp_label: "unknown.scam",
  };
}

export type ScoreResult = {
  signals: Signal[];
  hypotheses: Hypothesis[];
  verdict: Verdict;
};

export function scoreThreatDoc(doc: ThreatDoc, nowMs: number = Date.now()): ScoreResult {
  const active = activeObservations(doc, nowMs);

  const grouped = new Map<string, Active[]>();
  for (const item of active) {
    if (item.effStrength === 0) continue;
    const key = `${item.obs.assert.evidence_group}::${item.obs.assert.polarity}`;
    grouped.set(key, [...(grouped.get(key) ?? []), item]);
  }

  let posMass = 0;
  let negMass = 0;
  const contributions: Array<{ obs: Observation; deltaL: number }> = [];

  for (const items of grouped.values()) {
    items.sort((a, b) => Math.abs(b.effStrength) - Math.abs(a.effStrength));
    const maxTierCap = Math.max(...items.map((i) => TRUST_CAP[i.obs.source.trust_tier]));
    let groupStrength = 0;
    items.forEach((item, idx) => {
      const term = item.effStrength * Math.pow(GROUP_DECAY, idx);
      groupStrength += term;
      const k = term > 0 ? K_MALICIOUS : K_BENIGN;
      contributions.push({ obs: item.obs, deltaL: term * k });
    });
    groupStrength = clamp(groupStrength, -maxTierCap, maxTierCap);
    if (groupStrength > 0) posMass += groupStrength * K_MALICIOUS;
    else negMass += Math.abs(groupStrength) * K_BENIGN;
  }

  const prior = doc.subject.kind === "message" ? 0.15 : 0.1;
  const logPrior = logit(prior);
  const logPost = clamp(logPrior + posMass - negMass, -8, 8);
  const posterior = sigmoid(logPost);

  const totalMass = posMass + negMass;
  const conflictScore =
    posMass > 0 && negMass > 0 ? (2 * Math.min(posMass, negMass)) / totalMass : 0;
  const conflict: ConflictLevel =
    conflictScore >= 0.55 ? "high" : conflictScore >= 0.25 ? "mild" : "none";

  const offlineDegraded = doc.plugins.some(
    (p) =>
      p.status === "skipped_offline" ||
      p.status === "timeout" ||
      p.status === "circuit_open",
  );

  let confidence = clamp(
    (1 - Math.exp(-0.45 * totalMass)) * (1 - 0.5 * conflictScore),
    0.1,
    0.99,
  );

  let score = Math.round(posterior * 100);

  const hasOfficialMal = active.some(
    (x) =>
      x.obs.source.trust_tier === "official_authority" &&
      x.obs.assert.polarity === "malicious" &&
      x.rEff >= 0.8 &&
      x.obs.assert.severity >= 0.8,
  );
  const hasOfficialBenign = active.some(
    (x) =>
      x.obs.source.trust_tier === "official_authority" &&
      x.obs.assert.polarity === "benign" &&
      x.rEff >= 0.8,
  );
  const malItems = active.filter((x) => x.obs.assert.polarity === "malicious");
  const onlyLowTrustMal =
    malItems.length > 0 &&
    malItems.every(
      (x) =>
        x.obs.source.trust_tier === "ai_model" || x.obs.source.trust_tier === "community",
    );

  if (hasOfficialMal && !hasOfficialBenign) score = Math.max(score, 85);

  // Align with stit-engine hard floors (core_rule detectors).
  const hasLookalike = active.some(
    (x) =>
      x.obs.assert.code === "LOOKALIKE_DOMAIN" &&
      x.obs.source.trust_tier === "core_rule" &&
      x.rEff >= 0.7,
  );
  const hasFamilyScam = active.some(
    (x) =>
      x.obs.assert.code === "FAMILY_IMPERSONATION_TRANSFER" &&
      x.obs.source.trust_tier === "core_rule" &&
      x.rEff >= 0.7,
  );
  if (hasLookalike) score = Math.max(score, 78);
  if (hasFamilyScam) score = Math.max(score, 76);

  if (onlyLowTrustMal && score > 65) score = 65;
  if (conflict === "high" && !hasOfficialMal && !hasLookalike && !hasFamilyScam && score >= 70) {
    score = 69;
  }
  if (offlineDegraded && !hasOfficialMal) confidence = Math.min(confidence, 0.85);

  const band = bandOf(score);

  const topExplain = [...contributions]
    .sort((a, b) => Math.abs(b.deltaL) - Math.abs(a.deltaL))
    .slice(0, 5);
  const sumAbs = topExplain.reduce((s, c) => s + Math.abs(c.deltaL), 0) || 1;
  const explain = topExplain.map((c) => ({
    code: c.obs.assert.code,
    polarity: c.obs.assert.polarity,
    weight_pct: Math.round((Math.abs(c.deltaL) / sumAbs) * 100),
    text: explainText(c.obs.assert.code, c.obs.assert.payload),
    obs_ids: [c.obs.id] as string[],
  }));

  // Per-signal risk from targeted observations
  const signals: Signal[] = doc.signals.map((sig) => {
    const targeted = contributions.filter((c) => c.obs.targets.includes(sig.id));
    if (targeted.length === 0) {
      return {
        ...sig,
        risk: { score: Math.min(score, 40), band: riskBand(Math.min(score, 40)), confidence: 0.2 },
      };
    }
    const local = targeted.reduce((s, c) => s + c.deltaL, 0);
    const localScore = clamp(Math.round(sigmoid(logPrior + local) * 100), 0, 100);
    return {
      ...sig,
      risk: {
        score: localScore,
        band: riskBand(localScore),
        confidence: clamp(Math.abs(local) / 3, 0.15, 0.95),
      },
    };
  });

  const topCodes = topExplain.map((c) => c.obs.assert.code);
  const selected = selectTypeCode({ doc, topCodes, band });

  const supporting = active
    .filter((a) => a.obs.assert.polarity === "malicious")
    .map((a) => a.obs.id);
  const contradicting = active
    .filter((a) => a.obs.assert.polarity === "benign")
    .map((a) => a.obs.id);

  const hypothesis: Hypothesis = {
    id: newHypId(`${doc.doc_id}:${selected.hyp_label}`),
    label: selected.hyp_label,
    prior,
    posterior,
    log_odds_prior: logPrior,
    log_odds_posterior: logPost,
    supporting_observations: supporting,
    contradicting_observations: contradicting,
    conflict_score: conflictScore,
    decided_by_policy: POLICY_VERSION,
  };

  const entityPlaybook = doc.entities.find((e) => e.id.includes("camp") || e.class === "campaign")
    ?.playbook.steps;
  const steps =
    entityPlaybook && entityPlaybook.length > 0 && band !== "v-poriadku"
      ? entityPlaybook
          .slice()
          .sort((a, b) => a.priority - b.priority)
          .slice(0, 3)
          .map((s) => ({ code: s.code, text: s.text }))
      : DEFAULT_STEPS[band];

  const compromised = [] as Verdict["compromised"];
  // Infer from redaction counts / claims
  if ((doc.privacy.redacted_counts.card ?? 0) > 0) (compromised as string[]).push("card");
  if ((doc.privacy.redacted_counts.iban ?? 0) > 0 || signals.some((s) => s.kind === "iban")) {
    if (band !== "v-poriadku") (compromised as string[]).push("iban");
  }

  const decidedAt = new Date(nowMs).toISOString();

  const verdict: Verdict = {
    band,
    score,
    confidence,
    conflict,
    type_code: selected.type_code,
    type: selected.type,
    policy_version: POLICY_VERSION,
    offline_degraded: offlineDegraded,
    explain:
      explain.length > 0
        ? explain
        : [
            {
              code: "NO_SIGNAL",
              polarity: "neutral",
              weight_pct: 100,
              text: {
                sk: "Nenašli sme typický nátlak ani falošnú doménu",
                cs: "Nenašli jsme typický nátlak ani falešnou doménu",
              },
              obs_ids: ["obs_none"],
            },
          ],
    steps,
    compromised: band === "v-poriadku" ? [] : compromised,
    decided_at: decidedAt,
    from_hypotheses: [hypothesis.id],
  };

  return { signals, hypotheses: [hypothesis], verdict };
}

/** Apply score result onto a document and bump revision via caller-supplied event. */
export function applyScore(doc: ThreatDoc, nowMs: number = Date.now()): ThreatDoc {
  const scored = scoreThreatDoc(doc, nowMs);
  return {
    ...doc,
    signals: scored.signals,
    hypotheses: scored.hypotheses,
    verdict: scored.verdict,
    updated_at: new Date(nowMs).toISOString(),
  };
}
