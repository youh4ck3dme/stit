/**
 * Deterministic ThreatDoc scorer (policy 1.1.1).
 * observations[] = sole source of truth.
 * signal.risk + verdict + hypotheses = pure derivatives.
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

const TYPE_BY_CODE: Record<
  string,
  { type_code: string; label: string; hypothesis: string }
> = {
  LOOKALIKE_DOMAIN: {
    type_code: "phishing_link",
    label: "Falošný odkaz",
    hypothesis: "phishing.lookalike",
  },
  DOMAIN_IN_BLOCKLIST: {
    type_code: "phishing_link",
    label: "Falošný odkaz",
    hypothesis: "phishing.blocklist",
  },
  URL_IN_BLOCKLIST: {
    type_code: "phishing_link",
    label: "Falošný odkaz",
    hypothesis: "phishing.blocklist",
  },
  FAMILY_IMPERSONATION_TRANSFER: {
    type_code: "family_scam",
    label: "Podvod „Ahoj mami“",
    hypothesis: "impersonation.family",
  },
  AUTHORITY_RISKY_ESHOP: {
    type_code: "risky_eshop",
    label: "Rizikový e-shop",
    hypothesis: "ecommerce.risky_shop",
  },
  ESHOP_TRUST_LOW: {
    type_code: "risky_eshop",
    label: "Rizikový e-shop",
    hypothesis: "ecommerce.risky_shop",
  },
  URGENCY_PAYMENT_PRESSURE: {
    type_code: "payment_scam",
    label: "Nátlak na platbu",
    hypothesis: "scam.urgency_pay",
  },
  OFFICIAL_DOMAIN_EXACT: {
    type_code: "ok_official",
    label: "Oficiálny odkaz",
    hypothesis: "benign.official",
  },
  PATTERN_MATCH: {
    type_code: "known_campaign",
    label: "Známa podvodná kampaň",
    hypothesis: "campaign.pattern",
  },
  AI_SOCIAL_ENGINEERING: {
    type_code: "social_engineering",
    label: "Sociálne inžinierstvo",
    hypothesis: "ai.social_engineering",
  },
  COMMUNITY_SAFE_VOTE: {
    type_code: "community_benign",
    label: "Komunita: v poriadku",
    hypothesis: "community.benign",
  },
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
    { code: "DO_NOT_PAY", text: { sk: "Zatiaľ nič neplať", cs: "Zatím nic neplať" } },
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
  if (score > 0) return "benign";
  return "unknown";
}

type Active = { obs: Observation; rEff: number; effStrength: number };

function toActive(obsList: readonly Observation[], nowMs: number): Active[] {
  return obsList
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

function massFromActive(active: Active[]): {
  posMass: number;
  negMass: number;
  contributions: Array<{ obs: Observation; deltaL: number }>;
} {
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

  return { posMass, negMass, contributions };
}

function scoreFromMass(
  prior: number,
  posMass: number,
  negMass: number,
  active: Active[],
  offlineDegraded: boolean,
): {
  score: number;
  band: VerdictBand;
  confidence: number;
  conflict: ConflictLevel;
  conflictScore: number;
  posterior: number;
  logPrior: number;
  logPost: number;
} {
  const logPrior = logit(prior);
  const logPost = clamp(logPrior + posMass - negMass, -8, 8);
  const posterior = sigmoid(logPost);
  const totalMass = posMass + negMass;
  const conflictScore =
    posMass > 0 && negMass > 0 ? (2 * Math.min(posMass, negMass)) / totalMass : 0;
  const conflict: ConflictLevel =
    conflictScore >= 0.55 ? "high" : conflictScore >= 0.25 ? "mild" : "none";

  let confidence = clamp(
    (1 - Math.exp(-0.45 * Math.max(totalMass, 0.01))) * (1 - 0.5 * conflictScore),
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

  return {
    score,
    band: bandOf(score),
    confidence,
    conflict,
    conflictScore,
    posterior,
    logPrior,
    logPost,
  };
}

export function resolveTypeCode(
  doc: ThreatDoc,
  dominantObs: Observation | undefined,
): { type_code: string; hypothesis: string; typeText: LocalizedText } {
  const campaign = doc.entities.find((e) => e.class === "campaign" || e.class === "merchant");
  if (campaign?.id.includes("posta")) {
    return {
      type_code: "fake_post",
      hypothesis: "smishing.posta",
      typeText: { sk: "Falošná pošta", cs: "Falešná pošta" },
    };
  }
  if (campaign?.id.includes("ahoj_mami") || campaign?.id.includes("mami")) {
    return {
      type_code: "family_scam",
      hypothesis: "impersonation.family",
      typeText: { sk: "Podvod „Ahoj mami“", cs: "Podvod „Ahoj mami“" },
    };
  }
  if (campaign?.class === "merchant") {
    return {
      type_code: "risky_eshop",
      hypothesis: "ecommerce.risky_shop",
      typeText: { sk: "Rizikový e-shop", cs: "Rizikový e-shop" },
    };
  }

  const mapped = dominantObs ? TYPE_BY_CODE[dominantObs.assert.code] : undefined;
  if (mapped) {
    return {
      type_code: mapped.type_code,
      hypothesis: mapped.hypothesis,
      typeText: { sk: mapped.label, cs: mapped.label },
    };
  }

  if (!dominantObs) {
    return {
      type_code: "ok_context",
      hypothesis: "scam.none",
      typeText: { sk: "Bežná správa", cs: "Běžná zpráva" },
    };
  }

  return {
    type_code: "unknown_scam",
    hypothesis: "scam.generic",
    typeText: { sk: "Podozrivá aktivita", cs: "Podezřelá aktivita" },
  };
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
    case "URGENCY_PAYMENT_PRESSURE":
      return {
        sk: "Správa tlačí na rýchlu platbu",
        cs: "Zpráva tlačí na rychlou platbu",
      };
    case "OFFICIAL_DOMAIN_EXACT":
      return {
        sk: "Odkaz sedí s oficiálnou stránkou",
        cs: "Odkaz sedí s oficiální stránkou",
      };
    default:
      return { sk: code, cs: code };
  }
}

export type ScoreResult = {
  signals: Signal[];
  hypotheses: Hypothesis[];
  verdict: Verdict;
};

export function scoreThreatDoc(doc: ThreatDoc, nowMs: number = Date.now()): ScoreResult {
  const offlineDegraded = doc.plugins.some(
    (p) =>
      p.status === "skipped_offline" ||
      p.status === "timeout" ||
      p.status === "circuit_open",
  );

  // Per-signal risk
  const signals: Signal[] = doc.signals.map((sig) => {
    const targeted = toActive(
      doc.observations.filter((o) => o.targets.includes(sig.id)),
      nowMs,
    );
    const prior = sig.kind === "url" || sig.kind === "domain" ? 0.2 : 0.1;
    const { posMass, negMass } = massFromActive(targeted);
    const scored = scoreFromMass(prior, posMass, negMass, targeted, false);
    return {
      ...sig,
      risk: {
        score: scored.score,
        band: riskBand(scored.score),
        confidence: scored.confidence,
      },
    };
  });

  // Document-level
  const active = toActive(doc.observations, nowMs);
  const { posMass, negMass, contributions } = massFromActive(active);
  const prior = doc.subject.kind === "message" ? 0.15 : 0.1;
  const scored = scoreFromMass(prior, posMass, negMass, active, offlineDegraded);

  const topExplain = [...contributions]
    .sort((a, b) => Math.abs(b.deltaL) - Math.abs(a.deltaL))
    .slice(0, 5);
  const dominantObs = topExplain[0]?.obs;
  const selected = resolveTypeCode(doc, dominantObs);

  // Soft override: if band is v-poriadku and only benign, keep ok_* type
  let type_code = selected.type_code;
  let typeText = selected.typeText;
  let hypLabel = selected.hypothesis;
  if (scored.band === "v-poriadku" && !dominantObs) {
    type_code = "ok_context";
    hypLabel = "scam.none";
    typeText = { sk: "Bežná správa", cs: "Běžná zpráva" };
  }

  const supporting = active
    .filter((a) => a.obs.assert.polarity === "malicious")
    .map((a) => a.obs.id);
  const contradicting = active
    .filter((a) => a.obs.assert.polarity === "benign")
    .map((a) => a.obs.id);

  const hypothesis: Hypothesis = {
    id: newHypId(`${doc.doc_id}:${hypLabel}`),
    label: hypLabel,
    prior,
    posterior: scored.posterior,
    log_odds_prior: scored.logPrior,
    log_odds_posterior: scored.logPost,
    supporting_observations: supporting,
    contradicting_observations: contradicting,
    conflict_score: scored.conflictScore,
    decided_by_policy: POLICY_VERSION,
  };

  const sumAbs = topExplain.reduce((s, c) => s + Math.abs(c.deltaL), 0) || 1;
  const explain =
    topExplain.length > 0
      ? topExplain.map((c) => ({
          code: c.obs.assert.code,
          polarity: c.obs.assert.polarity,
          weight_pct: Math.round((Math.abs(c.deltaL) / sumAbs) * 100),
          text: explainText(c.obs.assert.code, c.obs.assert.payload),
          obs_ids: [c.obs.id],
        }))
      : [
          {
            code: "NO_SIGNAL",
            polarity: "neutral" as const,
            weight_pct: 100,
            text: {
              sk: "Nenašli sme typický nátlak ani falošnú doménu",
              cs: "Nenašli jsme typický nátlak ani falešnou doménu",
            },
            obs_ids: ["obs_none"],
          },
        ];

  const entitySteps = doc.entities.find(
    (e) => e.class === "campaign" || e.class === "merchant",
  )?.playbook.steps;
  const steps =
    entitySteps && entitySteps.length > 0 && scored.band !== "v-poriadku"
      ? entitySteps
          .slice()
          .sort((a, b) => a.priority - b.priority)
          .slice(0, 3)
          .map((s) => ({ code: s.code, text: s.text }))
      : DEFAULT_STEPS[scored.band];

  const compromised: Verdict["compromised"] = [];
  if (scored.band !== "v-poriadku") {
    if ((doc.privacy.redacted_counts.card ?? 0) > 0) (compromised as string[]).push("card");
    if ((doc.privacy.redacted_counts.iban ?? 0) > 0 || signals.some((s) => s.kind === "iban")) {
      (compromised as string[]).push("iban");
    }
  }

  const verdict: Verdict = {
    band: scored.band,
    score: scored.score,
    confidence: scored.confidence,
    conflict: scored.conflict,
    type_code,
    type: typeText,
    policy_version: POLICY_VERSION,
    offline_degraded: offlineDegraded,
    explain,
    steps,
    compromised,
    decided_at: new Date(nowMs).toISOString(),
    from_hypotheses: [hypothesis.id],
  };

  return { signals, hypotheses: [hypothesis], verdict };
}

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
