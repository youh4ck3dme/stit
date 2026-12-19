/**
 * Forenzný ThreatDoc read-path — CheckRecord ostáva UI verdikt.
 * Senior: default collapsed; inak expanded.
 */

import type { PersistedThreatDoc } from "@/lib/shield/threatdoc/project";

const BAND_LABEL: Record<string, string> = {
  podvod: "Podvod",
  podozrive: "Podozrivé",
  "v-poriadku": "V poriadku",
  unknown: "Neznáme",
};

const STATUS_LABEL: Record<string, string> = {
  ok: "ok",
  no_match: "no_match",
  error: "error",
  timeout: "timeout",
  partial: "partial",
  skipped: "skipped",
  circuit_open: "circuit_open",
};

export function ForensicPanel({
  doc,
  senior = false,
}: {
  doc: PersistedThreatDoc;
  senior?: boolean;
}) {
  const observations = doc.observations ?? [];
  const plugins = doc.plugins ?? [];

  return (
    <details
      className="anim-forensic mt-4 border-t border-line pt-4"
      open={!senior}
      data-testid="forensic-panel"
    >
      <summary
        className="flex min-h-12 cursor-pointer list-none items-center justify-between gap-3 text-left"
        data-testid="forensic-toggle"
      >
        <span>
          <span className="block font-display text-xl text-fg">Forenzný záznam</span>
          <span className="mt-0.5 block text-xs text-faint">
            ThreatDoc · {doc.verdict.type_code} · konflikt {doc.verdict.conflict} · rev{" "}
            {doc.revision}
          </span>
        </span>
        <span className="text-brass" aria-hidden="true">
          ▾
        </span>
      </summary>

      <div className="forensic-body mt-3 space-y-4">
        <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-sm">
          <div>
            <dt className="text-faint">Skóre</dt>
            <dd className="font-semibold text-fg" data-testid="forensic-score">
              {doc.verdict.score}
            </dd>
          </div>
          <div>
            <dt className="text-faint">Pásmo</dt>
            <dd className="font-semibold text-fg">
              {BAND_LABEL[doc.verdict.band] ?? doc.verdict.band}
            </dd>
          </div>
          <div>
            <dt className="text-faint">Typ</dt>
            <dd className="font-semibold text-fg break-all">{doc.verdict.type_code}</dd>
          </div>
          <div>
            <dt className="text-faint">Konflikt</dt>
            <dd className="font-semibold text-fg">{doc.verdict.conflict}</dd>
          </div>
        </dl>

        {plugins.length > 0 && (
          <section>
            <h3 className="text-sm font-semibold text-muted">Pluginy</h3>
            <ul className="mt-2 space-y-1.5" data-testid="forensic-plugins">
              {plugins.map((p) => (
                <li
                  key={`${p.id}-${p.ran_at}`}
                  className="flex items-center justify-between gap-2 text-sm"
                >
                  <span className="text-fg">{p.id}</span>
                  <span
                    className={
                      p.status === "ok"
                        ? "text-safe"
                        : p.status === "error" || p.status === "timeout"
                          ? "text-danger"
                          : "text-faint"
                    }
                  >
                    {STATUS_LABEL[p.status] ?? p.status}
                    {p.error_code ? ` · ${p.error_code}` : ""}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        )}

        {observations.length > 0 ? (
          <section>
            <h3 className="text-sm font-semibold text-muted">Observations</h3>
            <ul className="mt-2 space-y-2" data-testid="forensic-observations">
              {observations.map((o) => (
                <li key={o.id} className="border-l border-line pl-3 text-sm">
                  <p className="font-semibold text-fg">{o.assert.code}</p>
                  <p className="text-xs text-faint">
                    {o.plugin_id} · {o.assert.evidence_group} · {o.assert.polarity}
                  </p>
                </li>
              ))}
            </ul>
          </section>
        ) : (
          <p className="text-sm text-faint" data-testid="forensic-empty-obs">
            Žiadne uložené observations (môžu byť mimo explain budget).
          </p>
        )}
      </div>
    </details>
  );
}
