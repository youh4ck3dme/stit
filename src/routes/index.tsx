import { Link, createFileRoute } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { Mark, PrimaryLink, VerdictCard, Wordmark } from "@/components/shield-ui";
import { DISCLAIMER, SAMPLES, analyzeRules } from "@/lib/shield/engine";

export const Route = createFileRoute("/")({ component: Home });

const PLANS = [
  {
    name: "Zadarmo",
    price: "0 €",
    period: "navždy",
    points: ["5 kontrol mesačne", "Varovania o aktuálnych podvodoch", "Verdikt, typ a čo spraviť"],
    href: "/kontrola" as const,
    cta: "Vyskúšať",
    featured: false,
  },
  {
    name: "Plus",
    price: "2,99 €",
    period: "mesačne",
    points: ["Neobmedzené kontroly", "Screenshoty a história", "29,90 € za rok, dva mesiace zadarmo"],
    href: "/kontrola" as const,
    cta: "Chcem Plus",
    featured: false,
  },
  {
    name: "Rodina",
    price: "4,99 €",
    period: "mesačne",
    points: ["Všetko z Plus pre 5 ľudí", "Upozornenie strážcovi", "Veľké tlačidlo Zavolať", "49,90 € za rok"],
    href: "/rodina" as const,
    cta: "Chrániť rodinu",
    featured: true,
  },
];

function Home() {
  const [sampleId, setSampleId] = useState(SAMPLES[0]?.id ?? "posta");
  const sample = SAMPLES.find((item) => item.id === sampleId) ?? SAMPLES[0];
  const analysis = useMemo(() => analyzeRules(sample?.text ?? ""), [sample]);

  return (
    <div className="atmosphere relative min-h-[100dvh] bg-bg text-fg" data-testid="landing">
      <div className="grain pointer-events-none absolute inset-0" aria-hidden="true" />

      {/* First viewport: one composition — brand + headline + line + CTAs */}
      <section
        className="relative z-10 flex min-h-[100dvh] flex-col"
        data-testid="landing-hero"
      >
        <header className="mx-auto flex w-full max-w-5xl items-center justify-between px-5 pt-[max(1.25rem,env(safe-area-inset-top))]">
          <span className="sr-only">Štít</span>
          <Link
            to="/kontrola"
            search={{ text: "", url: "", title: "", vzor: "" }}
            className="ml-auto inline-flex min-h-11 items-center rounded-xl bg-brass px-4 text-sm font-semibold text-ink"
            data-testid="landing-cta-header"
          >
            Skontrolovať
          </Link>
        </header>

        <div className="mx-auto flex w-full max-w-3xl flex-1 flex-col justify-center px-5 pb-16 pt-8">
          <p
            className="anim-rise font-display text-[clamp(3.5rem,14vw,6.5rem)] leading-[0.92] tracking-tight text-fg"
            data-testid="landing-brand"
          >
            Štít
          </p>
          <h1 className="anim-rise-delay mt-5 max-w-xl font-display text-[clamp(1.75rem,5vw,2.75rem)] leading-tight text-fg">
            Je to podvod? Opýtaj sa.
          </h1>
          <p className="anim-rise-delay mt-4 max-w-md text-lg text-muted">
            Over správu, odkaz alebo screenshot za pár sekúnd. Po slovensky — aj pre mamu.
          </p>
          <div className="anim-rise-delay mt-8 flex flex-wrap gap-3" data-testid="landing-cta-group">
            <PrimaryLink to="/kontrola">Vyskúšať zadarmo</PrimaryLink>
            <a
              href="#ako"
              className="inline-flex min-h-12 items-center rounded-xl border border-line px-5 text-base text-fg"
            >
              Ako to funguje
            </a>
          </div>
        </div>
      </section>

      <main className="relative z-10">
        <section id="ako" className="border-t border-line">
          <div className="mx-auto grid w-full max-w-5xl gap-10 px-5 py-16 md:grid-cols-2 md:items-start">
            <div>
              <h2 className="font-display text-3xl text-fg md:text-4xl">Skús ukážku</h2>
              <p className="mt-3 text-muted">
                Beží na miestnych pravidlách, bez odoslania správy. V aplikácii sa pridá aj AI a forenzný záznam.
              </p>
              <div className="mt-5 flex flex-wrap gap-2">
                {SAMPLES.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSampleId(item.id)}
                    className={`min-h-11 px-3 text-sm ${
                      item.id === sampleId
                        ? "bg-brass font-semibold text-ink"
                        : "bg-surface text-muted"
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
              <p className="mt-4 whitespace-pre-wrap text-sm leading-relaxed text-fg">{sample?.text}</p>
            </div>
            <div>{analysis && <VerdictCard analysis={analysis} compact />}</div>
          </div>
        </section>

        <section className="border-t border-line bg-raised/40">
          <div className="mx-auto grid w-full max-w-5xl gap-8 px-5 py-14 md:grid-cols-3">
            {[
              ["1", "Vlož správu", "Text, odkaz alebo screenshot. Zo schránky, nie z cudzej aplikácie."],
              ["2", "Dostaneš verdikt", "Podvod, podozrivé alebo v poriadku. K tomu skóre, typ a tri dôvody."],
              ["3", "Vieš, čo spraviť", "Zmazať, neklikať, zavolať banke. V rodine sa to dozvie aj strážca."],
            ].map(([step, title, body]) => (
              <div key={step}>
                <p className="font-display text-3xl text-brass">{step}</p>
                <h2 className="mt-2 text-2xl">{title}</h2>
                <p className="mt-2 text-muted">{body}</p>
              </div>
            ))}
          </div>
        </section>

        <section id="rodina" className="mx-auto grid w-full max-w-5xl gap-8 px-5 py-16 md:grid-cols-2 md:items-center">
          <div>
            <h2 className="font-display text-4xl">Chráň mamu, aj keď nie si pri nej.</h2>
            <p className="mt-4 text-lg text-muted">
              Syn vytvorí rodinu a pošle pozvánku. Keď mama skontroluje podvod, syn vidí len verdikt a typ.
              Celý text správy nie, pokiaľ to mama sama nepovolí.
            </p>
            <ul className="mt-4 space-y-2 text-fg">
              <li>Veľké tlačidlo Zavolať synovi.</li>
              <li>Jednoduchá obrazovka, väčšie písmo, bez menu.</li>
              <li>Žiadna reklama a žiadny predaj dát.</li>
            </ul>
            <div className="mt-6">
              <PrimaryLink to="/rodina">Vytvoriť rodinu</PrimaryLink>
            </div>
          </div>
          <div className="border border-line bg-surface/80 p-5">
            <p className="text-sm text-faint">Upozornenie pre strážcu</p>
            <p className="mt-3 font-display text-3xl leading-tight">Mama dostala podvodnú SMS.</p>
            <p className="mt-3 text-muted">Falošná pošta. Nič nezadala. Verdikt: podvod, skóre 92.</p>
            <div className="mt-5 flex items-center gap-3 bg-bg px-4 py-3">
              <Mark className="size-8 text-brass" />
              <span className="text-sm">Text správy ostal u mamy.</span>
            </div>
          </div>
        </section>

        <section id="cena" className="border-t border-line">
          <div className="mx-auto w-full max-w-5xl px-5 py-16">
            <h2 className="font-display text-4xl">Koľko to stojí</h2>
            <p className="mt-2 max-w-lg text-muted">
              Platba kartou príde pri spustení. Teraz si plány môžeš v profile prepnúť a pozrieť, čo v nich je.
            </p>
            <div className="mt-8 grid gap-6 md:grid-cols-3">
              {PLANS.map((plan) => (
                <article
                  key={plan.name}
                  className={`flex flex-col border p-5 ${
                    plan.featured ? "border-brass bg-surface/60" : "border-line"
                  }`}
                >
                  <h3 className="text-2xl">{plan.name}</h3>
                  <p className="mt-3 font-display text-4xl">
                    {plan.price}{" "}
                    <span className="font-sans text-base text-muted">{plan.period}</span>
                  </p>
                  <ul className="mt-4 flex-1 space-y-2 text-sm text-muted">
                    {plan.points.map((point) => (
                      <li key={point}>{point}</li>
                    ))}
                  </ul>
                  <Link
                    to={plan.href}
                    search={
                      plan.href === "/rodina"
                        ? { kod: "" }
                        : { text: "", url: "", title: "", vzor: "" }
                    }
                    className={`mt-6 inline-flex min-h-12 items-center justify-center rounded-xl px-4 font-semibold ${
                      plan.featured ? "bg-brass text-ink" : "bg-surface text-fg"
                    }`}
                  >
                    {plan.cta}
                  </Link>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section className="mx-auto w-full max-w-3xl px-5 pb-16">
          <h2 className="font-display text-4xl">Otázky</h2>
          <div className="mt-6 divide-y divide-line border-y border-line">
            {[
              [
                "Ukladáte text správy?",
                "Predvolene nie. Uloží sa verdikt, typ a skóre. Text len ak to v profile zapneš. Číslo karty a rodné číslo sa pred uložením skryjú.",
              ],
              [
                "Je verdikt záruka?",
                "Nie. Štít je pomocník. Keď váha, skôr povie podozrivé ako v poriadku. Pri peniazoch volaj banku.",
              ],
              [
                "Ako to zruším?",
                "Údaje v tomto telefóne zmažeš v profile jedným tlačidlom. Predplatné pôjde zrušiť na dva kliky, keď budú platby zapnuté.",
              ],
              [
                "Funguje to na iPhone?",
                "Áno. Správu skopíruješ a vložíš, alebo pošleš screenshot. Návod má tri kroky.",
              ],
            ].map(([q, a]) => (
              <details key={q} className="group py-4">
                <summary className="flex min-h-12 items-center justify-between gap-4 text-lg">
                  {q}
                  <span className="text-brass group-open:rotate-45">+</span>
                </summary>
                <p className="mt-2 text-muted">{a}</p>
              </details>
            ))}
          </div>
        </section>
      </main>

      <footer className="relative z-10 border-t border-line px-5 py-8">
        <div className="mx-auto flex w-full max-w-5xl flex-col gap-3 text-sm text-faint md:flex-row md:items-center md:justify-between">
          <p>{DISCLAIMER}</p>
          <div className="flex gap-4">
            <Wordmark />
            <Link to="/navod">Návod</Link>
            <Link to="/varovania">Varovania</Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
