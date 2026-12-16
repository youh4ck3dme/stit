import { expect, test } from "@playwright/test";

const POSTA = `Slovenská pošta: Vaša zásielka je zadržaná na colnici.
Doplaťte clo 1,20 EUR do 12 hodín.
https://posta-sk.top/platba`;

const MAMI = `Ahoj mami, rozbil sa mi mobil, toto je moje nové číslo. Pošli prosím 200 EUR.`;

test.describe("Štít shell + flows", () => {
  test("landing 100dvh: brand + CTA, no horizontal overflow", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByTestId("landing-brand")).toBeVisible();
    await expect(page.getByTestId("landing-cta-group")).toBeVisible();
    const overflow = await page.evaluate(() => {
      const doc = document.documentElement;
      return doc.scrollWidth > doc.clientWidth + 1;
    });
    expect(overflow).toBe(false);
    const hero = page.getByTestId("landing-hero");
    await expect(hero).toBeVisible();
  });

  test("bottom nav reaches main routes with active state", async ({ page }) => {
    await page.goto("/kontrola");
    await expect(page.getByTestId("bottom-nav")).toBeVisible();
    await page.getByTestId("nav-historia").click();
    await expect(page).toHaveURL(/\/historia/);
    await expect(page.getByTestId("nav-historia")).toHaveAttribute("aria-current", "page");
    await page.getByTestId("nav-profil").click();
    await expect(page).toHaveURL(/\/profil/);
    await page.getByTestId("nav-kontrola").click();
    await expect(page).toHaveURL(/\/kontrola/);
  });

  test("kontrola pošta clo → história detail Podvod", async ({ page }) => {
    await page.goto("/kontrola");
    await page.getByTestId("kontrola-input").fill(POSTA);
    await page.getByTestId("kontrola-submit").click();
    await expect(page).toHaveURL(/\/historia\//, { timeout: 30_000 });
    await expect(page.getByTestId("result-body")).toBeVisible();
    await expect(page.getByText("Podvod").first()).toBeVisible();
  });

  test("ahoj mami → forenzný blok má observation alebo plugin status", async ({ page }) => {
    await page.goto("/kontrola");
    await page.getByTestId("kontrola-input").fill(MAMI);
    await page.getByTestId("kontrola-submit").click();
    await expect(page).toHaveURL(/\/historia\//, { timeout: 30_000 });
    const forensic = page.getByTestId("forensic-panel");
    await expect(forensic).toBeVisible({ timeout: 20_000 });
    // Expand if collapsed
    const open = await forensic.getAttribute("open");
    if (open === null) {
      await page.getByTestId("forensic-toggle").click();
    }
    const hasObs = await page.getByTestId("forensic-observations").count();
    const hasPlugins = await page.getByTestId("forensic-plugins").count();
    const empty = await page.getByTestId("forensic-empty-obs").count();
    expect(hasObs + hasPlugins + empty).toBeGreaterThan(0);
    await expect(page.getByTestId("forensic-score")).toBeVisible();
  });

  test("senior toggle simplifies kontrola shell", async ({ page }) => {
    await page.goto("/profil");
    await page.getByTestId("toggle-senior").check();
    await page.goto("/kontrola");
    await expect(page.getByTestId("app-shell")).toHaveAttribute("data-senior", "true");
    await expect(page.getByTestId("senior-dock")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Je to podvod?" })).toBeVisible();
  });
});

test.describe("production smoke (optional)", () => {
  test.skip(
    !process.env.PLAYWRIGHT_BASE_URL?.includes("vercel.app"),
    "Set PLAYWRIGHT_BASE_URL to production to run",
  );

  test("production landing + kontrola reachable", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByTestId("landing-brand")).toBeVisible();
    await page.goto("/kontrola");
    await expect(page.getByTestId("kontrola-input")).toBeVisible();
  });
});
