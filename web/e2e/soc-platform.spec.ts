import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';

const ORIGIN = 'http://127.0.0.1:4322';

function attachStrictMonitors(page: Page): {
  consoleErrors: string[];
  pageErrors: string[];
  cspViolations: string[];
  externalRequests: string[];
} {
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const cspViolations: string[] = [];
  const externalRequests: string[] = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(err.message);
  });
  page.on('request', (req) => {
    const url = req.url();
    if (
      !url.startsWith(ORIGIN) &&
      !url.startsWith('data:') &&
      !url.startsWith('blob:')
    ) {
      externalRequests.push(url);
    }
  });

  void page.addInitScript(() => {
    window.addEventListener('securitypolicyviolation', (ev) => {
      const list = ((window as unknown as { __cspViolations?: string[] }).__cspViolations ??= []);
      list.push(`${ev.violatedDirective}: ${ev.blockedURI}`);
    });
  });

  return { consoleErrors, pageErrors, cspViolations, externalRequests };
}

async function assertCleanRuntime(
  page: Page,
  monitors: ReturnType<typeof attachStrictMonitors>,
): Promise<void> {
  const inlineViolations = await page.evaluate(
    () => (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? [],
  );
  expect(inlineViolations, 'Aucune violation CSP').toEqual([]);
  expect(monitors.consoleErrors, 'Aucune erreur console').toEqual([]);
  expect(monitors.pageErrors, 'Aucune exception JS').toEqual([]);
  expect(monitors.externalRequests, 'Aucune requête réseau externe').toEqual([]);
}

test.describe('ThreatMap France — Intégration SOC, HUD, CSP & Accessibilité RGAA/WCAG 2.1 AA', () => {
  test('applique une CSP stricte sur HTTP et aucune requête externe sur toutes les routes', async ({
    page,
  }) => {
    const monitors = attachStrictMonitors(page);
    const routes = [
      '/',
      '/evenements/',
      '/incidents/demo-0001/',
      '/sources/',
      '/methodologie/',
      '/a-propos/',
      '/mentions-legales/',
      '/droit-de-reponse/',
    ];

    for (const route of routes) {
      const response = await page.goto(route, { waitUntil: 'networkidle' });
      expect(response?.status(), `HTTP 200 attendu sur ${route}`).toBe(200);
      const headers = response?.headers() ?? {};
      const csp = headers['content-security-policy'] ?? '';

      expect(csp).toContain("default-src 'self'");
      expect(csp).toContain("connect-src 'self'");
      expect(csp).toContain("object-src 'none'");
      expect(csp).not.toContain("'unsafe-inline'");
      expect(csp).not.toContain("'unsafe-eval'");
      expect(headers['x-content-type-options']).toBe('nosniff');
      expect(headers['referrer-policy']).toBe('no-referrer');

      if (route !== '/' && route !== '/evenements/') {
        expect(csp).toContain("script-src 'none'");
      } else {
        expect(csp).toContain("script-src 'self'");
      }
    }

    await assertCleanRuntime(page, monitors);
  });

  test('affiche les 6 vecteurs stratégiques et ouvre les panneaux HUD verre dépoli', async ({
    page,
  }) => {
    const monitors = attachStrictMonitors(page);
    await page.goto('/', { waitUntil: 'networkidle' });

    const vectorIds = ['ransomware', 'cve_kev', 'cert_fr', 'euvd', 'misp', 'oiv_sectors'];
    for (const id of vectorIds) {
      await expect(page.locator(`[data-vector-btn="${id}"]`)).toBeVisible();
    }

    // Ouvre le panneau HUD RANSOMWARE
    await page.click('[data-vector-btn="ransomware"]');
    const dialog = page.locator('[role="dialog"]');
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('RANSOMWARE');
    await expect(dialog).toContainText('claimed by');

    const backdropFilter = await page
      .locator('.soc-hud-backdrop')
      .evaluate((el) => getComputedStyle(el).backdropFilter);
    expect(backdropFilter).toContain('blur(12px)');

    // Fermeture clavier Escape
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();

    // Ouvre OIV / SECTEURS et applique le filtre OIV depuis le HUD
    await page.click('[data-vector-btn="oiv_sectors"]');
    await expect(dialog).toContainText('OIV / SECTEURS');
    await dialog.getByRole('button', { name: 'Filtrer secteurs OIV' }).click();
    await expect(dialog).toBeHidden();
    expect(page.url()).toContain('secteur=oiv');

    await assertCleanRuntime(page, monitors);
  });

  test('filtre multicritères, persistance URLSearchParams et zéro cookie/localStorage', async ({
    page,
    context,
  }) => {
    const monitors = attachStrictMonitors(page);
    await page.goto('/', { waitUntil: 'networkidle' });

    await page.selectOption('#filter-periode', '30d');
    await page.selectOption('#filter-secteur', 'sante');
    await page.selectOption('#filter-groupe', 'groupe-delta');

    await expect.poll(() => new URL(page.url()).searchParams.get('periode')).toBe('30d');
    await expect.poll(() => new URL(page.url()).searchParams.get('secteur')).toBe('sante');
    await expect.poll(() => new URL(page.url()).searchParams.get('groupe')).toBe('groupe-delta');

    const filteredCountText = await page.locator('#feed-visible-count').textContent();

    // Réplication exacte après rechargement depuis l'URL partagée
    await page.reload({ waitUntil: 'networkidle' });
    await expect(page.locator('#filter-periode')).toHaveValue('30d');
    await expect(page.locator('#filter-secteur')).toHaveValue('sante');
    await expect(page.locator('#filter-groupe')).toHaveValue('groupe-delta');
    await expect(page.locator('#feed-visible-count')).toHaveText(filteredCountText ?? '');

    // Vérification vie privée stricte : 0 cookie, 0 localStorage
    const cookies = await context.cookies();
    expect(cookies).toEqual([]);
    const storageLengths = await page.evaluate(() => ({
      local: window.localStorage.length,
      session: window.sessionStorage.length,
    }));
    expect(storageLengths).toEqual({ local: 0, session: 0 });

    await assertCleanRuntime(page, monitors);
  });

  test('hydrate MapLibre GL sous CSP stricte (worker-src self), DROM et popup normalisée', async ({
    page,
  }) => {
    const monitors = attachStrictMonitors(page);
    await page.goto('/', { waitUntil: 'networkidle' });

    await expect(page.locator('[data-map-ready="true"]')).toBeVisible();
    const canvasBox = await page.locator('canvas.maplibregl-canvas').boundingBox();
    expect(canvasBox?.width ?? 0).toBeGreaterThan(200);
    expect(canvasBox?.height ?? 0).toBeGreaterThan(200);

    await page.click('[data-territory-btn="974"]');
    await expect.poll(() => new URL(page.url()).searchParams.get('territoire')).toBe('974');
    await expect.poll(() => new URL(page.url()).searchParams.get('dept')).toBe('974');

    await page.click('[data-territory-btn="metro"]');
    await expect.poll(() => new URL(page.url()).searchParams.get('dept')).toBeNull();

    await assertCleanRuntime(page, monitors);
  });

  test('respecte WCAG 2.1 AA / RGAA via Axe-core (Dark, Light et toutes les routes)', async ({
    page,
  }) => {
    const monitors = attachStrictMonitors(page);
    const routes = [
      '/',
      '/evenements/',
      '/incidents/demo-0001/',
      '/sources/',
      '/methodologie/',
      '/a-propos/',
      '/mentions-legales/',
      '/droit-de-reponse/',
    ];

    for (const route of routes) {
      await page.goto(route, { waitUntil: 'networkidle' });
      const results = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
        .analyze();
      expect(results.violations, `Violations Axe sur ${route}`).toEqual([]);
    }

    // Contrôle supplémentaire en thème clair sur l'accueil SOC
    await page.goto('/?theme=light', { waitUntil: 'networkidle' });
    await expect(page.locator('html')).toHaveClass(/theme-light/);
    const lightResults = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(lightResults.violations, 'Violations Axe en thème clair sur /').toEqual([]);

    await assertCleanRuntime(page, monitors);
  });

  test('valide l’étanchéité éthique des fiches incidents (revendiqué, confirmé, démenti)', async ({
    page,
  }) => {
    const monitors = attachStrictMonitors(page);

    await page.goto('/incidents/demo-0001/', { waitUntil: 'networkidle' });
    await expect(page.locator('body')).toContainText("Revendiqué n'est pas confirmé");
    await expect(page.locator('body')).toContainText('claimed by');
    await expect(page.locator('body')).toContainText('Revendiqué (non confirmé)');

    await page.goto('/incidents/demo-0022/', { waitUntil: 'networkidle' });
    await expect(page.locator('body')).toContainText('Confirmé publiquement');
    await expect(page.locator('body')).toContainText('claimed by');

    await page.goto('/incidents/demo-0017/', { waitUntil: 'networkidle' });
    await expect(page.locator('body')).toContainText('Démenti publiquement');
    await expect(page.locator('body')).toContainText('claimed by');

    await assertCleanRuntime(page, monitors);
  });
});
