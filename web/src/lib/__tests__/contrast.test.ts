import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const TOKENS_PATH = path.resolve(TEST_DIR, '../../styles/tokens.css');
const GLOBAL_PATH = path.resolve(TEST_DIR, '../../styles/global.css');

/** Extrait les propriétés personnalisées CSS pour les tests de contraste. */
function extractCssVariables(blockBody: string): Record<string, string> {
  const vars: Record<string, string> = {};
  const varRegex = /(--soc-[a-z0-9-]+)\s*:\s*(#[0-9A-Fa-f]{6})\s*;/g;
  for (const match of blockBody.matchAll(varRegex)) {
    const name = match[1];
    const value = match[2];
    if (name && value) {
      vars[name] = value.toUpperCase();
    }
  }
  return vars;
}

/** Calcule la luminance relative d'une couleur selon les règles WCAG. */
function relativeLuminance(hex: string): number {
  const clean = hex.replace('#', '');
  const r = Number.parseInt(clean.slice(0, 2), 16) / 255;
  const g = Number.parseInt(clean.slice(2, 4), 16) / 255;
  const b = Number.parseInt(clean.slice(4, 6), 16) / 255;

  /** Convertit une composante sRGB en intensité linéaire. */
  const toLinear = (c: number): number =>
    c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;

  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

/** Calcule le rapport de contraste WCAG entre deux couleurs. */
function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const brighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (brighter + 0.05) / (darker + 0.05);
}

describe('Design Tokens SOC & Accessibilité WCAG 2.1 AA', () => {
  const css = readFileSync(TOKENS_PATH, 'utf-8');

  it('contient la palette SOC Dark requise et la bascule .theme-light / prefers-color-scheme', () => {
    expect(css).toContain('#05070B');
    expect(css).toContain('#0B0F17');
    expect(css).toContain('#111827');
    expect(css).toContain('.theme-light');
    expect(css).toContain('.theme-dark');
    expect(css).toContain('prefers-color-scheme: light');
  });

  it('garantit un contraste >= 4.5:1 en thème SOC Dark sur toutes les surfaces', () => {
    const rootMatch = css.match(/:root\s*\{([\s\S]*?)\n\}/);
    expect(rootMatch?.[1]).toBeTruthy();
    const darkVars = extractCssVariables(rootMatch?.[1] ?? '');

    const surfaces = ['--soc-bg-base', '--soc-bg-surface', '--soc-bg-elevated'];
    const foregrounds = [
      '--soc-text-primary',
      '--soc-text-secondary',
      '--soc-text-muted',
      '--soc-accent-cyan',
      '--soc-threat-critical',
      '--soc-threat-high',
      '--soc-threat-medium',
      '--soc-threat-info',
      '--soc-threat-neutral',
      '--soc-status-claimed',
      '--soc-status-corroborated',
      '--soc-status-confirmed',
      '--soc-status-denied',
      '--soc-status-nominal',
      '--soc-focus-ring',
    ];

    for (const surface of surfaces) {
      const bg = darkVars[surface];
      expect(bg).toBeTruthy();
      for (const fgToken of foregrounds) {
        const fg = darkVars[fgToken];
        expect(fg).toBeTruthy();
        const ratio = contrastRatio(fg!, bg!);
        expect(ratio, `Dark ${fgToken} (${fg}) sur ${surface} (${bg})`).toBeGreaterThanOrEqual(4.5);
      }
    }

    expect(
      contrastRatio(darkVars['--soc-warning-text']!, darkVars['--soc-warning-bg']!),
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrastRatio(darkVars['--soc-bg-base']!, darkVars['--soc-accent-cyan']!),
    ).toBeGreaterThanOrEqual(4.5);
  });

  it('garantit un contraste >= 4.5:1 en thème .theme-light sur toutes les surfaces', () => {
    const lightMatch = css.match(/:root\.theme-light\s*\{([\s\S]*?)\n\}/);
    expect(lightMatch?.[1]).toBeTruthy();
    const lightVars = extractCssVariables(lightMatch?.[1] ?? '');

    const surfaces = ['--soc-bg-base', '--soc-bg-surface', '--soc-bg-elevated'];
    const foregrounds = [
      '--soc-text-primary',
      '--soc-text-secondary',
      '--soc-text-muted',
      '--soc-accent-cyan',
      '--soc-threat-critical',
      '--soc-threat-high',
      '--soc-threat-medium',
      '--soc-threat-info',
      '--soc-threat-neutral',
      '--soc-status-claimed',
      '--soc-status-corroborated',
      '--soc-status-confirmed',
      '--soc-status-denied',
      '--soc-status-nominal',
      '--soc-focus-ring',
    ];

    for (const surface of surfaces) {
      const bg = lightVars[surface];
      expect(bg).toBeTruthy();
      for (const fgToken of foregrounds) {
        const fg = lightVars[fgToken];
        expect(fg).toBeTruthy();
        const ratio = contrastRatio(fg!, bg!);
        expect(ratio, `Light ${fgToken} (${fg}) sur ${surface} (${bg})`).toBeGreaterThanOrEqual(
          4.5,
        );
      }
    }

    expect(
      contrastRatio(lightVars['--soc-warning-text']!, lightVars['--soc-warning-bg']!),
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrastRatio(lightVars['--soc-bg-base']!, lightVars['--soc-accent-cyan']!),
    ).toBeGreaterThanOrEqual(4.5);
  });

  it('inclut des styles @media print dédiés pour export PDF souverain', () => {
    const globalCss = readFileSync(GLOBAL_PATH, 'utf-8');
    expect(globalCss).toContain('@media print');
    expect(globalCss).toContain('break-inside: avoid');
    expect(globalCss).toContain('a[href^="http"]::after');
  });
});
