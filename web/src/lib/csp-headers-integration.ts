import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AstroIntegration } from 'astro';

/** Extrait la politique de sécurité du contenu déclarée dans le HTML. */
function extractMetaCsp(html: string): string | null {
  const match =
    /<meta\s+http-equiv=(?:"content-security-policy"|'content-security-policy')\s+content=(?:"([^"]+)"|'([^']+)')/i.exec(
      html,
    );
  return match?.[1] ?? match?.[2] ?? null;
}

/** Interdit les scripts dans la directive CSP des pages statiques. */
function tightenScriptSrcToNone(csp: string): string {
  if (/script-src\s+[^;]+/i.test(csp)) {
    return csp.replace(/script-src\s+[^;]+/i, "script-src 'none'");
  }
  return `${csp}; script-src 'none'`;
}

/**
 * Génère `dist/_headers` avec les en-têtes HTTP de sécurité alignés sur la CSP stricte Astro.
 */
export function cspHeadersIntegration(): AstroIntegration {
  return {
    name: 'threatmap-csp-headers',
    hooks: {
      'astro:build:done': ({ dir }) => {
        const distDir = fileURLToPath(dir);
        const indexPath = path.join(distDir, 'index.html');
        const indexHtml = readFileSync(indexPath, 'utf-8');
        const baseCsp = extractMetaCsp(indexHtml);

        if (!baseCsp) {
          throw new Error(
            'Balise <meta http-equiv="content-security-policy"> introuvable dans dist/index.html.',
          );
        }

        const staticZeroJsCsp = tightenScriptSrcToNone(baseCsp);
        const zeroJsPrefixes = [
          '/sources/*',
          '/methodologie/*',
          '/a-propos/*',
          '/mentions-legales/*',
          '/droit-de-reponse/*',
          '/incidents/*',
        ];

        const blocks: string[] = [
          [
            '/*',
            `  Content-Security-Policy: ${baseCsp}`,
            '  X-Content-Type-Options: nosniff',
            '  X-Frame-Options: DENY',
            '  Referrer-Policy: no-referrer',
            '  Permissions-Policy: camera=(), microphone=(), geolocation=()',
          ].join('\n'),
        ];

        for (const prefix of zeroJsPrefixes) {
          blocks.push(
            [
              prefix,
              `  Content-Security-Policy: ${staticZeroJsCsp}`,
              '  X-Content-Type-Options: nosniff',
              '  X-Frame-Options: DENY',
              '  Referrer-Policy: no-referrer',
              '  Permissions-Policy: camera=(), microphone=(), geolocation=()',
            ].join('\n'),
          );
        }

        blocks.push(
          [
            '/map-data/*',
            '  Cache-Control: public, max-age=300',
            '  X-Content-Type-Options: nosniff',
          ].join('\n'),
        );

        writeFileSync(path.join(distDir, '_headers'), `${blocks.join('\n\n')}\n`, 'utf-8');
      },
    },
  };
}
