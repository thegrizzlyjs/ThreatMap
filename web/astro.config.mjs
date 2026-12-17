import preact from '@astrojs/preact';
import { defineConfig } from 'astro/config';
import { cspHeadersIntegration } from './src/lib/csp-headers-integration';

export default defineConfig({
  output: 'static',
  compressHTML: true,
  scopedStyleStrategy: 'where',
  integrations: [preact(), cspHeadersIntegration()],
  experimental: {
    csp: {
      algorithm: 'SHA-256',
      directives: [
        "default-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "img-src 'self' data:",
        "worker-src 'self'",
      ],
      scriptDirective: {
        resources: ["'self'"],
      },
      styleDirective: {
        resources: ["'self'"],
      },
    },
  },
});
