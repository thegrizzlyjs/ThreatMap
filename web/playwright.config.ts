import { existsSync } from 'node:fs';
import { defineConfig } from '@playwright/test';

const LOCAL_CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

export default defineConfig({
  testDir: './e2e',
  timeout: 30_000,
  fullyParallel: false,
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:4322',
    viewport: { width: 1280, height: 800 },
    channel: existsSync(LOCAL_CHROME) ? 'chrome' : undefined,
    launchOptions: process.env['CI']
      ? {
          args: ['--use-gl=angle', '--use-angle=swiftshader', '--enable-unsafe-swiftshader'],
        }
      : undefined,
    trace: 'off',
  },
  webServer: {
    command: 'node scripts/serve-dist.mjs',
    url: 'http://127.0.0.1:4322/',
    reuseExistingServer: !process.env['CI'],
    timeout: 15_000,
  },
});
