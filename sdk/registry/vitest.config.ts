import { fileURLToPath } from 'node:url';

import { defineConfig } from 'vitest/config';

const sdk = (file: string) => fileURLToPath(new URL(`../typescript/src/${file}`, import.meta.url));

export default defineConfig({
  resolve: {
    // Tests use the SDK sources, as the SDK's own tests do, so they need no prior build.
    alias: [
      { find: /^@solqrypt\/sdk\/node$/, replacement: sdk('node.ts') },
      { find: /^@solqrypt\/sdk\/wasm$/, replacement: sdk('wasm.ts') },
      { find: /^@solqrypt\/sdk$/, replacement: sdk('index.ts') },
      {
        find: /^@solqrypt\/registry$/,
        replacement: fileURLToPath(new URL('./src/index.ts', import.meta.url)),
      },
    ],
  },
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
    testTimeout: 120_000,
  },
});
