import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

// Explicit, because this example lives inside the library repo now: vitest
// walks up looking for a config and would otherwise inherit the parent's
// `include: ['test/**/*.test.ts']`, which does not match this suite's
// `.spec.ts` naming — the tests would silently not run.
export default defineConfig({
  test: {
    root: import.meta.dirname,
    // The example and the guard can resolve different undici installations.
    // Match the import specifier before pnpm resolves either copy.
    alias: { undici: fileURLToPath(new URL('./test/no-connector.ts', import.meta.url)) },
    include: ['test/**/*.spec.ts'],
    // Apply the Worker environment mocks inside the installed guard as well.
    server: { deps: { inline: ['@devslab/ssrf-guard-js'] } },
  },
});
