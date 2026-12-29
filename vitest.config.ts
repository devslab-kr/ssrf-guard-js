import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: false,
    include: ['test/**/*.test.ts'],
    // Keep cold module loads from competing across one process per CPU.
    minWorkers: 1,
    maxWorkers: 2,
  },
});
