import { defineConfig } from 'vitest/config';

// Runs only the lab's tests, without the viewer build that `npm test` runs first, so a copy of the lab alone can test itself.
export default defineConfig({
  test: { environment: 'node', include: ['test/lab-*.test.ts'] },
});
