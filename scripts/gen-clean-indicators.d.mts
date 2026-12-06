// Types for gen-clean-indicators.mjs, so test/clean-indicators.test.ts type-checks. Keep it in step with the exports there.
export const DATA: string;
export const PROGRAM: string;
export const BEGIN: string;
export const END: string;
export function cleanerData(data: unknown): {
  prefixes: Record<string, true>; patterns: Record<string, string[]>; names: Record<string, true>; urlPaths: string;
};
export function renderBlock(data: unknown): string;
export function withBlock(program: string, data: unknown): string;
