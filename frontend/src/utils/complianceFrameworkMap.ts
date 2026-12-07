export function computePassPercentage(passed: number, total: number): number {
  if (total <= 0) return 0;
  return Math.round((passed / total) * 100);
}
