import type { SeverityLevel } from '../types/api';

export const SEVERITY_WEIGHT: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export function compareSeverityDesc(a: SeverityLevel, b: SeverityLevel): number {
  return SEVERITY_WEIGHT[b] - SEVERITY_WEIGHT[a];
}
