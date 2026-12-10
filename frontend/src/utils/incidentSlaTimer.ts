export function computeMinutesRemaining(deadlineIso: string, nowMs = Date.now()): number {
  const diffMs = Date.parse(deadlineIso) - nowMs;
  return Math.max(0, Math.floor(diffMs / 60000));
}
