export type TlpMarking = 'TLP:RED' | 'TLP:AMBER' | 'TLP:GREEN' | 'TLP:CLEAR';

export function isIndicatorExpired(expiresAtIso: string | null | undefined, nowMs = Date.now()): boolean {
  if (!expiresAtIso) return false;
  return Date.parse(expiresAtIso) < nowMs;
}
