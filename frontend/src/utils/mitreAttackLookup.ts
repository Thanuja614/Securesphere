export function buildMitreUrl(techniqueId: string): string {
  const normalized = techniqueId.trim().toUpperCase().replace('.', '/');
  return `https://attack.mitre.org/techniques/${normalized}/`;
}
