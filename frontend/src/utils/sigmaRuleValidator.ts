export function hasRequiredSigmaSections(yamlText: string): boolean {
  const lower = yamlText.toLowerCase();
  return lower.includes('title:') && lower.includes('detection:') && lower.includes('selection:');
}
