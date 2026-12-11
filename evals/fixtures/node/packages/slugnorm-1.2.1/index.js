export function normalizeSlug(text) {
  return text.trim().toLowerCase().replace(/\s+/g, "-").replace(/-{2,}/g, "-");
}
