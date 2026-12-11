export function normalizeSlug(text) {
  return text.trim().toLowerCase().replace(new RegExp("\\s+", "g"), "-");
}
