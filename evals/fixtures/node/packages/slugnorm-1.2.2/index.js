const whitespace = /\s+/g;

export function normalizeSlug(text) {
  return text.trim().toLowerCase().replace(whitespace, "-");
}
