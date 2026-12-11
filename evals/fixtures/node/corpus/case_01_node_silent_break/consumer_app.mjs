import { normalizeSlug } from "slugnorm";

export function articlePath(title) {
  return `/articles/${normalizeSlug(title)}`;
}
