import { articlePath } from "../consumer_app.mjs";

export function observe({ title }) {
  return { path: articlePath(title) };
}
