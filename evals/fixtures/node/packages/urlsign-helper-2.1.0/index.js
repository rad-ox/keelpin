export function canonicalQuery(params) {
  const query = new URLSearchParams(Object.entries(params).filter(([, value]) => value !== ""));
  query.sort();
  return query.toString();
}
