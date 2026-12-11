export function canonicalQuery(params) {
  const query = new URLSearchParams(Object.entries(params));
  query.sort();
  return query.toString();
}
