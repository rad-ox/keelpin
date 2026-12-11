export function roundTaxCents(netCents, rateBasisPoints) {
  const scaledCents = netCents * rateBasisPoints;
  return Math.sign(scaledCents) * Math.floor((Math.abs(scaledCents) + 5000) / 10000) || 0;
}
