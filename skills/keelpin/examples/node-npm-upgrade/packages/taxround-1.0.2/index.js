export function roundTaxCents(netCents, rateBasisPoints) {
  const scaledCents = netCents * rateBasisPoints;
  const roundedCents = Math.floor((Math.abs(scaledCents) + 5000) / 10000);
  return scaledCents < 0 && roundedCents !== 0 ? -roundedCents : roundedCents;
}
