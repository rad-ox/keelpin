export function roundTaxCents(netCents, rateBasisPoints) {
  const scaledCents = netCents * rateBasisPoints;
  const magnitude = Math.abs(scaledCents);
  const wholeCents = Math.floor(magnitude / 10000);
  const remainder = magnitude % 10000;
  const roundUp = remainder > 5000 || (remainder === 5000 && wholeCents % 2 === 1);
  return Math.sign(scaledCents) * (wholeCents + Number(roundUp)) || 0;
}
