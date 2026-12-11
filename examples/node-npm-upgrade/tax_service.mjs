import { roundTaxCents } from "taxround";

export function quoteTax(netCents, rateBasisPoints) {
  return { tax_cents: roundTaxCents(netCents, rateBasisPoints) };
}
