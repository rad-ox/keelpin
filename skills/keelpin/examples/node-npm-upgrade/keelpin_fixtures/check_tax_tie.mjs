import { quoteTax } from "../tax_service.mjs";

export function observe({ net_cents, rate_basis_points }) {
  return quoteTax(net_cents, rate_basis_points);
}
