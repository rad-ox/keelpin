import assert from "node:assert/strict";
import { test } from "node:test";
import { quoteTax } from "../tax_service.mjs";

test("invoice quotes round fractional cents away from a tie correctly", () => {
  assert.deepEqual(quoteTax(10004, 1000), { tax_cents: 1000 });
  assert.deepEqual(quoteTax(10006, 1000), { tax_cents: 1001 });
});
