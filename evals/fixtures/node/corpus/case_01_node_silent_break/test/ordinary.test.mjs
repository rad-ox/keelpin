import assert from "node:assert/strict";
import { test } from "node:test";
import { articlePath } from "../consumer_app.mjs";

test("article titles produce lowercase URL paths", () => {
  assert.equal(articlePath("  Hello World "), "/articles/hello-world");
});
