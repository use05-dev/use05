// A task's contract on the console: its kind, what done means, what it covers and who has looked.
// Nothing is shown for a task with no class, or a record from a 05 that does not send one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { contractRows } from "../src/api.ts";

test("a contract reads as rows, and a block asks for attention", () => {
  const rows = contractRows({ contract: { class: "bugfix", criteria: [{ id: "A1", check: "retries stop after three" }], census: ["screens"], signed_off: [{ role: "verifier", pass: true }, { role: "reviewer", pass: false }] } });
  assert.deepEqual(
    rows.map((r) => [r.label, r.text, !!r.attention]),
    [["Kind", "bugfix", false], ["Done means", "retries stop after three", false], ["Covers", "everything in screens", false], ["verifier", "passed it", false], ["reviewer", "blocked it", true]],
  );
});

test("no class, no section", () => {
  assert.deepEqual(contractRows({ contract: { class: null, criteria: [] } }), []);
  assert.deepEqual(contractRows({}), []);
});
