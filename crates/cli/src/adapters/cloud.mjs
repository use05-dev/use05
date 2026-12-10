// 05 cloud adapter: read a Terraform (or OpenTofu) plan and hold it to a few rules, before it is
// applied. Nothing is applied.
//
//   terraform plan -out=tf.plan && terraform show -json tf.plan > plan.json
//   node 05-adapters/cloud.mjs plan.json [--max-monthly-cost 100] [--regions eu-west-1,eu-central-1]
//
// For drift, add a check that runs: terraform plan -detailed-exitcode (it fails when reality
// differs from the code). Exits 1 on any finding.
import { execFileSync } from "node:child_process";
import fs from "node:fs";

const args = process.argv.slice(2);
const flag = (name, otherwise) => {
  const i = args.indexOf(`--${name}`);
  return i < 0 ? otherwise : args[i + 1];
};
const file = args.find((a) => a.endsWith(".json"));
if (!file) {
  console.error("say the plan as JSON: terraform show -json tf.plan > plan.json");
  process.exit(2);
}
const plan = JSON.parse(fs.readFileSync(file, "utf8"));
const regions = flag("regions", "").split(",").filter(Boolean);
const maxCost = Number(flag("max-monthly-cost", "0"));
const found = [];
const STATEFUL = /db|database|rds|sql|bucket|volume|disk|table|queue|kms|key/i;

for (const change of plan.resource_changes ?? []) {
  const actions = change.change?.actions ?? [];
  const after = change.change?.after ?? {};
  const text = JSON.stringify(after);
  if (actions.includes("delete")) found.push(`${change.address}: ${actions.includes("create") ? "replaced" : "destroyed"}${STATEFUL.test(change.type) ? " (it can hold data)" : ""}`);
  if (/"0\.0\.0\.0\/0"|"::\/0"/.test(text) && /ingress|security_group|firewall|nsg/i.test(change.type + text)) found.push(`${change.address}: open to the whole internet`);
  if (/"public-read(-write)?"|"publicly_accessible":true|"block_public_acls":false|"allUsers"/.test(text)) found.push(`${change.address}: publicly readable`);
  if (/\\?"Action\\?":\s*\[?\s*\\?"\*\\?"|"roles\/owner"/.test(text)) found.push(`${change.address}: grants every permission`);
  if (/"(storage_encrypted|encrypted)":false/.test(text)) found.push(`${change.address}: not encrypted`);
  if (/"backup_retention_period":0\b/.test(text)) found.push(`${change.address}: no backups`);
  if (regions.length && typeof after.region === "string" && !regions.includes(after.region)) found.push(`${change.address}: in ${after.region}, outside ${regions.join(", ")}`);
}
if (maxCost) {
  try {
    const cost = JSON.parse(execFileSync("infracost", ["breakdown", "--path", file, "--format", "json"], { encoding: "utf8" }));
    const monthly = Number(cost.totalMonthlyCost ?? 0);
    if (monthly > maxCost) found.push(`estimated ${monthly} a month, the budget is ${maxCost}`);
  } catch {
    found.push("the cost budget could not be checked: infracost is not available");
  }
}
for (const f of found) console.log(f);
console.log(`${(plan.resource_changes ?? []).length} planned change(s), ${found.length} finding(s)`);
process.exit(found.length ? 1 : 0);
