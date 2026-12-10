// 05 process adapter, for services, backends and command line tools: launch, let it sit idle,
// measure what it still holds, and keep the measurement as evidence.
//
//   node 05-adapters/process.mjs [--idle 5] [--max-rss-mb 100] [--max-cpu 5] [--max-handles 50]
//        [--out 05-evidence] -- node server.js
//
// Exits 1 when a budget is exceeded or the process died before the measurement.
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);
const split = args.indexOf("--");
const command = split < 0 ? [] : args.slice(split + 1);
const flag = (name, otherwise) => {
  const i = args.slice(0, split).indexOf(`--${name}`);
  return i < 0 ? otherwise : args[i + 1];
};
if (!command.length) {
  console.error("say the command to measure after --");
  process.exit(2);
}
const idle = Number(flag("idle", "5"));
const budgets = { rss_mb: Number(flag("max-rss-mb", "0")), cpu: Number(flag("max-cpu", "0")), handles: Number(flag("max-handles", "0")) };
const out = flag("out", "05-evidence");

const child = spawn(command[0], command.slice(1), { stdio: "ignore", detached: true });
let exited = null;
child.on("exit", (code) => (exited = code));
await new Promise((r) => setTimeout(r, idle * 1000));
const read = (cmd, argv) => {
  try {
    return execFileSync(cmd, argv, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  } catch {
    return "";
  }
};
let measured = null;
if (exited === null) {
  const [rss, cpu] = read("ps", ["-o", "rss=,%cpu=", "-p", String(child.pid)]).trim().split(/\s+/).map(Number);
  const open = read("lsof", ["-p", String(child.pid)]).split("\n").filter(Boolean).length - 1;
  measured = { command: command.join(" "), idle_seconds: idle, rss_mb: Math.round((rss / 1024) * 10) / 10, cpu, handles: Math.max(open, 0) };
  try {
    process.kill(-child.pid);
  } catch {}
}
fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(path.join(out, "process.json"), JSON.stringify(measured ?? { command: command.join(" "), died: exited }, null, 2));
if (!measured) {
  console.log(`it exited (${exited}) before ${idle}s: nothing to measure`);
  process.exit(1);
}
console.log(`after ${idle}s idle: ${measured.rss_mb} MB, ${measured.cpu}% CPU, ${measured.handles} open handles`);
const over = Object.entries(budgets).filter(([k, max]) => max && measured[k] > max);
for (const [k, max] of over) console.log(`over budget: ${k} is ${measured[k]}, the budget is ${max}`);
process.exit(over.length ? 1 : 0);
