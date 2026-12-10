// 05 web adapter: launch, drive, observe, measure and capture a page, then hold it to budgets.
// Needs Playwright in the project (npm install --save-dev playwright).
//
//   node 05-adapters/web.mjs http://localhost:3000 [--screens /,/cart] [--max-requests 10]
//        [--max-ms 3000] [--network fast|slow3g] [--out 05-evidence]
//
// Exits 1 when a budget is exceeded, a page logs an error, or a basic accessibility rule fails.
// Screenshots and a measurements file are written to --out as evidence.
import fs from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);
const flag = (name, otherwise) => {
  const i = args.indexOf(`--${name}`);
  return i < 0 ? otherwise : args[i + 1];
};
const base = args.find((a) => /^https?:|^file:/.test(a));
if (!base) {
  console.error("say the address of the running app");
  process.exit(2);
}
const screens = flag("screens", "").split(",").filter(Boolean);
const maxRequests = Number(flag("max-requests", "0"));
const maxMs = Number(flag("max-ms", "0"));
const network = flag("network", "fast");
const out = flag("out", "05-evidence");
const NETWORKS = { slow3g: { latency: 400, downloadThroughput: 50_000, uploadThroughput: 50_000 } };

const { chromium } = await import(process.env.PLAYWRIGHT_MODULE ?? "playwright");
const browser = await chromium.launch(process.env.PLAYWRIGHT_CHANNEL ? { channel: process.env.PLAYWRIGHT_CHANNEL } : {});
fs.mkdirSync(out, { recursive: true });
const results = [];
const failures = [];

for (const screen of screens.length ? screens : [""]) {
  const url = screen ? new URL(screen, base).href : base;
  const page = await browser.newPage();
  const requests = [];
  const errors = [];
  page.on("request", (r) => requests.push(r.url()));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", (e) => errors.push(String(e)));
  if (NETWORKS[network]) {
    const session = await page.context().newCDPSession(page);
    await session.send("Network.emulateNetworkConditions", { offline: false, ...NETWORKS[network] });
  }
  const started = Date.now();
  await page.goto(url, { waitUntil: "load", timeout: 60_000 });
  const ms = Date.now() - started;
  const name = (screen || "home").replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "") || "home";
  await page.screenshot({ path: path.join(out, `${name}.png`), fullPage: true });
  const access = await page.evaluate(() => {
    const found = [];
    for (const img of document.querySelectorAll("img:not([alt])")) found.push(`image without alt: ${img.getAttribute("src")}`);
    for (const el of document.querySelectorAll("button, a[href], input:not([type=hidden]), select, textarea")) {
      const name = (el.textContent || "").trim() || el.getAttribute("aria-label") || el.getAttribute("title") || el.labels?.[0]?.textContent || el.getAttribute("alt") || el.querySelector("img[alt]")?.getAttribute("alt");
      if (!name) found.push(`control with no name: <${el.tagName.toLowerCase()}>`);
      const box = el.getBoundingClientRect();
      if (el.tagName === "BUTTON" && box.width && (box.width < 24 || box.height < 24)) found.push(`button smaller than 24px: ${name ?? el.outerHTML.slice(0, 60)}`);
    }
    if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) found.push("the page scrolls sideways");
    return found;
  });
  if (maxRequests && requests.length > maxRequests) failures.push(`${url}: ${requests.length} requests, the budget is ${maxRequests}`);
  if (maxMs && ms > maxMs) failures.push(`${url}: loaded in ${ms} ms, the budget is ${maxMs}`);
  failures.push(...errors.map((e) => `${url}: error: ${e}`), ...access.map((a) => `${url}: ${a}`));
  results.push({ url, ms, requests: requests.length, errors, access, network, screenshot: `${name}.png` });
  await page.close();
}
await browser.close();
fs.writeFileSync(path.join(out, "web.json"), JSON.stringify(results, null, 2));
for (const r of results) console.log(`${r.url}: ${r.requests} request(s), ${r.ms} ms on ${r.network}`);
for (const f of failures) console.log(f);
process.exit(failures.length ? 1 : 0);
