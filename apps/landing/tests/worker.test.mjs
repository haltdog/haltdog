import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import worker from "../_worker.js";
import { buildWorker } from "../scripts/build-worker.mjs";

const SECRET = "pdl_ntfset_test_secret";

class MemKV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v) { this.m.set(k, String(v)); }
}

const assets = { fetch: async (req) => new Response(`asset ${new URL(req.url).pathname}`) };
const env = (kv = new MemKV()) => ({ ASSETS: assets, PADDLE_WEBHOOK_SECRET: SECRET, FOUNDER_PRICE_IDS: "pri_f", HALTDOG_KV: kv });

function signed(body) {
  const ts = Math.floor(Date.now() / 1000);
  const h1 = createHmac("sha256", SECRET).update(`${ts}:${body}`).digest("hex");
  return new Request("https://haltdog.com/api/paddle-webhook", { method: "POST", body, headers: { "Paddle-Signature": `ts=${ts};h1=${h1}` } });
}

test("_worker.js matches the function files (rebuild with node scripts/build-worker.mjs)", () => {
  assert.equal(readFileSync(new URL("../_worker.js", import.meta.url), "utf8"), buildWorker());
});

test("_routes.json sends only /api/* to the worker", () => {
  const routes = JSON.parse(readFileSync(new URL("../_routes.json", import.meta.url), "utf8"));
  assert.deepEqual(routes, { version: 1, include: ["/api/*"], exclude: [] });
});

test("static paths fall through to the assets", async () => {
  const res = await worker.fetch(new Request("https://haltdog.com/terms"), env());
  assert.equal(await res.text(), "asset /terms");
});

test("webhook: signed founder purchase counts a seat; forged call is 401; GET is 405", async () => {
  const kv = new MemKV();
  const body = JSON.stringify({ event_id: "evt_w1", event_type: "subscription.created", data: { customer_id: "ctm_1", items: [{ price: { id: "pri_f" } }] } });
  const ok = await worker.fetch(signed(body), env(kv));
  assert.equal(ok.status, 200);
  assert.equal((await ok.json()).founder, true);
  assert.equal(ok.headers.get("x-content-type-options"), "nosniff");
  assert.equal(ok.headers.get("cache-control"), "no-store");

  const forged = new Request("https://haltdog.com/api/paddle-webhook", { method: "POST", body, headers: { "Paddle-Signature": "ts=1;h1=00" } });
  assert.equal((await worker.fetch(forged, env(kv))).status, 401);
  assert.equal((await worker.fetch(new Request("https://haltdog.com/api/paddle-webhook"), env(kv))).status, 405);

  const seats = await worker.fetch(new Request("https://haltdog.com/api/founder-seats"), env(kv));
  assert.deepEqual(await seats.json(), { total: 50, taken: 1 });
  assert.equal(seats.headers.get("cache-control"), "public, max-age=60");
});

test("unknown /api/ path is a JSON 404", async () => {
  const res = await worker.fetch(new Request("https://haltdog.com/api/nope"), env());
  assert.equal(res.status, 404);
});
