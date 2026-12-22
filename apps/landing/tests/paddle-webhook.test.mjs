import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { onRequestPost, verifyPaddleSignature, parseSignature, isFounderPurchase } from "../functions/api/paddle-webhook.js";
import { onRequestGet } from "../functions/api/founder-seats.js";

const SECRET = "pdl_ntfset_test_secret";
const FOUNDER = "pri_founder_monthly";
const FOUNDER_YEAR = "pri_founder_12m";

function sign(body, ts = Math.floor(Date.now() / 1000), secret = SECRET) {
  const h1 = createHmac("sha256", secret).update(`${ts}:${body}`).digest("hex");
  return `ts=${ts};h1=${h1}`;
}

class MemKV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v) { this.m.set(k, String(v)); }
}

function req(body, header) {
  return new Request("https://haltdog.com/api/paddle-webhook", {
    method: "POST", body, headers: header ? { "Paddle-Signature": header, "content-type": "application/json" } : {},
  });
}

const env = (kv) => ({ PADDLE_WEBHOOK_SECRET: SECRET, FOUNDER_PRICE_IDS: `${FOUNDER}, ${FOUNDER_YEAR}`, HALTDOG_KV: kv });

function event(id, type, data) {
  return JSON.stringify({ event_id: id, event_type: type, occurred_at: "2026-12-22T08:00:00Z", data });
}

test("parses the Paddle-Signature header", () => {
  assert.deepEqual(parseSignature("ts=1671552777;h1=abc"), { ts: "1671552777", h1: ["abc"] });
});

test("accepts a correct signature, made by an independent HMAC", async () => {
  const body = event("evt_1", "customer.created", { id: "ctm_1" });
  assert.equal(await verifyPaddleSignature(body, sign(body), SECRET), true);
});

test("rejects a tampered body, wrong secret, stale timestamp and missing header", async () => {
  const body = event("evt_1", "customer.created", { id: "ctm_1" });
  assert.equal(await verifyPaddleSignature(body + " ", sign(body), SECRET), false);
  assert.equal(await verifyPaddleSignature(body, sign(body, undefined, "other"), SECRET), false);
  assert.equal(await verifyPaddleSignature(body, sign(body, Math.floor(Date.now() / 1000) - 3600), SECRET), false);
  assert.equal(await verifyPaddleSignature(body, null, SECRET), false);
});

test("handler answers 401 to a forged call and 500 when not configured", async () => {
  const body = event("evt_2", "transaction.completed", {});
  assert.equal((await onRequestPost({ request: req(body, "ts=1;h1=00"), env: env(new MemKV()) })).status, 401);
  assert.equal((await onRequestPost({ request: req(body, sign(body)), env: {} })).status, 500);
});

test("counts each founder once: new subscription, one-time 12-month purchase; not renewals or duplicates", async () => {
  const kv = new MemKV();
  const send = async (body) => (await onRequestPost({ request: req(body, sign(body)), env: env(kv) })).json();
  const items = (id) => [{ price: { id } }];

  let r = await send(event("evt_a", "subscription.created", { customer_id: "ctm_A", items: items(FOUNDER) }));
  assert.equal(r.founder, true);
  r = await send(event("evt_a", "subscription.created", { customer_id: "ctm_A", items: items(FOUNDER) }));
  assert.equal(r.duplicate, true);
  r = await send(event("evt_b", "transaction.completed", { customer_id: "ctm_A", subscription_id: "sub_A", origin: "subscription_recurring", items: items(FOUNDER) }));
  assert.equal(r.founder, false);
  r = await send(event("evt_c", "transaction.completed", { customer_id: "ctm_B", origin: "web", items: items(FOUNDER_YEAR) }));
  assert.equal(r.founder, true);
  r = await send(event("evt_d", "subscription.created", { customer_id: "ctm_C", items: items("pri_pro_standard") }));
  assert.equal(r.founder, false);
  assert.equal(await kv.get("founder_count"), "2");

  const seats = await (await onRequestGet({ env: { HALTDOG_KV: kv } })).json();
  assert.deepEqual(seats, { total: 50, taken: 2 });
});

test("without KV the counter reports unknown instead of zero", async () => {
  const seats = await (await onRequestGet({ env: {} })).json();
  assert.equal(seats.taken, null);
  assert.equal(isFounderPurchase({ event_type: "subscription.created", data: { items: [{ price: { id: FOUNDER } }] } }, []), false);
});
