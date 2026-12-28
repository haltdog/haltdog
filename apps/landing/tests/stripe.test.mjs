// Stripe Managed Payments: the checkout our server makes, the signed webhook, the key, renewals and founder seats.
import test, { afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHmac, webcrypto } from "node:crypto";
import { verifyLicense, GRACE_DAYS, ONE_TIME_DAYS } from "../functions/api/pro.js";
import { CHECKOUTS_PER_MINUTE, orderFromStripe, stripePrices, tooManyCheckouts, verifyStripeSignature } from "../functions/api/stripe.js";
import worker from "../_worker.js";

const SECRET = "whsec_test_secret";
const DAY = 86400;
const PRICES = { founderMonthly: "price_fm", founderFirstYear: "price_fy", proMonthly: "price_pm" };
const NONCE = "0123456789abcdef0123456789abcdef";
const CS = "cs_test_a1B2c3D4e5F6g7H8";

class MemKV {
  constructor() { this.m = new Map(); this.fail = false; }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v) {
    if (this.fail && k.startsWith("lic")) throw new Error("KV down");
    this.m.set(k, String(v));
  }
  async delete(k) { this.m.delete(k); }
}

async function setup() {
  const pair = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const der = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", pair.privateKey));
  const kv = new MemKV();
  const mail = [];
  const env = { STRIPE_SECRET_KEY: "rk_test_x", STRIPE_WEBHOOK_SECRET: SECRET, STRIPE_PRICES: JSON.stringify(PRICES),
    // Paddle's own price ids stay set in Cloudflare; Stripe orders must not depend on them
    FOUNDER_PRICE_IDS: "pri_f", PRO_PRICE_IDS: "pri_p", HALTDOG_KV: kv, EMAIL: { send: async (m) => { mail.push(m); } },
    PRO_SIGNING_KEY: Buffer.from(der.slice(16)).toString("base64") };
  return { kv, env, mail };
}

const post = (path, body, env, headers = {}) => worker.fetch(new Request(`https://haltdog.com${path}`, {
  method: "POST", body: typeof body === "string" ? body : JSON.stringify(body),
  headers: { "content-type": "application/json", origin: "https://haltdog.com", ...headers } }), env);

function deliver(evt, env, { secret = SECRET, t = Math.floor(Date.now() / 1000) } = {}) {
  const body = JSON.stringify(evt);
  const v1 = createHmac("sha256", secret).update(`${t}.${body}`).digest("hex");
  return post("/api/stripe-webhook", body, env, { "Stripe-Signature": `t=${t},v1=${"0".repeat(64)},v1=${v1},v0=abc` });
}

const paid = (price, extra = {}, id = CS) => ({ id: `evt_${id}`, type: "checkout.session.completed", created: 1_800_000_000,
  data: { object: { id, object: "checkout.session", payment_status: "paid", customer: "cus_1",
    customer_details: { email: "Buyer@Example.com" }, metadata: { price, nonce: NONCE }, ...extra } } });

const renewal = (subscription, price, end, id = "in_renewal0001") => ({ id: `evt_${id}`, type: "invoice.paid", created: 1_800_000_000,
  data: { object: { id, billing_reason: "subscription_cycle", customer: "cus_1",
    parent: { type: "subscription_details", subscription_details: { subscription } },
    lines: { data: [{ period: { start: end - 30 * DAY, end }, pricing: { price_details: { price } } }] } } } });

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

function fakeStripe(answer = { id: CS, url: "https://checkout.stripe.com/c/pay/x" }, status = 200) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, headers: init.headers, form: Object.fromEntries(new URLSearchParams(init.body)) });
    return new Response(JSON.stringify(answer), { status });
  };
  return calls;
}

test("a monthly plan opens a Managed Payments subscription checkout", async () => {
  const { env } = await setup();
  const calls = fakeStripe();
  const r = await post("/api/checkout", { plan: "proMonthly", nonce: NONCE, key_email: "Dev@Example.org" }, env);
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json(), { url: "https://checkout.stripe.com/c/pay/x", order: CS });
  assert.equal(calls[0].url, "https://api.stripe.com/v1/checkout/sessions");
  assert.equal(calls[0].headers.authorization, "Bearer rk_test_x");
  assert.equal(calls[0].headers["stripe-version"], "2025-03-31.basil");
  assert.deepEqual(calls[0].form, {
    mode: "subscription", "line_items[0][price]": "price_pm", "line_items[0][quantity]": "1",
    "managed_payments[enabled]": "true", success_url: "https://haltdog.com/success", cancel_url: "https://haltdog.com/pricing",
    "metadata[plan]": "proMonthly", "metadata[price]": "price_pm", "metadata[nonce]": NONCE,
    "metadata[key_email]": "dev@example.org", "subscription_data[metadata][price]": "price_pm" });
});

test("the 12-month plan is a one-time payment", async () => {
  const { env } = await setup();
  const calls = fakeStripe();
  assert.equal((await post("/api/checkout", { plan: "founderFirstYear", nonce: NONCE }, env)).status, 200);
  assert.equal(calls[0].form.mode, "payment");
  assert.equal(calls[0].form["line_items[0][price]"], "price_fy");
  assert.equal(calls[0].form.customer_creation, "always");
  assert.equal(calls[0].form["subscription_data[metadata][price]"], undefined);
});

test("checkout refuses what the website would never send", async () => {
  const { kv, env } = await setup();
  const calls = fakeStripe();
  for (const plan of ["", "price_pm", "constructor", "__proto__"]) {
    assert.equal((await post("/api/checkout", { plan }, env)).status, 400, plan);
  }
  assert.equal((await post("/api/checkout", { plan: "proMonthly", nonce: "short" }, env)).status, 400);
  assert.equal((await post("/api/checkout", { plan: "proMonthly" }, env, { origin: "https://evil.example" })).status, 403);
  assert.equal((await post("/api/checkout", { plan: "proMonthly" }, { ...env, STRIPE_SECRET_KEY: "" })).status, 503);
  assert.equal((await post("/api/checkout", { plan: "proMonthly" }, { ...env, STRIPE_PRICES: "{oops" })).status, 400);
  assert.equal((await worker.fetch(new Request("https://haltdog.com/api/checkout"), env)).status, 405);
  await kv.put("founder_count", "50");
  const gone = await post("/api/checkout", { plan: "founderMonthly" }, env);
  assert.equal(gone.status, 409);
  assert.equal((await gone.json()).sold_out, true);
  assert.equal(calls.length, 0);
});

test("a refusal from Stripe is not shown to the buyer", async () => {
  const { env } = await setup();
  fakeStripe({ error: { message: "Invalid API Key provided: rk_test_x" } }, 401);
  const r = await post("/api/checkout", { plan: "proMonthly" }, env);
  assert.equal(r.status, 502);
  assert.doesNotMatch(await r.text(), /rk_test|Invalid API/);
});

test("only events signed by Stripe, recently, are read", async () => {
  const { kv, env } = await setup();
  assert.equal((await deliver(paid("price_pm"), env, { secret: "whsec_other" })).status, 401);
  assert.equal((await deliver(paid("price_pm"), env, { t: Math.floor(Date.now() / 1000) - 3600 })).status, 401);
  assert.equal((await post("/api/stripe-webhook", paid("price_pm"), env)).status, 401);
  assert.equal((await deliver(paid("price_pm"), { ...env, STRIPE_WEBHOOK_SECRET: "" })).status, 500);
  assert.equal(kv.m.size, 0);
  assert.equal(await verifyStripeSignature("{}", "t=abc,v1=00", SECRET), false);
});

test("a paid 12-month order: key on the thank-you page, key by email, one founder seat", async () => {
  const { kv, env, mail } = await setup();
  assert.equal((await post("/api/pro/key", { txn: CS, nonce: NONCE }, env)).status, 202);
  const r = await deliver(paid("price_fy", { metadata: { price: "price_fy", nonce: NONCE, key_email: "dev@example.org" } }), env);
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json(), { ok: true, type: "transaction.completed", founder: true, license: true, mailed: 2 });
  assert.equal((await post("/api/pro/key", { txn: CS }, env)).status, 403); // not the browser that paid
  const { key } = await (await post("/api/pro/key", { txn: CS, nonce: NONCE }, env)).json();
  const { payload } = await verifyLicense(key, env);
  assert.equal(payload.plan, "founder");
  assert.equal(payload.exp - payload.iat, ONE_TIME_DAYS * DAY);
  assert.equal(payload.renews, undefined);
  assert.deepEqual(mail.map((m) => m.to).sort(), ["buyer@example.com", "dev@example.org"]);
  assert.match(mail[0].text, /Sold through Link/);
  assert.doesNotMatch(mail[0].text, /Paddle/);
  assert.equal(await kv.get("founder_count"), "1");
  // Stripe sends the event again: nothing changes
  assert.equal((await (await deliver(paid("price_fy"), env)).json()).duplicate, true);
  assert.equal(await kv.get("lic:" + CS), key);
  assert.equal(mail.length, 2);
  // and the buyer can ask for the email again, by its order number
  assert.equal((await post("/api/pro/resend", { txn: CS, email: "buyer@example.com" }, env)).status, 200);
  assert.equal(mail.length, 3);
});

test("a monthly order renews: same license, newer key, no second seat, no email", async () => {
  const { kv, env, mail } = await setup();
  const now = Math.floor(Date.now() / 1000);
  await deliver(paid("price_fm", { subscription: "sub_1" }), env);
  const first = await kv.get("lic:" + CS);
  const a = (await verifyLicense(first, env)).payload;
  assert.equal(a.renews, true);
  assert.ok(a.exp >= now + (31 + GRACE_DAYS) * DAY);
  const end = now + 61 * DAY;
  const r = await (await deliver(renewal("sub_1", "price_fm", end), env)).json();
  assert.equal(r.license, true);
  assert.equal(r.founder, false);
  const { key } = await (await post("/api/pro/renew", { key: first }, env)).json();
  const b = (await verifyLicense(key, env)).payload;
  assert.equal(b.id, a.id);
  assert.equal(b.plan, "founder");
  assert.equal(b.exp, end + GRACE_DAYS * DAY);
  assert.equal(await kv.get("founder_count"), "1");
  assert.equal(mail.length, 1);
});

test("a standard monthly order takes no founder seat", async () => {
  const { kv, env } = await setup();
  await deliver(paid("price_pm", { subscription: "sub_2" }), env);
  assert.equal((await verifyLicense(await kv.get("lic:" + CS), env)).payload.plan, "pro");
  assert.equal(await kv.get("founder_count"), null);
});

test("no key before the money, for another product, or for a subscription's first invoice", async () => {
  const { kv, env } = await setup();
  const unpaid = paid("price_pm", { payment_status: "unpaid" });
  assert.equal((await (await deliver(unpaid, env)).json()).ignored, true);
  assert.equal((await (await deliver(paid("price_other"), env)).json()).ignored, true);
  const first = renewal("sub_1", "price_pm", 1_900_000_000);
  first.data.object.billing_reason = "subscription_create";
  assert.equal(orderFromStripe(first, env), null);
  assert.equal(orderFromStripe({ id: "evt_x", type: "customer.created", data: { object: {} } }, env), null);
  assert.equal(kv.m.size, 0);
  // the bank payment arrives later
  const later = { ...paid("price_pm"), id: "evt_later", type: "checkout.session.async_payment_succeeded" };
  assert.equal((await (await deliver(later, env)).json()).license, true);
});

test("a key that could not be made is asked for again, not lost", async () => {
  const { kv, env } = await setup();
  kv.fail = true;
  assert.equal((await deliver(paid("price_pm"), env)).status, 500);
  kv.fail = false;
  assert.equal((await (await deliver(paid("price_pm"), env)).json()).license, true);
});

test("the live prices are three different ones", () => {
  const ids = Object.values(stripePrices({}));
  assert.equal(new Set(ids).size, 3);
  for (const id of ids) assert.match(id, /^price_[A-Za-z0-9]{14,}$/);
});

const refund = (extra = {}, id = "evt_refund1", created = Math.floor(Date.now() / 1000)) => ({ id, type: "charge.refunded", created,
  data: { object: { id: "ch_1", object: "charge", customer: "cus_1", refunded: true, ...extra } } });

test("a full refund ends the key and gives the founder seat back, once", async () => {
  for (const [price, extra] of [["price_fm", { subscription: "sub_1" }], ["price_fy", {}]]) {
    const { kv, env, mail } = await setup();
    assert.equal((await deliver(paid(price, extra), env)).status, 200);
    const key = await kv.get(`lic:${CS}`);
    await kv.put("pro-wheel-name", "haltdog_pro-0.1.0-py3-none-any.whl");
    await kv.put("pro-wheel", Buffer.from("wheel").toString("base64"));
    await kv.put("founder_count", "7");
    assert.equal((await post("/api/pro/download", { key }, env)).status, 200);
    assert.deepEqual(await (await deliver(refund(), env)).json(), { ok: true, type: "charge.refunded", did: "ended", seat: true });
    assert.equal(await kv.get("founder_count"), "6");
    const no = await post("/api/pro/download", { key }, env);
    assert.equal(no.status, 403);
    assert.match((await no.json()).error, /refunded/);
    assert.equal((await post("/api/pro/renew", { key }, env)).status, 403);
    assert.equal((await post("/api/pro/key", { txn: CS, nonce: NONCE }, env)).status, 403);
    const sent = mail.length;
    assert.equal((await post("/api/pro/resend", { txn: CS, email: "buyer@example.com" }, env)).status, 200);
    assert.equal(mail.length, sent);
    assert.equal((await (await deliver(refund({}, "evt_refund2"), env)).json()).seat, false);
    assert.equal(await kv.get("founder_count"), "6");
  }
});

test("a part refund, a stranger's refund and a forged refund change nothing", async () => {
  const { kv, env } = await setup();
  await deliver(paid("price_fm", { subscription: "sub_1" }), env);
  const key = await kv.get(`lic:${CS}`);
  assert.equal((await (await deliver(refund({ refunded: false, amount_refunded: 100 }), env)).json()).ignored, true);
  assert.equal((await (await deliver(refund({ customer: "cus_other" }), env)).json()).ignored, true);
  assert.equal((await (await deliver(refund({ customer: null }), env)).json()).ignored, true);
  assert.equal((await deliver(refund(), env, { secret: "whsec_wrong" })).status, 401);
  assert.equal(await kv.get("founder_count"), "1");
  assert.equal((await post("/api/pro/renew", { key }, env)).status, 200);
});

test("a month paid after a refunded month works again, and keeps its seat", async () => {
  const { kv, env } = await setup();
  const now = Math.floor(Date.now() / 1000);
  await deliver(paid("price_fm", { subscription: "sub_1" }), env);
  await deliver(renewal("sub_1", "price_fm", now + 30 * DAY), env);
  const second = await kv.get("lic-sub:sub_1");
  assert.deepEqual(await (await deliver(refund({}, "evt_r1", now), env)).json(), { ok: true, type: "charge.refunded", did: "ended", seat: false });
  assert.equal((await post("/api/pro/renew", { key: second }, env)).status, 403);
  // the refund was a month before the next payment
  const { payload } = await verifyLicense(second, env);
  await kv.put(`lic-off:${payload.id}`, String(now - 30 * DAY));
  await deliver(renewal("sub_1", "price_fm", now + 60 * DAY, "in_renewal0002"), env);
  const r = await post("/api/pro/renew", { key: second }, env);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).key, await kv.get("lic-sub:sub_1"));
});

test("one network can't open checkouts without end", async () => {
  const { kv, env } = await setup();
  const calls = fakeStripe();
  const buy = (ip) => post("/api/checkout", { plan: "proMonthly" }, env, { "cf-connecting-ip": ip });
  for (let i = 0; i < CHECKOUTS_PER_MINUTE; i++) assert.equal((await buy("203.0.113.5")).status, 200);
  const no = await buy("203.0.113.5");
  assert.equal(no.status, 429);
  assert.match((await no.json()).error, /Wait a minute/);
  assert.equal((await buy("203.0.113.6")).status, 200);
  assert.equal(calls.length, CHECKOUTS_PER_MINUTE + 1);
  assert.equal(kv.m.size, 0); // a flood uses up no KV writes
  for (let i = 0; i < CHECKOUTS_PER_MINUTE; i++) assert.equal(tooManyCheckouts(`2001:db8:1:2::${i}`, 1000), false);
  assert.equal(tooManyCheckouts("2001:db8:1:2:9:9:9:9", 1000), true);
  assert.equal(tooManyCheckouts("2001:db8:1:2:9:9:9:9", 62_000), false);
});

const dispute = (what, status, id = `evt_dp_${what}_${status}`, extra = {}) => ({ id, type: `charge.dispute.${what}`,
  created: Math.floor(Date.now() / 1000), data: { object: { id: "dp_1", object: "dispute", charge: "ch_1",
    payment_intent: "pi_3UrTestTest", status, ...extra } } });

async function sold() {
  const s = await setup();
  await deliver(paid("price_fm", { subscription: "sub_1" }), s.env);
  s.key = await s.kv.get(`lic:${CS}`);
  s.works = async () => (await post("/api/pro/renew", { key: s.key }, s.env)).status === 200;
  assert.equal(await s.works(), true);
  return s;
}

function fakeLookup(status = 200) {
  const calls = [];
  globalThis.fetch = async (url) => { calls.push(url); return new Response(JSON.stringify({ customer: "cus_1" }), { status }); };
  return calls;
}

test("a disputed payment puts the key on hold; winning lifts it, losing frees the founder seat", async () => {
  const won = await sold();
  const calls = fakeLookup();
  assert.equal((await (await deliver(dispute("created", "needs_response"), won.env)).json()).did, "held");
  assert.equal(calls[0], "https://api.stripe.com/v1/payment_intents/pi_3UrTestTest");
  assert.equal(await won.works(), false);
  assert.match((await (await post("/api/pro/renew", { key: won.key }, won.env)).json()).error, /disputed/);
  assert.equal(await won.kv.get("founder_count"), "1");
  assert.equal((await (await deliver(dispute("closed", "won"), won.env)).json()).did, "resumed");
  assert.equal(await won.works(), true);
  // the "created" event arriving late must not hold the key again
  await deliver(dispute("created", "needs_response", "evt_late"), won.env);
  assert.equal(await won.works(), true);

  const lost = await sold();
  fakeLookup();
  await deliver(dispute("created", "needs_response"), lost.env);
  assert.deepEqual(await (await deliver(dispute("closed", "lost"), lost.env)).json(), { ok: true, type: "charge.dispute.closed", did: "held", seat: true });
  assert.equal(await lost.works(), false);
  assert.equal(await lost.kv.get("founder_count"), "0");
});

test("winning a dispute does not undo a refund, and a bank's early question holds nothing", async () => {
  const s = await sold();
  const calls = fakeLookup();
  assert.equal((await (await deliver(dispute("created", "warning_needs_response"), s.env)).json()).ignored, true);
  assert.equal(calls.length, 0);
  assert.equal(await s.works(), true);
  await deliver(refund(), s.env);
  await deliver(dispute("closed", "won"), s.env);
  assert.equal(await s.works(), false);
});

test("when Stripe can't name the payer, the dispute is sent again, then handled once", async () => {
  const s = await sold();
  fakeLookup(500);
  assert.equal((await deliver(dispute("created", "needs_response"), s.env)).status, 500);
  assert.equal(await s.works(), true);
  fakeLookup();
  assert.equal((await deliver(dispute("created", "needs_response"), s.env)).status, 200);
  assert.equal((await (await deliver(dispute("created", "needs_response"), s.env)).json()).duplicate, true);
  assert.equal(await s.works(), false);
});

test("the refund log holds no name, email, order or customer number", async () => {
  const s = await sold();
  await deliver(refund({ billing_details: { name: "Ann Buyer", email: "buyer@example.com" } }), s.env);
  const log = await s.kv.get("money-log:evt_refund1");
  assert.deepEqual(Object.keys(JSON.parse(log)), ["at", "type", "did", "seat", "order", "customer"]);
  assert.doesNotMatch(log, /Ann|@|cs_test|cus_1/);
});

test("the same click sent twice asks Stripe for one checkout; a new click for a new one", async () => {
  const { env } = await setup();
  const calls = fakeStripe();
  const click = (nonce, plan = "proMonthly") => post("/api/checkout", { plan, nonce }, env);
  await click(NONCE); await click(NONCE); await click("f".repeat(32)); await click(NONCE, "founderMonthly");
  const keys = calls.map((c) => c.headers["idempotency-key"]);
  assert.equal(keys[0], keys[1]);
  assert.equal(new Set(keys).size, 3);
  assert.match(keys[0], /^checkout-[0-9a-f]{64}$/);
  assert.ok(!keys[0].includes(NONCE));
});
