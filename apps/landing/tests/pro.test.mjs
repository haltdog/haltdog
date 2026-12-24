import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, webcrypto } from "node:crypto";
import { onRequestPost } from "../functions/api/paddle-webhook.js";
import { licenseTerms, proPost, signLicense, verifyLicense, publicKeyOf, GRACE_DAYS, ONE_TIME_DAYS } from "../functions/api/pro.js";
import worker from "../_worker.js";

const SECRET = "pdl_ntfset_test_secret";
const FOUNDER_YEAR = "pri_founder_12m";
const FOUNDER_MONTH = "pri_founder_monthly";
const PRO = "pri_pro_monthly";
const DAY = 86400;

class MemKV {
  constructor() { this.m = new Map(); this.fail = false; }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v) {
    if (this.fail && k.startsWith("lic")) throw new Error("KV down");
    this.m.set(k, String(v));
  }
  async delete(k) { this.m.delete(k); }
}

// a throwaway signing key, made for this test run only
async function testKey() {
  const pair = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const der = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", pair.privateKey));
  return Buffer.from(der.slice(16)).toString("base64");
}

function signed(body) {
  const ts = Math.floor(Date.now() / 1000);
  const h1 = createHmac("sha256", SECRET).update(`${ts}:${body}`).digest("hex");
  return new Request("https://haltdog.com/api/paddle-webhook", {
    method: "POST", body, headers: { "Paddle-Signature": `ts=${ts};h1=${h1}`, "content-type": "application/json" },
  });
}

function paid(id, price, extra = {}) {
  return JSON.stringify({ event_id: `evt_${id}`, event_type: "transaction.completed", occurred_at: "2026-12-24T00:00:00Z",
    data: { id, status: "completed", customer_id: "ctm_1", items: [{ price: { id: price } }],
      custom_data: { plan: "founderYear", source: "website", nonce: "n0nce" }, ...extra } });
}

const post = (path, body, env) => proPost({ request: new Request(`https://haltdog.com${path}`, {
  method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json" } }), env });

async function setup() {
  const kv = new MemKV();
  const env = { PADDLE_WEBHOOK_SECRET: SECRET, FOUNDER_PRICE_IDS: `${FOUNDER_MONTH},${FOUNDER_YEAR}`,
    PRO_PRICE_IDS: PRO, HALTDOG_KV: kv, PRO_SIGNING_KEY: await testKey() };
  return { kv, env };
}

test("what each order buys", () => {
  const env = { FOUNDER_PRICE_IDS: `${FOUNDER_MONTH},${FOUNDER_YEAR}`, PRO_PRICE_IDS: PRO };
  const now = 1_800_000_000;
  const evt = (price, data = {}) => ({ event_type: "transaction.completed", data: { items: [{ price: { id: price } }], ...data } });
  assert.deepEqual(licenseTerms(evt(FOUNDER_YEAR), env, now), { plan: "founder", exp: now + ONE_TIME_DAYS * DAY });
  const ends = new Date((now + 30 * DAY) * 1000).toISOString();
  assert.deepEqual(licenseTerms(evt(PRO, { subscription_id: "sub_1", billing_period: { ends_at: ends } }), env, now),
    { plan: "pro", exp: now + 30 * DAY + GRACE_DAYS * DAY });
  assert.equal(licenseTerms(evt("pri_something_else"), env, now), null);
  assert.equal(licenseTerms({ event_type: "transaction.created", data: { items: [{ price: { id: PRO } }] } }, env, now), null);
});

test("a paid order gets its key on the thank-you page, once", async () => {
  const { kv, env } = await setup();
  let r = await post("/api/pro/key", { txn: "txn_01testorder0001", nonce: "n0nce" }, env);
  assert.equal(r.status, 202); // Paddle has not told us yet: the page asks again
  r = await onRequestPost({ request: signed(paid("txn_01testorder0001", FOUNDER_YEAR)), env });
  assert.equal((await r.json()).license, true);
  r = await post("/api/pro/key", { txn: "txn_01testorder0001" }, env);
  assert.equal(r.status, 403); // the order id from an invoice is not enough
  r = await post("/api/pro/key", { txn: "txn_01testorder0001", nonce: "n0nce" }, env);
  const { key } = await r.json();
  assert.match(key, /^HDPRO-[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  const { payload } = await verifyLicense(key, env);
  assert.equal(payload.plan, "founder");
  assert.equal(payload.renews, undefined); // the founder year does not renew
  assert.equal(payload.to, "Order txn_01testorder0001");
  // Paddle sends the same event again: the same key
  await onRequestPost({ request: signed(paid("txn_01testorder0001", FOUNDER_YEAR).replace("evt_txn", "evt_again")), env });
  assert.equal(await kv.get("lic:txn_01testorder0001"), key);
  assert.equal((await post("/api/pro/key", { txn: "../etc" }, env)).status, 400);
});

test("a key that could not be made is asked for again, not lost", async () => {
  const { kv, env } = await setup();
  kv.fail = true;
  let r = await onRequestPost({ request: signed(paid("txn_01testorder0005", PRO)), env });
  assert.equal(r.status, 500); // Paddle retries
  kv.fail = false;
  r = await onRequestPost({ request: signed(paid("txn_01testorder0005", PRO)), env });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).license, true);
  r = await post("/api/pro/key", { txn: "txn_01testorder0005", nonce: "n0nce" }, env);
  assert.equal(r.status, 200);
});

test("only a valid key downloads Pro", async () => {
  const { kv, env } = await setup();
  await onRequestPost({ request: signed(paid("txn_01testorder0002", PRO, { subscription_id: "sub_1" })), env });
  const key = await kv.get("lic:txn_01testorder0002");
  let r = await post("/api/pro/download", { key }, env);
  assert.equal(r.status, 503); // no package uploaded yet
  await kv.put("pro-wheel-name", "haltdog_pro-0.1.0-py3-none-any.whl");
  await kv.put("pro-wheel", Buffer.from("PK fake wheel").toString("base64"));
  r = await post("/api/pro/download", { key }, env);
  assert.equal(r.status, 200);
  assert.match(r.headers.get("content-disposition"), /filename="haltdog_pro-0\.1\.0-py3-none-any\.whl"/);
  assert.equal(Buffer.from(await r.arrayBuffer()).toString(), "PK fake wheel");
  // D3-P1-02: Haltdog installs it only with the SHA-256 and the signing key's signature over name and hash
  const digest = createHash("sha256").update("PK fake wheel").digest("hex");
  assert.equal(r.headers.get("x-haltdog-sha256"), digest);
  const [kid, sigB64] = r.headers.get("x-haltdog-signature").split(".");
  assert.equal(kid, env.PRO_KEY_ID || "k1");
  const pub = await crypto.subtle.importKey("raw", Buffer.from(await publicKeyOf(env.PRO_SIGNING_KEY), "base64url"),
    { name: "Ed25519" }, false, ["verify"]);
  const signedText = new TextEncoder().encode(`haltdog-pro-wheel:v1\nhaltdog_pro-0.1.0-py3-none-any.whl\n${digest}`);
  assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, pub, Buffer.from(sigB64, "base64url"), signedText));
  const forged = await signLicense({ v: 1, kid: "k1", id: "lic_x", plan: "pro", seats: 1, to: "x", iat: 1, exp: 0 }, await testKey());
  r = await post("/api/pro/download", { key: forged }, env);
  assert.equal(r.status, 403);
  assert.match((await r.json()).error, /damaged/);
  const old = await signLicense({ v: 1, kid: "k1", id: "lic_y", plan: "pro", seats: 1, to: "y", iat: 1, exp: 2 }, env.PRO_SIGNING_KEY);
  assert.match((await (await post("/api/pro/download", { key: old }, env)).json()).error, /run out/);
});

test("a renewed subscription hands out its newer key, with the same license id", async () => {
  const { kv, env } = await setup();
  await onRequestPost({ request: signed(paid("txn_01testorder0003", PRO, { subscription_id: "sub_9" })), env });
  const first = await kv.get("lic:txn_01testorder0003");
  assert.deepEqual(await (await post("/api/pro/renew", { key: first }, env)).json(), { same: true });
  await onRequestPost({ request: signed(paid("txn_01testorder0004", PRO, { subscription_id: "sub_9", origin: "subscription_recurring" })), env });
  const { key } = await (await post("/api/pro/renew", { key: first }, env)).json();
  assert.ok(key && key !== first);
  const a = (await verifyLicense(first, env)).payload;
  const b = (await verifyLicense(key, env)).payload;
  assert.equal(a.id, b.id);
  assert.equal(b.renews, true); // Haltdog Pro fetches the next one by itself
  // a renewal has no thank-you page, so its key is not handed to an order id alone
  assert.equal(await kv.get("lic-page:txn_01testorder0004"), null);
  assert.equal((await post("/api/pro/key", { txn: "txn_01testorder0004" }, env)).status, 202);
});

test("the deployed worker routes /api/pro/*", async () => {
  const { env } = await setup();
  let r = await worker.fetch(new Request("https://haltdog.com/api/pro/key", { method: "GET" }), env);
  assert.equal(r.status, 405);
  r = await worker.fetch(new Request("https://haltdog.com/api/pro/key", { method: "POST", body: JSON.stringify({ txn: "txn_01testorder0009" }) }), env);
  assert.equal(r.status, 202);
  assert.equal(r.headers.get("x-content-type-options"), "nosniff");
});

test("the public key is what haltdog_pro.license.PUBLIC_KEYS will list", async () => {
  const raw = await testKey();
  const pub = await publicKeyOf(raw);
  assert.match(pub, /^[A-Za-z0-9_-]{43}$/);
});

test("a package signed offline is served with its own signature, not the online key's (D4B1-P1-10)", async () => {
  const { kv, env } = await setup();
  await onRequestPost({ request: signed(paid("txn_01testorder0009", PRO, { subscription_id: "sub_7" })), env });
  const key = await kv.get("lic:txn_01testorder0009");
  await kv.put("pro-wheel-name", "haltdog_pro-0.1.0-py3-none-any.whl");
  await kv.put("pro-wheel", Buffer.from("PK fake wheel").toString("base64"));
  await kv.put("pro-wheel-sig", "w1.c2lnbmVkLW9mZmxpbmU");
  const r = await post("/api/pro/download", { key }, env);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("x-haltdog-signature"), "w1.c2lnbmVkLW9mZmxpbmU");
  assert.equal(r.headers.get("x-haltdog-sha256"), createHash("sha256").update("PK fake wheel").digest("hex"));
});
