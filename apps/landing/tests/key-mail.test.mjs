// R2-01: the license key also goes by email at purchase, and can be emailed again from the thank-you page.
import test from "node:test";
import assert from "node:assert/strict";
import { createHmac, webcrypto } from "node:crypto";
import { onRequestPost } from "../functions/api/paddle-webhook.js";
import { proPost } from "../functions/api/pro.js";
import { mailHash, normEmail, RESENDS_PER_DAY } from "../functions/api/key-mail.js";
import worker from "../_worker.js";

const SECRET = "pdl_ntfset_test_secret";
const PRO = "pri_pro_monthly";

class MemKV {
  constructor() { this.m = new Map(); this.ttl = new Map(); }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v, o) { this.m.set(k, String(v)); this.ttl.set(k, o && o.expirationTtl); }
  async delete(k) { this.m.delete(k); }
}

class Mailbox {
  constructor() { this.sent = []; this.fail = false; }
  async send(msg) {
    if (this.fail) throw Object.assign(new Error("nope"), { code: "E_DELIVERY_FAILED" });
    this.sent.push(msg);
    return { messageId: String(this.sent.length) };
  }
}

async function testKey() {
  const pair = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const der = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", pair.privateKey));
  return Buffer.from(der.slice(16)).toString("base64");
}

function signed(obj) {
  const body = JSON.stringify(obj);
  const ts = Math.floor(Date.now() / 1000);
  const h1 = createHmac("sha256", SECRET).update(`${ts}:${body}`).digest("hex");
  return new Request("https://haltdog.com/api/paddle-webhook", {
    method: "POST", body, headers: { "Paddle-Signature": `ts=${ts};h1=${h1}`, "content-type": "application/json" } });
}

const paid = (txn, extra = {}, custom = {}) => ({ event_id: `evt_${txn}`, event_type: "transaction.completed",
  data: { id: txn, status: "completed", customer_id: "ctm_01buyer0000001", invoice_number: "325-10566",
    items: [{ price: { id: PRO } }], custom_data: { nonce: "n0nce", ...custom }, ...extra } });
const customer = (email, n = 1) => ({ event_id: `evt_ctm_${n}`, event_type: "customer.created",
  data: { id: "ctm_01buyer0000001", email } });

async function setup(mail = new Mailbox()) {
  const kv = new MemKV();
  const env = { PADDLE_WEBHOOK_SECRET: SECRET, PRO_PRICE_IDS: PRO, FOUNDER_PRICE_IDS: "", HALTDOG_KV: kv,
    PRO_SIGNING_KEY: await testKey(), EMAIL: mail };
  return { kv, env, mail };
}

const resend = (body, env) => proPost({ request: new Request("https://haltdog.com/api/pro/resend", {
  method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json" } }), env });

test("addresses are read plainly", () => {
  assert.equal(normEmail("  Dev@Example.COM "), "dev@example.com");
  for (const bad of ["", "dev", "a@b", "a b@c.com", "<a@b.com>", "a@b.com, c@d.com", "x".repeat(250) + "@a.com"]) {
    assert.equal(normEmail(bad), "", bad);
  }
});

test("the key goes to the buyer and to the person who installs it, once, and only hashes are kept", async () => {
  const { kv, env, mail } = await setup();
  await onRequestPost({ request: signed(customer("Buyer@Example.com")), env });
  assert.equal(kv.ttl.get("cust-mail:ctm_01buyer0000001"), 86400); // the plain address lives one day
  const r = await onRequestPost({ request: signed(paid("txn_01mailorder00001", {}, { key_email: "dev@example.org" })), env });
  const out = await r.json();
  assert.equal(r.status, 200);
  assert.equal(out.mailed, 2);
  const key = await kv.get("lic:txn_01mailorder00001");
  assert.deepEqual(mail.sent.map((m) => m.to).sort(), ["buyer@example.com", "dev@example.org"]);
  for (const m of mail.sent) {
    assert.ok(m.text.includes(key) && m.text.includes("txn_01mailorder00001"));
    assert.equal(m.subject, "Your Haltdog Pro license key");
    assert.equal(m.replyTo, "support@haltdog.com");
  }
  const kept = JSON.parse(await kv.get("lic-mail:txn_01mailorder00001"));
  assert.deepEqual(kept.sort(), [await mailHash("buyer@example.com"), await mailHash("dev@example.org")].sort());
  assert.ok(![...kv.m.entries()].some(([k, v]) => k !== "cust-mail:ctm_01buyer0000001" && /example\.(com|org)/.test(v)));
  // Paddle sends the same order again under a new event id: no second email
  await onRequestPost({ request: signed({ ...paid("txn_01mailorder00001"), event_id: "evt_again" }), env });
  assert.equal(mail.sent.length, 2);
});

test("a customer event that comes after the order still gets the key out", async () => {
  const { kv, env, mail } = await setup();
  await onRequestPost({ request: signed(paid("txn_01mailorder00002")), env });
  assert.equal(mail.sent.length, 0);
  assert.equal(await kv.get("lic-wait:ctm_01buyer0000001"), "txn_01mailorder00002");
  await onRequestPost({ request: signed(customer("late@example.com", 2)), env });
  assert.deepEqual(mail.sent.map((m) => m.to), ["late@example.com"]);
  assert.equal(await kv.get("lic-wait:ctm_01buyer0000001"), null);
});

test("a returning customer's email is looked up at Paddle when an API key is set", async () => {
  const { env, mail } = await setup();
  env.PADDLE_API_KEY = "pdl_test_apikey";
  const real = globalThis.fetch;
  let asked = "";
  globalThis.fetch = async (url, opts) => {
    asked = `${url} ${opts.headers.authorization}`;
    return new Response(JSON.stringify({ data: { id: "ctm_01buyer0000001", email: "again@example.com" } }), { status: 200 });
  };
  try {
    await onRequestPost({ request: signed(paid("txn_01mailorder00003")), env });
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(asked, "https://api.paddle.com/customers/ctm_01buyer0000001 Bearer pdl_test_apikey");
  assert.deepEqual(mail.sent.map((m) => m.to), ["again@example.com"]);
});

test("renewals are not mailed; a failed email never makes Paddle send the order again", async () => {
  const { kv, env, mail } = await setup();
  await onRequestPost({ request: signed(customer("buyer@example.com")), env });
  await onRequestPost({ request: signed(paid("txn_01mailorder00004", { origin: "subscription_recurring", subscription_id: "sub_1" })), env });
  assert.equal(mail.sent.length, 0);
  mail.fail = true;
  const r = await onRequestPost({ request: signed(paid("txn_01mailorder00005")), env });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).license, true);
  assert.ok(await kv.get("lic:txn_01mailorder00005"));
});

test("the key can be emailed again, only to an address it went to, and is never shown", async () => {
  const { kv, env, mail } = await setup();
  await onRequestPost({ request: signed(customer("buyer@example.com")), env });
  await onRequestPost({ request: signed(paid("txn_01mailorder00006")), env });
  const key = await kv.get("lic:txn_01mailorder00006");
  mail.sent = [];
  let r = await resend({ txn: "txn_01mailorder00006", email: "someone@else.com" }, env);
  const nope = await r.json();
  assert.equal(r.status, 200);
  assert.equal(mail.sent.length, 0);
  r = await resend({ txn: "txn_01mailorder00006", email: " BUYER@example.com" }, env);
  const yes = await r.json();
  assert.deepEqual(yes, nope); // the same answer either way
  assert.ok(!JSON.stringify(yes).includes(key));
  assert.deepEqual(mail.sent.map((m) => m.to), ["buyer@example.com"]);
  assert.ok(mail.sent[0].text.includes(key));
  // the invoice number on Paddle's receipt works too
  r = await resend({ txn: "325-10566", email: "buyer@example.com" }, env);
  assert.equal(r.status, 200);
  assert.equal(mail.sent.length, 2);
  for (let i = 0; i < RESENDS_PER_DAY; i++) await resend({ txn: "txn_01mailorder00006", email: "buyer@example.com" }, env);
  r = await resend({ txn: "txn_01mailorder00006", email: "buyer@example.com" }, env);
  assert.equal(r.status, 429);
  assert.equal((await resend({ txn: "../x", email: "buyer@example.com" }, env)).status, 400);
  assert.equal((await resend({ txn: "txn_01mailorder00006", email: "not an email" }, env)).status, 400);
});

test("a subscription's newest key is the one sent again", async () => {
  const { kv, env, mail } = await setup();
  await onRequestPost({ request: signed(customer("buyer@example.com")), env });
  await onRequestPost({ request: signed(paid("txn_01mailorder00007", { subscription_id: "sub_77" })), env });
  await onRequestPost({ request: signed(paid("txn_01mailorder00008", { subscription_id: "sub_77", origin: "subscription_recurring",
    billing_period: { ends_at: new Date(Date.now() + 60 * 86400e3).toISOString() } })), env });
  const newest = await kv.get("lic-sub:sub_77");
  assert.notEqual(newest, await kv.get("lic:txn_01mailorder00007"));
  mail.sent = [];
  await resend({ txn: "txn_01mailorder00007", email: "buyer@example.com" }, env);
  assert.ok(mail.sent[0].text.includes(newest));
});

test("without mail set up, the page says to write to support, and the worker routes it", async () => {
  const { env } = await setup();
  delete env.EMAIL;
  const r = await worker.fetch(new Request("https://haltdog.com/api/pro/resend", { method: "POST",
    body: JSON.stringify({ txn: "txn_01mailorder00009", email: "buyer@example.com" }), headers: { "content-type": "application/json" } }), env);
  assert.equal(r.status, 503);
  assert.match((await r.json()).error, /support@haltdog\.com/);
});
