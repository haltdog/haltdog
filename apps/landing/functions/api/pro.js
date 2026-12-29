/**
 * Haltdog Pro delivery for haltdog.com: a license key the moment Paddle says a payment went through, and the
 * Pro package for whoever holds a valid key. Nothing here is a human service: the key and the download are the
 * product, delivered by software at purchase.
 *
 *   POST /api/pro/key  {txn, nonce} the key of a paid order, for the thank-you page, for two days. The order id
 *                                  and a random nonce stay in the buying tab (the nonce goes to Paddle as custom
 *                                  data), so an order id seen on an invoice is not enough. 202 until Paddle's
 *                                  webhook lands.
 *   POST /api/pro/download  {key}  the Pro wheel, for `haltdog` (Plan page > Add license key) to install
 *   POST /api/pro/renew     {key}  the newest key of the same subscription, after Paddle renews it
 *   After a full refund, or while the card payment is disputed (endLicense), key, download and renew say no and resend
 *   sends nothing. Haltdog Pro checks keys offline, so a copy already installed runs until its key's own end date.
 *   POST /api/pro/resend    {txn, email}  the order's key again, by email only (key-mail.js)
 *
 * Settings (Cloudflare Pages > Settings > Variables and Secrets):
 *   PRO_SIGNING_KEY   secret  base64 of the raw 32-byte Ed25519 private key (made in the browser; never shown)
 *   PRO_KEY_ID        text    which key it is, as listed in haltdog_pro.license.PUBLIC_KEYS (default "k1")
 *   PRO_PUBLIC_KEYS   text    optional JSON {"k0": "<base64 raw public key>"} of older keys still accepted
 *   PRO_PRICE_IDS     text    optional comma-separated Pro price ids (default: every price of the order)
 *   FOUNDER_PRICE_IDS text    founder price ids (already set for the seat counter)
 * Binding: HALTDOG_KV (keys "lic:<txn>", "lic-sub:<subscription>", "lic-subof:<license id>", "lic-off:<license id>"
 *          (when it was refunded), "lic-hold:<license id>" (when its payment was disputed), "pro-wheel-name",
 *          and "pro-wheel", the wheel as base64)
 */

import { isOrderId, resendKey } from "./key-mail.js";

const utf8 = new TextEncoder();
const dec = new TextDecoder();
const DAY = 86400;
export const ONE_TIME_DAYS = 12 * 31; // the founder year, as tools/make_license.py counts months
export const GRACE_DAYS = 14; // a subscription key lasts this long past its paid period, so a late renewal never cuts anyone off
const KEPT_S = 400 * DAY;
const PAGE_S = 2 * DAY; // how long the thank-you page can show a key
const WHEEL = /^haltdog_pro-[0-9][\w.+-]{0,40}-py3-none-any\.whl$/;

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function unb64(text) {
  const t = String(text || "").replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(t + "=".repeat((4 - (t.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

// PKCS#8 wrapping of a raw 32-byte Ed25519 private key (RFC 8410), so WebCrypto can import it
const PKCS8_HEAD = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

async function privateKey(rawB64) {
  const raw = unb64(rawB64);
  if (raw.length !== 32) throw new Error("PRO_SIGNING_KEY must be 32 bytes");
  const der = new Uint8Array(48);
  der.set(PKCS8_HEAD);
  der.set(raw, 16);
  return crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, true, ["sign"]);
}

/** The public half of the signing key, base64url, as haltdog_pro.license.PUBLIC_KEYS lists it. */
export async function publicKeyOf(rawB64) {
  const jwk = await crypto.subtle.exportKey("jwk", await privateKey(rawB64));
  return jwk.x;
}

export async function signLicense(payload, rawB64) {
  const body = utf8.encode(JSON.stringify(payload));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, await privateKey(rawB64), body));
  return `HDPRO-${b64url(body)}.${b64url(sig)}`;
}

async function publicKeys(env) {
  const out = {};
  try {
    Object.assign(out, JSON.parse(env.PRO_PUBLIC_KEYS || "{}"));
  } catch { /* a bad list only loses the older keys */ }
  if (env.PRO_SIGNING_KEY) out[env.PRO_KEY_ID || "k1"] = await publicKeyOf(env.PRO_SIGNING_KEY);
  return out;
}

/** Checks a key as Haltdog Pro does on the customer's computer. Returns its payload, or {error}. */
export async function verifyLicense(key, env, nowSec = Date.now() / 1000) {
  key = String(key || "").replace(/\s+/g, "");
  if (!key.startsWith("HDPRO-") || key.split(".").length !== 2 || key.length > 4096) {
    return { error: "That is not a Haltdog Pro license key." };
  }
  const [body, sig] = key.slice(6).split(".");
  let payload, bytes, signature;
  try {
    bytes = unb64(body);
    signature = unb64(sig);
    payload = JSON.parse(dec.decode(bytes));
  } catch {
    return { error: "That license key is damaged. Copy it again." };
  }
  const pub = (await publicKeys(env))[String(payload && payload.kid)];
  if (!pub) return { error: "This license key was not made by Haltdog." };
  const key_ = await crypto.subtle.importKey("raw", unb64(pub), { name: "Ed25519" }, false, ["verify"]);
  if (!(await crypto.subtle.verify({ name: "Ed25519" }, key_, signature, bytes))) {
    return { error: "That license key is damaged. Copy it again." };
  }
  if (payload.exp && nowSec > payload.exp) {
    return { error: "This license has run out. Renew it at haltdog.com.", payload };
  }
  return { payload };
}

const idList = (v) => String(v || "").split(",").map((s) => s.trim()).filter(Boolean);
const orderPriceIds = (evt) => (((evt.data && evt.data.items) || []).map((it) => (it.price && it.price.id) || it.price_id).filter(Boolean));

/** What a paid order buys: {plan, exp} (exp in seconds, 0 = no end), or null when it is not Haltdog Pro. */
export function licenseTerms(evt, env, nowSec = Math.floor(Date.now() / 1000)) {
  if (evt.event_type !== "transaction.completed") return null;
  const d = evt.data || {};
  const ids = orderPriceIds(evt);
  const founder = idList(env.FOUNDER_PRICE_IDS);
  const pro = idList(env.PRO_PRICE_IDS);
  if (!ids.length || (pro.length && !ids.some((id) => pro.includes(id) || founder.includes(id)))) return null;
  const plan = ids.some((id) => founder.includes(id)) ? "founder" : "pro";
  if (!d.subscription_id) return { plan, exp: nowSec + ONE_TIME_DAYS * DAY };
  const ends = Date.parse((d.billing_period && d.billing_period.ends_at) || "") / 1000;
  const paidTo = Number.isFinite(ends) && ends > nowSec ? ends : nowSec + 31 * DAY;
  return { plan, exp: Math.floor(paidTo) + GRACE_DAYS * DAY };
}

/** Called by the payment webhook (Paddle's or Stripe's) for every verified event: makes and keeps the key of a paid Pro order. */
export async function issueLicense(evt, env, nowSec = Math.floor(Date.now() / 1000)) {
  const kv = env.HALTDOG_KV;
  const terms = licenseTerms(evt, env, nowSec);
  if (!terms || !kv || !env.PRO_SIGNING_KEY) return null; // not set up yet: nothing to issue (and nothing to retry)
  const d = evt.data || {};
  const txn = String(d.id || "");
  if (!txn) return null;
  const old = await kv.get(`lic:${txn}`);
  if (old) return old;
  // one license per subscription: a renewal keeps its id, so the customer's dashboard shows one license
  const subKey = d.subscription_id ? `lic-sub:${d.subscription_id}` : "";
  let id = "";
  if (subKey) {
    const prev = await kv.get(subKey);
    if (prev) id = (await verifyLicense(prev, env, 0)).payload?.id || "";
  }
  if (!id) id = "lic_" + [...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, "0")).join("");
  const payload = { v: 1, kid: env.PRO_KEY_ID || "k1", id, plan: terms.plan, seats: 1,
    to: `Order ${txn}`.slice(0, 120), iat: nowSec, exp: terms.exp };
  if (d.subscription_id) payload.renews = true; // Haltdog Pro asks /api/pro/renew for the next one by itself
  const key = await signLicense(payload, env.PRO_SIGNING_KEY);
  // a renewal charge (or a new card) has no thank-you page: Pro fetches its key from /api/pro/renew, so the key
  // is not left where its order id alone could read it
  if (!String(d.origin || "").startsWith("subscription_")) {
    const nonce = String((d.custom_data && d.custom_data.nonce) || "").slice(0, 64);
    await kv.put(`lic-page:${txn}`, JSON.stringify({ key, nonce }), { expirationTtl: PAGE_S });
  }
  await kv.put(`lic:${txn}`, key, { expirationTtl: KEPT_S });
  if (subKey) {
    await kv.put(subKey, key, { expirationTtl: KEPT_S });
    await kv.put(`lic-subof:${id}`, String(d.subscription_id), { expirationTtl: KEPT_S });
  }
  return key;
}

async function licenseOf(txn, env) {
  const key = env.HALTDOG_KV ? await env.HALTDOG_KV.get(`lic:${txn}`) : null;
  return (key && (await verifyLicense(key, env, 0)).payload?.id) || "";
}

/** After a full refund, or while a payment is disputed (hold): every key of this order's license made up to then stops
 * working here. A month paid later gets a newer key, which works again. Returns the license id, or "" when the order
 * has no key. */
export async function endLicense(txn, env, atSec = Math.floor(Date.now() / 1000), hold = false) {
  const id = await licenseOf(txn, env);
  if (id) await env.HALTDOG_KV.put(`${hold ? "lic-hold" : "lic-off"}:${id}`, String(atSec), { expirationTtl: KEPT_S });
  return id;
}

/** The dispute was won: the hold goes. A refund stays a refund. */
export async function resumeLicense(txn, env) {
  const id = await licenseOf(txn, env);
  if (id) await env.HALTDOG_KV.delete(`lic-hold:${id}`);
  return id;
}

export const REFUNDED = "This order was refunded, so its license key has ended.";
export const DISPUTED = "The payment for this order is disputed, so its license key is on hold. Write to support@haltdog.com.";

/** Why a key no longer works here, or "" when it does. */
async function endedBecause(payload, env) {
  const kv = env.HALTDOG_KV;
  if (!kv) return "";
  const covers = (at) => Boolean(at) && Number(payload.iat || 0) <= Number(at);
  if (covers(await kv.get(`lic-off:${payload.id}`))) return REFUNDED;
  return covers(await kv.get(`lic-hold:${payload.id}`)) ? DISPUTED : "";
}

function reply(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
}

async function body(request) {
  try {
    const b = await request.json();
    return b && typeof b === "object" ? b : {};
  } catch {
    return {};
  }
}

async function keyForOrder(request, env) {
  const { txn, nonce } = await body(request);
  if (typeof txn !== "string" || !isOrderId(txn)) return reply({ error: "That is not a Haltdog order id." }, 400);
  const raw = env.HALTDOG_KV ? await env.HALTDOG_KV.get(`lic-page:${txn}`) : null;
  // Paddle's webhook can land a few seconds after the buyer's browser: the page asks again
  if (!raw) return reply({ pending: true }, 202);
  let page;
  try {
    page = JSON.parse(raw);
  } catch {
    return reply({ pending: true }, 202);
  }
  // an order bought without the website's checkout (no nonce) is shown to its order id alone, for two days
  if (page.nonce && page.nonce !== nonce) return reply({ error: "Open this page in the browser you paid in." }, 403);
  const shown = await verifyLicense(page.key, env, 0);
  const ended = shown.payload ? await endedBecause(shown.payload, env) : "";
  if (ended) return reply({ error: ended }, 403);
  return reply({ key: page.key });
}

async function download(request, env) {
  const { key } = await body(request);
  const checked = await verifyLicense(key, env);
  if (checked.error) return reply({ error: checked.error }, 403);
  const ended = await endedBecause(checked.payload, env);
  if (ended) return reply({ error: ended }, 403);
  const kv = env.HALTDOG_KV;
  const name = kv ? await kv.get("pro-wheel-name") : null;
  const data = name && WHEEL.test(name) ? await kv.get("pro-wheel") : null;
  if (!data) return reply({ error: "Haltdog Pro is being updated. Try again in a few minutes." }, 503);
  const wheel = unb64(data);
  // D4B1-P1-10: a package signed offline when it was built comes with its signature ("w1.<sig>", KV pro-wheel-sig);
  // the online key signs only while no such signature is stored
  const presigned = await kv.get("pro-wheel-sig");
  const proof = presigned ? await presignedHeaders(wheel, presigned) : await signWheel(name, wheel, env);
  return new Response(wheel, {
    headers: { "content-type": "application/octet-stream", "content-disposition": `attachment; filename="${name}"`,
      "cache-control": "no-store", ...proof },
  });
}

/** The headers for a package signed offline: its SHA-256, worked out here, and the signature stored with it. */
export async function presignedHeaders(wheel, signature) {
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", wheel))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  return { "x-haltdog-sha256": digest, "x-haltdog-signature": String(signature).trim() };
}

/** Haltdog checks these before it installs Pro (proinstall.signed_by_haltdog): the package's SHA-256, and the
 * signing key's signature over "haltdog-pro-wheel:v1\n<file name>\n<sha256 hex>". */
export async function signWheel(name, wheel, env) {
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", wheel))]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  const message = utf8.encode(`haltdog-pro-wheel:v1\n${name}\n${digest}`);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, await privateKey(env.PRO_SIGNING_KEY), message));
  return { "x-haltdog-sha256": digest, "x-haltdog-signature": `${env.PRO_KEY_ID || "k1"}.${b64url(sig)}` };
}

async function renew(request, env) {
  const { key } = await body(request);
  const checked = await verifyLicense(key, env, 0); // a key that just ran out may still ask for its renewal
  if (checked.error) return reply({ error: checked.error }, 403);
  const kv = env.HALTDOG_KV;
  const sub = kv ? await kv.get(`lic-subof:${checked.payload.id}`) : null;
  const newest = sub ? await kv.get(`lic-sub:${sub}`) : null;
  const next = newest ? (await verifyLicense(newest, env, 0)).payload : null;
  const ended = await endedBecause(next || checked.payload, env);
  if (ended) return reply({ error: ended }, 403);
  return newest && newest !== String(key).replace(/\s+/g, "") ? reply({ key: newest }) : reply({ same: true });
}

/** The newest key of the license a key belongs to (a subscription's latest renewal), or the key itself. */
async function newestOf(key, env) {
  const checked = await verifyLicense(key, env, 0);
  const kv = env.HALTDOG_KV;
  const sub = !checked.error && kv ? await kv.get(`lic-subof:${checked.payload.id}`) : null;
  const newest = (sub && (await kv.get(`lic-sub:${sub}`))) || key;
  const { payload } = await verifyLicense(newest, env, 0);
  return payload && (await endedBecause(payload, env)) ? "" : newest;
}

/** POST /api/pro/<what> */
export async function proPost({ request, env }) {
  const what = new URL(request.url).pathname.replace(/^\/api\/pro\//, "");
  if (what === "key") return keyForOrder(request, env);
  if (what === "download") return download(request, env);
  if (what === "renew") return renew(request, env);
  if (what === "resend") return resendKey(request, env, (key) => newestOf(key, env));
  return reply({ error: "not found" }, 404);
}
