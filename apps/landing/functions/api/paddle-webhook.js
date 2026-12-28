/**
 * Paddle Billing webhook for haltdog.com (Cloudflare Pages Function: POST /api/paddle-webhook).
 *
 * Settings (Cloudflare Pages > Settings > Variables and Secrets):
 *   PADDLE_WEBHOOK_SECRET  secret  Paddle > Developer tools > Notifications > (destination) > Secret key
 *   FOUNDER_PRICE_IDS      text    comma-separated founder price IDs, e.g. "pri_01..,pri_01.."
 *   FOUNDER_SEATS_TOTAL    text    optional, default 50
 * Binding (optional, enables duplicate protection, the live founder-seat counter and license keys):
 *   HALTDOG_KV             KV namespace
 * A paid Haltdog Pro order also gets its license key here (pro.js; needs PRO_SIGNING_KEY).
 *
 * Paddle signs "<ts>:<raw body>" with HMAC-SHA256 and sends `Paddle-Signature: ts=...;h1=...`.
 * The raw body is verified before it is parsed. A bad signature gets 401; everything else that was
 * verified gets 200 quickly so Paddle does not retry it.
 */

import { issueLicense } from "./pro.js";
import { mailNewKey, rememberCustomer } from "./key-mail.js";

const enc = new TextEncoder();

function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function parseSignature(header) {
  const out = { ts: null, h1: [] };
  for (const part of String(header || "").split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k === "ts") out.ts = v;
    if (k === "h1") out.h1.push(v);
  }
  return out;
}

export async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(text)));
}

export async function signPayload(secret, ts, rawBody) {
  return hmacHex(secret, `${ts}:${rawBody}`);
}

export async function verifyPaddleSignature(rawBody, header, secret, { toleranceSec = 300, nowSec = Date.now() / 1000 } = {}) {
  if (!secret || !header) return false;
  const { ts, h1 } = parseSignature(header);
  if (!ts || !/^\d+$/.test(ts) || !h1.length) return false;
  if (Math.abs(nowSec - Number(ts)) > toleranceSec) return false;
  const expected = await signPayload(secret, ts, rawBody);
  return h1.some((sig) => safeEqual(sig, expected));
}

export function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
}

function priceIds(evt) {
  const items = (evt.data && evt.data.items) || [];
  return items.map((it) => (it.price && it.price.id) || it.price_id).filter(Boolean);
}

/** A founder purchase is the first payment for a founder price: new subscriptions and one-time
 *  purchases, never monthly renewals. Each customer counts once. */
export function isFounderPurchase(evt, founderIds) {
  if (!founderIds.length) return false;
  const ids = priceIds(evt);
  if (!ids.some((id) => founderIds.includes(id))) return false;
  if (evt.event_type === "subscription.created") return true;
  if (evt.event_type === "transaction.completed") {
    const origin = evt.data && evt.data.origin;
    return !(evt.data && evt.data.subscription_id) && origin !== "subscription_recurring";
  }
  return false;
}

/** One verified payment event: the founder seat, the license key, the key email. stripe.js calls it too, with its
 *  events in Paddle's shape and its own rule for what takes a founder seat. */
export async function handleEvent(evt, env, takesSeat = isFounderPurchase) {
  const kv = env.HALTDOG_KV;
  const id = evt.event_id || evt.notification_id;
  if (kv && id) {
    if (await kv.get(`evt:${id}`)) return { duplicate: true };
    await kv.put(`evt:${id}`, String(evt.event_type || ""), { expirationTtl: 60 * 60 * 24 * 30 });
  }
  const founderIds = String(env.FOUNDER_PRICE_IDS || "").split(",").map((s) => s.trim()).filter(Boolean);
  let founder = false;
  if (kv && takesSeat(evt, founderIds)) {
    const customer = (evt.data && evt.data.customer_id) || "unknown";
    const key = `founder:${customer}`;
    if (!(await kv.get(key))) {
      await kv.put(key, String(evt.occurred_at || new Date().toISOString()));
      const taken = Number((await kv.get("founder_count")) || 0) + 1;
      await kv.put("founder_count", String(taken));
      founder = true;
    }
  }
  // the product itself, delivered by software: a Haltdog Pro license key for a paid order (see pro.js)
  let license = false;
  let key = null;
  try {
    key = await issueLicense(evt, env);
    license = Boolean(key);
  } catch (e) {
    // a paid order must not end up without its key: forget the event and answer 500 so it is sent again
    console.error("license not issued", e && e.message);
    if (kv && id && kv.delete) await kv.delete(`evt:${id}`);
    return { ok: false, retry: true, type: evt.event_type, founder };
  }
  // R2-01: the key by email too (the thank-you page may be closed, or a colleague paid); a mail that fails is
  // logged and never makes Paddle send the order again
  let mailed = 0;
  try {
    if (key) mailed = await mailNewKey(evt, key, env);
    if (/^customer\.(created|updated)$/.test(String(evt.event_type || ""))) mailed += (await rememberCustomer(evt, env)) ? 1 : 0;
  } catch (e) {
    console.error("key email skipped", e && e.message);
  }
  return { ok: true, type: evt.event_type, founder, license, mailed };
}

export async function onRequestPost({ request, env }) {
  if (!env.PADDLE_WEBHOOK_SECRET) return json({ error: "webhook secret not configured" }, 500);
  const raw = await request.text();
  const valid = await verifyPaddleSignature(raw, request.headers.get("Paddle-Signature"), env.PADDLE_WEBHOOK_SECRET);
  if (!valid) return json({ error: "invalid signature" }, 401);
  let evt;
  try {
    evt = JSON.parse(raw);
  } catch {
    return json({ error: "invalid json" }, 400);
  }
  const out = await handleEvent(evt, env);
  return json(out, out.retry ? 500 : 200);
}
