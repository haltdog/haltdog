/**
 * Stripe Managed Payments for haltdog.com: the second way to sell Haltdog Pro (Paddle is the other, see
 * paddle-webhook.js). The browser uses it only when assets/config.js says paymentProvider: "stripe".
 *
 *   POST /api/checkout        {plan, nonce, key_email?}  makes a Checkout Session and answers {url, order}
 *   POST /api/stripe-webhook  Stripe's signed events; a paid order gets its license key exactly as a Paddle one does
 *
 * Settings (Cloudflare Pages > Settings > Variables and Secrets):
 *   STRIPE_SECRET_KEY      secret  a restricted key that may only write Checkout Sessions is enough
 *   STRIPE_WEBHOOK_SECRET  secret  Stripe > Webhooks > (destination) > Signing secret
 *   STRIPE_PRICES          text    optional JSON {"founderMonthly": "price_…", …}, for a Stripe sandbox
 *   FOUNDER_SEATS_TOTAL    text    optional, default 50
 * Webhook events: checkout.session.completed, checkout.session.async_payment_succeeded, invoice.paid, charge.refunded,
 *   charge.dispute.created, charge.dispute.closed.
 * KV: "stripe-cus:<customer>" the customer's latest paid order, {order, first}, so a refund finds its key and seat;
 *     "money-log:<event>" what a refund or dispute did, hashes only; "dispute:<id>" how a dispute closed.
 */

import { handleEvent, hmacHex, json, safeEqual } from "./paddle-webhook.js";
import { normEmail } from "./key-mail.js";
import { endLicense, resumeLicense } from "./pro.js";

const STRIPE_VERSION = "2025-03-31.basil"; // the oldest API version with Managed Payments
// live prices of "Haltdog Pro" (prod_VsAN0zjcUMnLGR); public ids, not secrets
const STRIPE_LIVE_PRICES = {
  founderMonthly: "price_1UqQ2UPCvjuz2Jy5j1IqheEZ", // US$19 / month
  founderFirstYear: "price_1UqQ2UPCvjuz2Jy5Ak9OFdF1", // US$49 once, 12 months
  proMonthly: "price_1UqQ2UPCvjuz2Jy5xygN6Fw1", // US$39 / month
};
const ONE_TIME_PLANS = ["founderFirstYear"];

export function stripePrices(env) {
  if (!env.STRIPE_PRICES) return STRIPE_LIVE_PRICES;
  try {
    return JSON.parse(env.STRIPE_PRICES) || {};
  } catch {
    return {}; // a broken setting must not sell at the live prices
  }
}

const isFounderPlan = (plan) => plan.startsWith("founder");

/** The settings pro.js reads, with Stripe's price ids in place of Paddle's. */
function stripeEnv(env) {
  const prices = Object.entries(stripePrices(env));
  const ids = (founder) => prices.filter(([plan]) => isFounderPlan(plan) === founder).map(([, id]) => id).join(",");
  return { ...env, FOUNDER_PRICE_IDS: ids(true), PRO_PRICE_IDS: ids(false) };
}

// One visitor may open this many checkouts a minute. Counted in this worker's memory, not in KV: a flood must not use
// up the KV writes that paid orders need. Each Cloudflare location counts for itself, so this only slows a flood.
export const CHECKOUTS_PER_MINUTE = 8;
const recentCheckouts = new Map();

export function tooManyCheckouts(ip, now = Date.now()) {
  if (!ip) return false;
  // an IPv6 visitor holds a whole /64
  const who = ip.includes(":") ? ip.split("::")[0].split(":").slice(0, 4).join(":") : ip;
  // forget every network after its minute, so no address is kept longer than the limit needs
  for (const [k, v] of recentCheckouts) if (now - v[v.length - 1] >= 60_000) recentCheckouts.delete(k);
  if (recentCheckouts.size > 5000) recentCheckouts.clear();
  const times = (recentCheckouts.get(who) || []).filter((t) => now - t < 60_000);
  if (times.length >= CHECKOUTS_PER_MINUTE) return true;
  times.push(now);
  recentCheckouts.set(who, times);
  return false;
}

/** POST /api/checkout */
export async function checkoutPost({ request, env }) {
  if (!env.STRIPE_SECRET_KEY) return json({ error: "Checkout is not open yet." }, 503);
  const { origin } = new URL(request.url);
  if (request.headers.get("origin") !== origin) return json({ error: "Open haltdog.com to buy Haltdog Pro." }, 403);
  let b = {};
  try {
    b = (await request.json()) || {};
  } catch { /* empty */ }
  const plan = String(b.plan || "");
  const prices = stripePrices(env);
  const price = Object.hasOwn(prices, plan) ? prices[plan] : "";
  if (!price) return json({ error: "That is not a Haltdog plan." }, 400);
  const nonce = String(b.nonce || "");
  if (nonce && !/^[0-9a-f]{32}$/.test(nonce)) return json({ error: "Reload the page and try again." }, 400);
  if (isFounderPlan(plan) && env.HALTDOG_KV) {
    const taken = Number((await env.HALTDOG_KV.get("founder_count")) || 0);
    if (taken >= Number(env.FOUNDER_SEATS_TOTAL || 50)) {
      return json({ error: "The founder seats are all taken.", sold_out: true }, 409);
    }
  }
  if (tooManyCheckouts(request.headers.get("cf-connecting-ip"))) {
    return json({ error: "Too many tries from your network. Wait a minute and try again." }, 429);
  }
  const once = ONE_TIME_PLANS.includes(plan);
  const form = new URLSearchParams({
    mode: once ? "payment" : "subscription",
    "line_items[0][price]": price,
    "line_items[0][quantity]": "1",
    "managed_payments[enabled]": "true",
    success_url: `${origin}/success`,
    cancel_url: `${origin}/pricing`,
    // read back from the signed webhook event: only our secret key can write it
    "metadata[plan]": plan,
    "metadata[price]": price,
  });
  if (nonce) form.set("metadata[nonce]", nonce);
  const keyEmail = normEmail(b.key_email);
  if (keyEmail) form.set("metadata[key_email]", keyEmail);
  if (once) form.set("customer_creation", "always"); // so the founder seat counts one customer once
  else form.set("subscription_data[metadata][price]", price);
  const headers = { authorization: `Bearer ${env.STRIPE_SECRET_KEY}`, "stripe-version": STRIPE_VERSION,
    "content-type": "application/x-www-form-urlencoded" };
  // the same click sent twice (a retry, a double tap) gets the same checkout: the nonce is new on every click
  if (nonce) headers["idempotency-key"] = `checkout-${await hmacHex(nonce, form.toString())}`;
  let session = null;
  try {
    const r = await fetch("https://api.stripe.com/v1/checkout/sessions", {
      method: "POST",
      headers,
      body: form.toString(),
    });
    session = await r.json();
    if (!r.ok) {
      console.error("checkout session refused", r.status, session && session.error && session.error.message);
      session = null;
    }
  } catch (e) {
    console.error("checkout session failed", e && e.message);
  }
  if (!session || !session.id || !/^https:\/\//.test(String(session.url || ""))) {
    return json({ error: "Checkout could not open. Try again in a minute." }, 502);
  }
  return json({ url: session.url, order: session.id });
}

/** Stripe signs "<t>.<raw body>" with HMAC-SHA256 and sends `Stripe-Signature: t=…,v1=…[,v1=…]`. */
export async function verifyStripeSignature(rawBody, header, secret, { toleranceSec = 300, nowSec = Date.now() / 1000 } = {}) {
  if (!secret || !header) return false;
  let t = "";
  const v1 = [];
  for (const part of String(header).split(",")) {
    const i = part.indexOf("=");
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k === "t") t = v;
    if (k === "v1") v1.push(v);
  }
  if (!/^\d+$/.test(t) || !v1.length || Math.abs(nowSec - Number(t)) > toleranceSec) return false;
  const expected = await hmacHex(secret, `${t}.${rawBody}`);
  return v1.some((sig) => safeEqual(sig, expected));
}

const idOf = (v) => (v && typeof v === "object" ? v.id : v) || "";

/** A Stripe event in the shape pro.js and key-mail.js read (Paddle's "transaction.completed"), or null when it
 *  is not a payment for Haltdog Pro. */
export function orderFromStripe(evt, env) {
  const o = (evt.data && evt.data.object) || {};
  const known = Object.values(stripePrices(env));
  const order = (data) => ({ event_id: evt.id, event_type: "transaction.completed",
    occurred_at: new Date(Number(evt.created || 0) * 1000).toISOString(), data });

  if (evt.type === "checkout.session.completed" || evt.type === "checkout.session.async_payment_succeeded") {
    const meta = o.metadata || {};
    // a bank payment completes checkout before the money arrives: its key waits for async_payment_succeeded
    if (o.payment_status !== "paid" || !known.includes(meta.price)) return null;
    return order({
      id: o.id,
      origin: "web",
      customer_id: idOf(o.customer) || o.id,
      subscription_id: idOf(o.subscription) || undefined,
      items: [{ price: { id: meta.price } }],
      custom_data: { nonce: meta.nonce, key_email: meta.key_email },
      buyer_email: (o.customer_details && o.customer_details.email) || o.customer_email || "",
    });
  }

  // the first invoice of a subscription is the checkout above; only the later months come from here
  if (evt.type === "invoice.paid" && o.billing_reason === "subscription_cycle") {
    const details = (o.parent && o.parent.subscription_details) || {};
    const subscription = idOf(details.subscription) || idOf(o.subscription); // the second: before API version basil
    const lines = ((o.lines && o.lines.data) || []).map((l) => ({
      price: idOf(l.pricing && l.pricing.price_details && l.pricing.price_details.price) || idOf(l.price),
      end: Number(l.period && l.period.end) || 0,
    })).filter((l) => known.includes(l.price));
    if (!subscription || !lines.length) return null;
    const last = lines.reduce((a, l) => (l.end > a.end ? l : a));
    return order({
      id: o.id,
      origin: "subscription_recurring",
      customer_id: idOf(o.customer),
      subscription_id: subscription,
      items: [{ price: { id: last.price } }],
      billing_period: last.end ? { ends_at: new Date(last.end * 1000).toISOString() } : undefined,
    });
  }
  return null;
}

/** Every first payment for a founder price takes a seat; a renewal never does. */
const takesFounderSeat = (evt, founderIds) =>
  evt.data.origin === "web" && evt.data.items.some((it) => founderIds.includes(it.price.id));

const CUSTOMER_KEPT_S = 400 * 86400;

/** Remembers which order a Stripe customer paid last. Each checkout makes its own customer. */
async function rememberOrder(order, env) {
  const { id, customer_id: customer, origin } = order.data;
  if (!env.HALTDOG_KV || !/^cus_/.test(customer || "")) return;
  await env.HALTDOG_KV.put(`stripe-cus:${customer}`, JSON.stringify({ order: id, first: origin === "web" }),
    { expirationTtl: CUSTOMER_KEPT_S });
}

async function orderOfCustomer(customer, env) {
  try {
    return JSON.parse((await env.HALTDOG_KV.get(`stripe-cus:${customer}`)) || "null");
  } catch {
    return null; // unreadable: treated as unknown
  }
}

/** A refunded or lost first payment gives its founder seat back, once. */
async function returnSeat(paidOrder, customer, env) {
  const kv = env.HALTDOG_KV;
  if (!paidOrder.first || !(await kv.get(`founder:${customer}`))) return false;
  await kv.delete(`founder:${customer}`);
  await kv.put("founder_count", String(Math.max(0, Number((await kv.get("founder_count")) || 0) - 1)));
  return true;
}

/** The customer behind a disputed payment: a dispute names only its PaymentIntent. Throws when Stripe can't say, so the
 *  webhook answers 500 and Stripe sends the event again. */
async function customerOfPayment(pi, env) {
  if (!/^pi_[A-Za-z0-9]{8,80}$/.test(pi)) return "";
  const r = await fetch(`https://api.stripe.com/v1/payment_intents/${pi}`,
    { headers: { authorization: `Bearer ${env.STRIPE_SECRET_KEY}`, "stripe-version": STRIPE_VERSION } });
  if (!r.ok) throw new Error(`payment_intent lookup ${r.status}`);
  return idOf((await r.json()).customer);
}

async function shortHash(text) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`haltdog-log:${text}`)));
  return [...d.slice(0, 8)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const MONEY_BACK = ["charge.refunded", "charge.dispute.created", "charge.dispute.closed"];

/** Money going back to the buyer. A full refund ends the order's key; a part refund changes nothing. A dispute (not a
 *  bank's early question, status "warning_…") puts the key on hold; winning it lifts the hold, losing it gives the
 *  founder seat back. Each event is handled once, and leaves a log line with hashes only: no name, email or card. */
async function moneyBack(evt, env) {
  const kv = env.HALTDOG_KV;
  const o = (evt.data && evt.data.object) || {};
  const status = String(o.status || "");
  const skip = { ok: true, ignored: true, type: evt.type };
  const refund = evt.type === "charge.refunded";
  if (!kv || (refund ? o.refunded !== true : status.startsWith("warning_"))) return skip;
  const logKey = `money-log:${evt.id}`;
  if (await kv.get(logKey)) return { duplicate: true };
  const customer = refund ? idOf(o.customer) : await customerOfPayment(idOf(o.payment_intent), env);
  const paidOrder = customer ? await orderOfCustomer(customer, env) : null;
  if (!paidOrder) return skip;
  const at = Number(evt.created) || undefined;
  let license = "";
  let seat = false;
  let did = "";
  if (refund) {
    license = await endLicense(paidOrder.order, env, at);
    seat = await returnSeat(paidOrder, customer, env);
    did = "ended";
  } else if (evt.type === "charge.dispute.closed") {
    await kv.put(`dispute:${o.id}`, status, { expirationTtl: CUSTOMER_KEPT_S });
    if (status === "won") {
      license = await resumeLicense(paidOrder.order, env);
      did = "resumed";
    } else {
      license = await endLicense(paidOrder.order, env, at, true); // also when "created" never arrived
      seat = status === "lost" && (await returnSeat(paidOrder, customer, env));
      did = "held";
    }
  } else if (await kv.get(`dispute:${o.id}`)) {
    return skip; // events can arrive out of order: this dispute is already closed
  } else {
    license = await endLicense(paidOrder.order, env, at, true);
    did = "held";
  }
  await kv.put(logKey, JSON.stringify({ at: evt.created, type: evt.type, did: license ? did : "no key", seat,
    order: await shortHash(paidOrder.order), customer: await shortHash(customer) }), { expirationTtl: CUSTOMER_KEPT_S });
  return { ok: true, type: evt.type, did: license ? did : "no key", seat };
}

/** POST /api/stripe-webhook */
export async function stripeWebhookPost({ request, env }) {
  if (!env.STRIPE_WEBHOOK_SECRET) return json({ error: "webhook secret not configured" }, 500);
  const raw = await request.text();
  if (!(await verifyStripeSignature(raw, request.headers.get("Stripe-Signature"), env.STRIPE_WEBHOOK_SECRET))) {
    return json({ error: "invalid signature" }, 401);
  }
  let evt;
  try {
    evt = JSON.parse(raw);
  } catch {
    return json({ error: "invalid json" }, 400);
  }
  if (MONEY_BACK.includes(evt.type)) {
    try {
      return json(await moneyBack(evt, stripeEnv(env)));
    } catch (e) {
      console.error("refund or dispute not handled", e && e.message);
      return json({ ok: false, retry: true, type: evt.type }, 500);
    }
  }
  const order = orderFromStripe(evt, env);
  if (!order) return json({ ok: true, ignored: true, type: evt.type });
  await rememberOrder(order, env); // first, so a retried event still leaves a refund its way back to the order
  const out = await handleEvent(order, stripeEnv(env), takesFounderSeat);
  return json(out, out.retry ? 500 : 200);
}
