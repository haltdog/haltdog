/**
 * R2-01: the license key also goes by email, so a buyer whose thank-you page was closed, opened in another browser
 * or paid by a colleague still gets it without writing to us.
 *
 *   At purchase   the Paddle webhook emails the key of a new order to the checkout email and, when the buyer
 *                 typed one before checkout, to a second address (custom data key_email: the engineer who will
 *                 install it). Renewals are not mailed: Haltdog Pro fetches those by itself.
 *   POST /api/pro/resend {txn, email}  (txn: the order id txn_…, or the invoice number on Paddle's receipt)
 *                 sends the order's key again, to that address only, when it is one the order's key went to.
 *                 The answer is the same whether or not they match, and the key is never shown on the page.
 *
 * Settings (all optional; without EMAIL nothing is mailed and /resend says to write to support):
 *   EMAIL            Cloudflare Email Service send_email binding (haltdog.com onboarded for sending)
 *   KEY_MAIL_FROM    sender address (default keys@haltdog.com)
 *   PADDLE_API_KEY   secret; lets the webhook look up a returning customer's email (GET /customers/{id})
 * KV: "cust-mail:<ctm>" the checkout email from Paddle's customer event, for one day only; "lic-mail:<txn>" hashes
 *     (SHA-256) of the addresses an order's key went to, never the addresses; "lic-wait:<ctm>" an order waiting
 *     for its customer's email; "lic-inv:<invoice number>" its order id; "resend-n:<txn>" resends today.
 */

const MAIL_DAY = 86400;
const MAIL_KEPT_S = 400 * MAIL_DAY;
export const RESENDS_PER_DAY = 5;
const EMAIL_SHAPE = /^[^\s@<>"',;:]{1,64}@[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)+$/;

/** An order id: Paddle's transaction (txn_…) or Stripe's Checkout Session (cs_live_…). */
export function isOrderId(text) {
  return /^(?:txn_[a-z0-9]{10,60}|cs_(?:live|test)_[A-Za-z0-9]{10,120})$/.test(text);
}

/** A plain address in lower case, or "" when it isn't one. */
export function normEmail(text) {
  const s = String(text || "").trim().toLowerCase();
  return s.length <= 254 && EMAIL_SHAPE.test(s) ? s : "";
}

export async function mailHash(email) {
  const data = new TextEncoder().encode("haltdog-key-mail:" + normEmail(email));
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", data))].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function keyText(key, txn) {
  return [
    "Thank you for buying Haltdog Pro.",
    "",
    "Your license key:",
    "",
    key,
    "",
    "Turn it on: open Haltdog's dashboard, go to Plan, paste the key under License key and choose Turn on Pro.",
    "Haltdog downloads and installs Pro by itself. In a terminal: run `haltdog pro install` and paste the key when",
    "it asks (keep it out of your shell history).",
    "",
    "No Haltdog yet? Run `npx haltdog setup`.",
    "",
    `Order ${txn}. Lost this email? Ask for it again at https://haltdog.com/success with this order number and`,
    "the email you paid with. Keep the key somewhere safe, such as your password manager.",
    "",
    "Haltdog · LEAF GLOW PTY LTD · support@haltdog.com",
    txn.startsWith("cs_")
      ? "Sold through Link, Stripe's Merchant of Record service."
      : "Payments are processed by Paddle.com, our Merchant of Record.",
  ].join("\n");
}

/** Sends one key email. False when mail is not set up or the send failed (the caller carries on). */
export async function sendKeyMail(env, to, key, txn) {
  if (!env.EMAIL || typeof env.EMAIL.send !== "function" || !normEmail(to)) return false;
  try {
    await env.EMAIL.send({
      to: normEmail(to),
      from: { email: env.KEY_MAIL_FROM || "keys@haltdog.com", name: "Haltdog" },
      replyTo: "support@haltdog.com",
      subject: "Your Haltdog Pro license key",
      text: keyText(key, txn),
    });
    return true;
  } catch (e) {
    console.error("key email not sent", (e && (e.code || e.message)) || e);
    return false;
  }
}

async function addHash(kv, txn, email) {
  const h = await mailHash(email);
  let list = [];
  try {
    list = JSON.parse((await kv.get(`lic-mail:${txn}`)) || "[]");
  } catch { /* start again */ }
  if (!list.includes(h)) list.push(h);
  await kv.put(`lic-mail:${txn}`, JSON.stringify(list.slice(-4)), { expirationTtl: MAIL_KEPT_S });
}

async function paddleCustomerEmail(ctm, env) {
  if (!env.PADDLE_API_KEY || !/^ctm_[a-z0-9]{10,60}$/.test(ctm)) return "";
  try {
    const base = env.PADDLE_API_BASE || "https://api.paddle.com";
    const r = await fetch(`${base}/customers/${ctm}`, { headers: { authorization: `Bearer ${env.PADDLE_API_KEY}` } });
    if (!r.ok) return "";
    const d = await r.json();
    return normEmail(d && d.data && d.data.email);
  } catch {
    return "";
  }
}

/** Paddle's customer.created / customer.updated: keep the checkout email for a day; mail an order that waited. */
export async function rememberCustomer(evt, env) {
  const kv = env.HALTDOG_KV;
  const d = evt.data || {};
  const ctm = String(d.id || "");
  const email = normEmail(d.email);
  if (!kv || !/^ctm_/.test(ctm) || !email) return false;
  await kv.put(`cust-mail:${ctm}`, email, { expirationTtl: MAIL_DAY });
  const txn = await kv.get(`lic-wait:${ctm}`);
  if (!txn) return false;
  const key = await kv.get(`lic:${txn}`);
  if (!key) return false;
  await addHash(kv, txn, email);
  await kv.delete(`lic-wait:${ctm}`);
  return sendKeyMail(env, email, key, txn);
}

/** After the webhook made the key of a new order: mail it to the buyer (and the address typed before checkout). */
export async function mailNewKey(evt, key, env) {
  const kv = env.HALTDOG_KV;
  const d = evt.data || {};
  const txn = String(d.id || "");
  if (!kv || !key || !txn || String(d.origin || "").startsWith("subscription_")) return 0;
  if (await kv.get(`lic-mailed:${txn}`)) return 0; // once per order, also when Paddle sends the event again
  await kv.put(`lic-mailed:${txn}`, "1", { expirationTtl: MAIL_KEPT_S });
  const ctm = String(d.customer_id || "");
  const buyer = normEmail(d.buyer_email) || (ctm && (await kv.get(`cust-mail:${ctm}`))) || (await paddleCustomerEmail(ctm, env));
  const extra = normEmail(d.custom_data && d.custom_data.key_email);
  // the receipt shows Paddle's invoice number; /resend accepts it as well as the order id
  const inv = String(d.invoice_number || "");
  if (/^[0-9]{2,8}-[0-9]{2,12}$/.test(inv)) await kv.put(`lic-inv:${inv}`, txn, { expirationTtl: MAIL_KEPT_S });
  let sent = 0;
  for (const to of [...new Set([buyer, extra].filter(Boolean))]) {
    await addHash(kv, txn, to);
    if (await sendKeyMail(env, to, key, txn)) sent++;
  }
  // Paddle can send the customer event after the order: the key goes out when it lands (rememberCustomer)
  if (!buyer && /^ctm_/.test(ctm)) await kv.put(`lic-wait:${ctm}`, txn, { expirationTtl: MAIL_DAY });
  return sent;
}

function mailReply(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
}

const SAME_ANSWER = "If that order was paid with that email, its license key is on its way there now. " +
  "Check your spam folder too.";

/** POST /api/pro/resend {txn, email}: the key again, by email, to an address it already went to. */
export async function resendKey(request, env, newestKey = async (key) => key) {
  let b = {};
  try {
    b = (await request.json()) || {};
  } catch { /* empty */ }
  const order = String(b.txn || "").trim();
  const email = normEmail(b.email);
  const isTxn = isOrderId(order);
  if (!isTxn && !/^[0-9]{2,8}-[0-9]{2,12}$/.test(order)) {
    return mailReply({ error: "That is not an order number (it starts with txn_ or cs_) or a Paddle invoice number (such as 325-10566)." }, 400);
  }
  if (!email) return mailReply({ error: "That is not an email address." }, 400);
  const kv = env.HALTDOG_KV;
  if (!kv || !env.EMAIL) {
    return mailReply({ error: "Keys can't be emailed from here yet. Write to support@haltdog.com from the email you paid with, " +
      `with order ${order}, and we will send it.` }, 503);
  }
  const txn = isTxn ? order : (await kv.get(`lic-inv:${order}`)) || `inv:${order}`;
  const n = Number((await kv.get(`resend-n:${txn}`)) || 0);
  if (n >= RESENDS_PER_DAY) return mailReply({ error: "This order's key was sent several times today. Try again tomorrow." }, 429);
  await kv.put(`resend-n:${txn}`, String(n + 1), { expirationTtl: MAIL_DAY });
  let hashes = [];
  try {
    hashes = JSON.parse((await kv.get(`lic-mail:${txn}`)) || "[]");
  } catch { /* none */ }
  const key = await kv.get(`lic:${txn}`);
  const newest = key && hashes.includes(await mailHash(email)) ? await newestKey(key) : ""; // "" after a refund or in a dispute
  if (newest) await sendKeyMail(env, email, newest, txn);
  return mailReply({ ok: true, message: SAME_ANSWER });
}
