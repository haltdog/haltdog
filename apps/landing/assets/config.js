/* ------------------------------------------------------------------
   Haltdog website settings. This is the ONLY file to edit after Paddle
   approves the account. Everything here is public by design: a Paddle
   client-side token and price IDs are safe to ship to the browser.
   Never put an API key or the webhook secret in this file.
   ------------------------------------------------------------------ */
window.HALTDOG = {
  // "paddle" or "stripe": who takes the payment. "stripe" needs STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET in
  // Cloudflare first, and the Merchant of Record wording on every page changed from Paddle to Stripe's.
  paymentProvider: "paddle",

  // "sandbox" while testing with sandbox-vendors.paddle.com, "production" for the live account.
  paddleEnvironment: "production",

  // Paddle > Developer tools > Authentication > Client-side tokens.
  // Sandbox tokens start with "test_", live tokens with "live_". Empty = buttons show "coming soon".
  // Live token "haltdog.com website" exists; it goes here once Paddle approves the haltdog.com domain.
  paddleClientToken: "",

  // Paddle > Catalog > Products > (product) > Prices. Each ID looks like "pri_01h...".
  prices: {
    founderMonthly: "pri_01maekaj61995ca4gcq6f1drfe",   // Pro · Founder · US$19 / month, recurring monthly
    founderFirstYear: "pri_01maekbj2y3wd40mxm9v3n1nkj", // Pro · Founder 12 months · US$49 one-time price (no automatic renewal)
    proMonthly: "pri_01maekc16wjma0mnhjzjyrgt66",       // Pro · US$39 / month (standard price, used after the 50 founder seats are gone)
  },

  founderSeatsTotal: 50,
  // Shown until the live counter (/api/founder-seats) answers. Update by hand if the counter is off.
  founderSeatsTaken: 0,

  supportEmail: "support@haltdog.com",
  githubUrl: "https://github.com/haltdog/haltdog",
  successUrl: "/success", // where Paddle sends buyers after payment
};
