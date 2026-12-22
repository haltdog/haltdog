/* ------------------------------------------------------------------
   Haltdog website settings. This is the ONLY file to edit after Paddle
   approves the account. Everything here is public by design: a Paddle
   client-side token and price IDs are safe to ship to the browser.
   Never put an API key or the webhook secret in this file.
   ------------------------------------------------------------------ */
window.HALTDOG = {
  // "sandbox" while testing with sandbox-vendors.paddle.com, "production" after approval.
  paddleEnvironment: "sandbox",

  // Paddle > Developer tools > Authentication > Client-side tokens.
  // Sandbox tokens start with "test_", live tokens with "live_". Empty = buttons show "coming soon".
  paddleClientToken: "",

  // Paddle > Catalog > Products > (product) > Prices. Each ID looks like "pri_01h...".
  prices: {
    founderMonthly: "",   // Pro · Founder · US$19 / month, recurring monthly
    founderFirstYear: "", // Pro · Founder 12 months · US$49 one-time price (no automatic renewal)
    proMonthly: "",       // Pro · US$39 / month (standard price, used after the 50 founder seats are gone)
  },

  founderSeatsTotal: 50,
  // Shown until the live counter (/api/founder-seats) answers. Update by hand if the counter is off.
  founderSeatsTaken: 0,

  supportEmail: "support@haltdog.com",
  githubUrl: "",          // e.g. "https://github.com/haltdog/haltdog" once the repository is public
  successUrl: "/success", // where Paddle sends buyers after payment
};
