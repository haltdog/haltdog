/* Paddle Billing checkout (Paddle.js v2), or Stripe's own checkout page when config.js says paymentProvider:
   "stripe". Works without Paddle too: until a client token and price IDs are set in config.js, buy buttons say so
   instead of failing. */
(function () {
  "use strict";
  var cfg = window.HALTDOG || {};
  var ready = false;

  function soon() {
    var mail = cfg.supportEmail || "support@haltdog.com";
    var site = window.HaltdogSite;
    if (site && site.dialog) {
      site.dialog({
        title: "Checkout opens soon",
        body: "Payments are being connected. Email " + mail + " to reserve a founder seat and we will hold the founder price for you.",
        actions: [
          { label: "Close" },
          { label: "Email us", primary: true, href: "mailto:" + mail + "?subject=Haltdog%20founder%20seat" },
        ],
      });
      return;
    }
    location.href = "mailto:" + mail + "?subject=Haltdog%20founder%20seat";
  }

  function initPaddle() {
    if (!cfg.paddleClientToken || !window.Paddle) return false;
    try {
      if (cfg.paddleEnvironment !== "production") window.Paddle.Environment.set("sandbox");
      window.Paddle.Initialize({
        token: cfg.paddleClientToken,
        // the order id lets the thank-you page show this buyer's license key (kept for this tab only)
        eventCallback: function (ev) {
          if (ev && ev.name === "checkout.completed" && ev.data && ev.data.transaction_id) {
            try { sessionStorage.setItem("hd_txn", ev.data.transaction_id); } catch (e) { /* storage off */ }
          }
        },
      });
      return true;
    } catch (e) {
      console.error("Paddle init failed", e);
      return false;
    }
  }

  function loadPaddle() {
    if (cfg.paymentProvider === "stripe" || !cfg.paddleClientToken) return;
    var s = document.createElement("script");
    s.src = "https://cdn.paddle.com/paddle/v2/paddle.js";
    s.async = true;
    s.onload = function () { ready = initPaddle(); };
    document.head.appendChild(s);
  }

  // R2-01: someone else installs it (a company card paid by finance): their address gets the key too
  function keyEmail(data) {
    var box = document.querySelector("[data-key-email]");
    var v = box && typeof box.value === "string" ? box.value.trim().toLowerCase() : "";
    if (v && v.length <= 254 && /^[^\s@<>"',;:]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) data.key_email = v;
    return data;
  }

  // Stripe: our server makes the checkout and this tab goes there. The order id and the nonce wait in this tab's
  // storage for the thank-you page, as they do with Paddle.
  var opening = false;
  function buyWithStripe(planKey, nonce) {
    if (opening) return;
    opening = true;
    fetch("/api/checkout", { method: "POST", headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(keyEmail({ plan: planKey, nonce: nonce })) })
      .then(function (r) { return r.json().then(function (d) { return { status: r.status, d: d || {} }; }); })
      .then(function (a) {
        opening = false;
        if (a.status === 200 && /^https:\/\//.test(a.d.url || "")) {
          try { sessionStorage.setItem("hd_txn", a.d.order); } catch (e) { /* storage off */ }
          location.href = a.d.url;
        } else if (a.d.sold_out) {
          paint(cfg.founderSeatsTotal || 50);
          say("The founder seats are gone", "Someone took the last one. Pro is still here at its standard monthly price.");
        } else if (a.status === 503) {
          soon();
        } else {
          say("Checkout did not open", a.d.error || "Try again in a minute.");
        }
      })
      .catch(function () {
        opening = false;
        say("Checkout did not open", "Could not reach haltdog.com. Try again in a minute.");
      });
  }

  function say(title, body) {
    var site = window.HaltdogSite;
    if (site && site.dialog) site.dialog({ title: title, body: body, actions: [{ label: "Close" }] });
  }

  function buy(planKey) {
    if (/^founder/.test(planKey) && foundersGone) planKey = "proMonthly";  // a page opened before the last seat went
    var priceId = (cfg.prices || {})[planKey];
    var stripe = cfg.paymentProvider === "stripe";
    if (!stripe && (!ready || !priceId)) {
      soon();
      return;
    }
    // a random nonce, kept in this tab, so only this browser can show the key of this order on the thank-you page
    var nonce = "";
    try {
      var r = new Uint8Array(16);
      crypto.getRandomValues(r);
      nonce = Array.prototype.map.call(r, function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
      sessionStorage.setItem("hd_nonce", nonce);
    } catch (e) { /* no storage: the page shows the key to its order id alone */ }
    if (stripe) {
      buyWithStripe(planKey, nonce);
      return;
    }
    window.Paddle.Checkout.open({
      items: [{ priceId: priceId, quantity: 1 }],
      customData: keyEmail({ plan: planKey, source: "website", nonce: nonce }),
      settings: {
        displayMode: "overlay",
        theme: document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light",  // follows the page
        locale: "en",
        allowLogout: true,
        successUrl: new URL(cfg.successUrl || "/success", location.origin).toString(),
      },
    });
  }

  var foundersGone = false;
  function paint(taken) {
    var total = cfg.founderSeatsTotal || 50;
    taken = Math.max(0, Math.min(total, taken | 0));
    var left = total - taken;
    foundersGone = left === 0;
    document.querySelectorAll("[data-seats-left]").forEach(function (el) { el.textContent = String(left); });
    document.querySelectorAll("[data-seats-word]").forEach(function (el) { el.textContent = left === 1 ? "seat" : "seats"; });
    document.querySelectorAll("[data-seats-bar]").forEach(function (el) { el.style.width = (100 * taken / total).toFixed(1) + "%"; });
    // D3-P1-11: once the founder seats are gone, Pro is offered at its standard monthly price instead
    var gone = left === 0;
    document.querySelectorAll("[data-founder-only]").forEach(function (el) { el.hidden = gone; });
    document.querySelectorAll("[data-after-founders]").forEach(function (el) { el.hidden = !gone; });
    document.querySelectorAll("[data-pro-name]").forEach(function (el) { el.textContent = gone ? "Pro" : "Pro · Founder"; });
    document.querySelectorAll("[data-buy^='founder']").forEach(function (b) { b.disabled = gone; });
  }
  function seats() {
    paint(cfg.founderSeatsTaken || 0);
    fetch("/api/founder-seats", { headers: { accept: "application/json" } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { if (d && typeof d.taken === "number") paint(d.taken); })
      .catch(function () { /* static preview: keep the configured number */ });
  }

  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-buy]");
    if (!b) return;
    e.preventDefault();
    buy(b.getAttribute("data-buy"));
  });
  document.addEventListener("click", function (e) {
    var t = e.target.closest("[data-billing]");
    if (!t) return;
    var mode = t.getAttribute("data-billing");
    document.querySelectorAll("[data-billing]").forEach(function (x) { x.setAttribute("aria-pressed", String(x === t)); });
    document.querySelectorAll("[data-show]").forEach(function (x) { x.hidden = x.getAttribute("data-show") !== mode; });
  });
  document.querySelectorAll("[data-support]").forEach(function (a) {
    var m = cfg.supportEmail || "support@haltdog.com";
    a.textContent = m;
    a.href = "mailto:" + m;
  });
  document.querySelectorAll("[data-github]").forEach(function (a) {
    if (cfg.githubUrl) { a.href = cfg.githubUrl; } else { a.hidden = true; }
  });
  loadPaddle();
  seats();
})();
