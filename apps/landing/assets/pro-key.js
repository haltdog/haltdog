/* Thank-you page: shows the Haltdog Pro license key of the order that was just paid. The order id comes from
   Paddle.js in this browser (checkout.js keeps it for this tab only); the key is made by haltdog.com when
   Paddle confirms the payment, which can take a few seconds, so the page asks again until it is there. */
(function () {
  "use strict";
  var box = document.getElementById("key-box");
  var pre = document.getElementById("pro-key");
  var note = document.getElementById("key-note");
  if (!box || !pre || !note) return;
  var txn = "", nonce = "";
  try {
    txn = sessionStorage.getItem("hd_txn") || "";
    nonce = sessionStorage.getItem("hd_nonce") || "";
  } catch (e) { /* storage off: no key on this page */ }
  if (!/^txn_[a-z0-9]{10,60}$/.test(txn)) {
    note.textContent = "Your license key appears here right after checkout. Lost it? Write to support@haltdog.com with your Paddle order number and we will send it again.";
    return;
  }
  var tries = 0;
  function ask() {
    fetch("/api/pro/key", { method: "POST", headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ txn: txn, nonce: nonce }) })
      .then(function (r) { return r.status === 200 ? r.json() : r.status === 202 ? null : Promise.reject(r.status); })
      .then(function (d) {
        if (d && d.key) {
          pre.textContent = d.key;
          box.hidden = false;
          note.textContent = "Keep a copy somewhere safe, such as your password manager. Your order: " + txn + ".";
        } else if (++tries < 40) {
          note.textContent = "Making your license key…";
          setTimeout(ask, 3000);
        } else {
          note.textContent = "Your key is taking longer than usual. Reload this page in a minute, or write to support@haltdog.com with order " + txn + ".";
        }
      })
      .catch(function () {
        note.textContent = "Could not load your key. Reload this page, or write to support@haltdog.com with order " + txn + ".";
      });
  }
  ask();
})();
