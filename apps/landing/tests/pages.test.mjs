// The price list page (D4-P0-01): /pricing is a page of its own, as payment providers' reviewers expect.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (f) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8");

test("pricing.html names the seller, the Merchant of Record and the refund policy", () => {
  const page = read("pricing.html");
  assert.match(page, /<link rel="canonical" href="https:\/\/haltdog\.com\/pricing">/);
  assert.match(page, /LEAF GLOW PTY LTD \(ABN 97 704 908 878/);
  assert.match(page, /Paddle\.com is the Merchant of Record for all our orders/);
  assert.match(page, /14-day money-back guarantee/);
  assert.match(page, /href="\/refund"/);
  for (const buy of ["founderMonthly", "founderFirstYear", "proMonthly"]) assert.match(page, new RegExp(`data-buy="${buy}"`));
  assert.match(page, /checkout\.js/);
});

test("the price list on /pricing is the home page's", () => {
  const plans = (html) => html.match(/<div class="plans">[\s\S]*?<p class="fine">[\s\S]*?<\/p>/)[0].replace('href="/#install"', 'href="#install"');
  assert.equal(plans(read("pricing.html")), plans(read("index.html")));
});

test("_redirects never sends /pricing away from its page", () => {
  const rules = read("_redirects").split("\n").filter((l) => l.trim() && !l.startsWith("#")).map((l) => l.trim().split(/\s+/));
  assert.ok(!rules.some(([from]) => from === "/pricing" || from === "/pricing/"));
  assert.deepEqual(rules.find(([from]) => from === "/prices"), ["/prices", "/pricing", "301"]);
  assert.doesNotMatch(read("assets/site.js"), /location\.replace\("\/#pricing"\)/);
});

test("every page links the price list page and the sitemap lists it", () => {
  for (const f of ["terms.html", "privacy.html", "refund.html", "success.html", "404.html", "pricing.html"]) {
    assert.match(read(f), /<a href="\/pricing"[^>]*>Pricing<\/a>/, f);
  }
  assert.match(read("sitemap.xml"), /<loc>https:\/\/haltdog\.com\/pricing<\/loc>/);
});
