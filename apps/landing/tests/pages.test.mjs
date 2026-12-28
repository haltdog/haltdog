// The price list page (D4-P0-01): /pricing is a page of its own, as payment providers' reviewers expect.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (f) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8");

test("pricing.html names the seller, the Merchant of Record and the refund policy", () => {
  const page = read("pricing.html");
  assert.match(page, /<link rel="canonical" href="https:\/\/haltdog\.com\/pricing">/);
  assert.match(page, /LEAF GLOW PTY LTD \(ABN 97 704 908 878/);
  assert.match(page, /sold through Link, Stripe's Merchant of Record service \(Sold through Link, LLC\)/);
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

test("the quick start page exists, is linked from every page and the sitemap, and has the seven steps", () => {
  const docs = read("docs.html");
  assert.match(docs, /<link rel="canonical" href="https:\/\/haltdog\.com\/docs">/);
  for (const id of ["install", "check", "mode", "budget", "panic", "sdk", "undo"]) {
    assert.match(docs, new RegExp(`<h2 id="${id}">`), id);
    assert.match(docs, new RegExp(`<a href="#${id}">`), `toc ${id}`);
  }
  assert.match(docs, /<pre><code>npx haltdog setup<\/code><\/pre>/);
  assert.match(docs, /haltdog setup --undo/);
  assert.match(docs, /Windsurf/);
  for (const f of ["index.html", "pricing.html", "terms.html", "privacy.html", "refund.html", "success.html", "404.html", "docs.html"]) {
    assert.match(read(f), /<a href="\/docs"[^>]*>Docs<\/a>/, f);
  }
  assert.match(read("sitemap.xml"), /<loc>https:\/\/haltdog\.com\/docs<\/loc>/);
  assert.doesNotMatch(docs, /sk-ant-|ghp_|api03/);  // no key-shaped text, even as an example
});

test("the FAQ answers each of the four kinds of buyer, and claims no certification", () => {
  const faq = read("index.html").split('id="faq"')[1].split("</section>")[0];
  for (const q of [/build with AI agents on my own/, /small business/, /security at a fintech/, /remote team/]) {
    assert.match(faq, q);
  }
  assert.match(faq, /no SOC 2 or ISO certification yet/);
  assert.doesNotMatch(faq, /SOC 2 (?:compliant|certified)|ISO 27001 certified/);
  assert.equal((faq.match(/<details open>/g) || []).length, 1);  // one answer open at a time
});

test("every page asks for the same stylesheet version", () => {
  const tags = new Set();
  for (const f of ["index.html", "pricing.html", "terms.html", "privacy.html", "refund.html", "success.html", "404.html", "docs.html"]) {
    for (const m of read(f).matchAll(/site\.(?:css|js)\?v=(\w+)/g)) tags.add(m[1]);
  }
  assert.equal(tags.size, 1, [...tags].join(", "));
});

test("no page still names Paddle as the seller", () => {
  for (const f of ["index.html", "pricing.html", "terms.html", "privacy.html", "refund.html", "success.html", "404.html", "docs.html"]) {
    assert.doesNotMatch(read(f), /paddle/i, f);
  }
  assert.match(read("assets/config.js"), /paymentProvider: "stripe"/);
});
