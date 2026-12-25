// R2-02: the homepage speaks to people who don't open a terminal too.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const html = readFileSync(join(root, "index.html"), "utf8");
const js = readFileSync(join(root, "assets/site.js"), "utf8");

test("the hero offers the demo next to Start free, and says setup can be undone", () => {
  assert.match(html, /href="#install">Start free<\/a><a class="btn lg" href="#problem" data-demo-jump>/);
  assert.match(html, /Non-destructive setup · one command undoes it: <code>haltdog setup --undo<\/code>/);
});

test("the 3 a.m. demo starts at $0 and can run for 30 minutes or a whole night", () => {
  assert.match(html, /id="wo-cost">\$0\.00</);
  assert.match(html, /id="wi-cost">\$0\.00</);
  assert.match(html, /data-span="30" aria-pressed="true">30 minutes</);
  assert.match(html, /data-span="480" aria-pressed="false">Overnight · 8 hours</);
  assert.match(html, /data-demo-share>Copy one line for your boss or engineer</);
  // the night runs at the same pace as the 30 minutes ($0.30 a call, 3 a minute): $27 and $432, not other numbers
  assert.match(js, /var calls = Math\.round\(3 \* span \* p\)/);
  assert.match(js, /0\.30 \* 3 \* span - 0\.90/);
});

test("the preview's sidebar opens sample pages, and plans are named as they are sold", () => {
  for (const v of ["center", "tasks", "agents", "reports", "plan", "demo"]) assert.ok(html.includes(`data-view="${v}"`), v);
  for (const v of ["tasks:", "agents:", "reports:", "plan:"]) assert.ok(js.includes(v), v);
  assert.ok(!js.includes("Team · waitlist")); // Team is not sold: the site does not show it
  assert.ok(!/Team["']?, ["']violet/.test(js));
});

test("the pages load the new site.js and site.css, past the asset cache", () => {
  for (const page of ["index.html", "success.html", "terms.html", "privacy.html", "refund.html", "404.html"]) {
    const p = readFileSync(join(root, page), "utf8");
    assert.ok(!p.includes("site.js?v=20261223a") && !p.includes("site.css?v=20261223a"), page);
  }
});
