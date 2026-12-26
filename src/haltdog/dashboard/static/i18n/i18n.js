/* The dashboard in another language. English is the source: pages, the API and app.js stay in English, and this file
   puts what is shown into the language of the word list loaded after it (zh-Hant.js or zh-Hans.js). It is only loaded when a person
   reads the dashboard in that language, so English pages are untouched.

   A word list maps the English text to the translation. In a key:
     {n} a number, a sum of money or "two"     {x} any text, kept as it is        {l} a list: "a, b and c"
     {t} text that is translated if it can be  {T} text that must have a translation, or the line does not match
     [a|b] either one    (s) an optional "s"    <1> <2> the elements inside the line (a link, a <code>), in order
   Only text and four attributes are ever set (never HTML), so words an agent chose cannot become markup. What people,
   agents and commands wrote is left alone: <pre>, <code>, .mono, and anything marked translate="no". */
(() => {
  "use strict";
  const SKIP = 'script,style,svg,pre,code,textarea,.mono:not([data-exp]),.say,.ev,[translate="no"]';
  const ATTRS = ["placeholder", "title", "aria-label", "alt"];
  const WORDS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];
  const PART = { n: `(?:[+-]?(?:[A-Z]{0,3}\\$)?\\d[\\d,]*(?:\\.\\d+)?[kM]?%?|\\b(?:${WORDS.join("|")})\\b)`, x: "[\\s\\S]+?", t: "[\\s\\S]+?", T: "[\\s\\S]+?", l: "[\\s\\S]+?" };
  const MAX = 1500; // longer than any line of ours
  const exact = new Map(), lower = new Map(), patterns = new Map(), seen = new Map(), missed = new Set();

  const quote = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  function compile(key, to) {
    const names = [];
    const rx = key.split(/(\{[nxtTl]\d?\}|\[[^\]|]*(?:\|[^\]|]*)+\]|\(s\))/).map((p, i) => {
      if (i % 2 === 0) return quote(p);
      if (p === "(s)") return "s?";
      if (p[0] === "[") return `(?:${p.slice(1, -1).split("|").map(quote).join("|")})`;
      names.push(p.slice(1, -1));
      return `(${PART[p[1]]})`;
    }).join("");
    return { rx: new RegExp(`^${rx}$`, "i"), names, to, dot: key.includes(" · "), weight: key.replace(/\{\w+\}/g, "").length };
  }
  function add(words) {
    for (const [key, to] of Object.entries(words)) {
      if (!/\{[nxtTl]\d?\}|\[[^\]]*\|[^\]]*\]|\(s\)/.test(key)) { exact.set(key, to); lower.set(key.toLowerCase(), to); continue; }
      const first = /^[A-Za-z]/.test(key) ? key[0].toLowerCase() : "";
      if (!patterns.has(first)) patterns.set(first, []);
      patterns.get(first).push(compile(key, to));
    }
    patterns.forEach((list) => list.sort((a, b) => b.weight - a.weight)); // the most exact line wins
    seen.clear();
  }
  const list = (s, depth) => s.split(/, | and /).map((x) => find(x, depth) ?? x).join("、");
  function value(kind, s, depth) {
    if (kind === "n") { const w = WORDS.indexOf(s.toLowerCase()); return w < 0 ? s : String(w); }
    if (kind === "x") return s;
    if (kind === "l") return list(s, depth);
    return find(s, depth) ?? (kind === "T" ? null : s);
  }
  function match(s, depth, joined = false) {
    if (exact.has(s)) return exact.get(s);
    const low = s.toLowerCase();
    if (lower.has(low)) return lower.get(low);
    if (s.length > MAX || depth > 4) return null;
    for (const p of [...(patterns.get(low[0]) || []), ...(patterns.get("") || [])]) {
      if (joined && !p.dot) continue;
      const m = p.rx.exec(s);
      if (!m) continue;
      const got = {};
      if (p.names.every((name, i) => (got[name] = value(name[0], m[i + 1], depth + 1)) != null)) return p.to.replace(/\{(\w+)\}/g, (all, k) => got[k] ?? all);
    }
    return null;
  }
  // The translation of one text, or null. Facts joined with " · " and several sentences are looked up one by one.
  function find(s, depth = 0) {
    // "Rules & modes · Haltdog" is two texts, not one that begins with "rules": lines without a " · " wait for the parts
    const joined = depth <= 3 && s.includes(" · ") && !s.includes("`");
    const hit = match(s, depth, joined);
    if (hit != null || s.length > MAX || depth > 3) return hit;
    for (const [cut, join] of [[" · ", " · "], [/(?<=[.!?:]) (?=[A-Z])/, " "]]) {
      if (join === " " && s.includes("`")) break; // a command may hold a full stop
      const parts = s.split(cut);
      if (parts.length < 2 || parts.length > 12) continue;
      const out = parts.map((p) => find(p, depth + 1));
      if (out.some((p) => p != null)) return out.map((p, i) => p ?? parts[i]).join(join).replace(/([。？！：]) /g, "$1");
    }
    return joined ? match(s, depth) : null;
  }
  function tr(text) {
    const raw = String(text ?? "");
    if (!/[A-Za-z]{2}/.test(raw)) return raw;
    if (seen.has(raw)) return seen.get(raw);
    const [, before, body, after] = raw.match(/^((?:\s|·)*)([\s\S]*?)((?:\s|·)*)$/); // facts end in " · " before a link
    const s = body.replace(/\s+/g, " "), hit = find(s);
    if (hit == null && !/[\u3400-\u9fff]/.test(s)) missed.add(s);
    const out = hit == null ? raw : before + hit + after;
    if (seen.size > 5000) { seen.clear(); missed.clear(); }
    seen.set(raw, out).set(out, out); // our own words are never translated twice
    return out;
  }

  const TEXT = 3, ELEMENT = 1;
  function attributes(el) {
    for (const a of ATTRS) {
      const v = el.getAttribute(a);
      if (v) { const to = tr(v); if (to !== v) el.setAttribute(a, to); }
    }
  }
  // "Run <1> in a terminal": the elements stay the same nodes (their buttons keep working) and take their new place
  function line(el) {
    const kids = Array.from(el.childNodes).filter((n) => n.nodeType === TEXT || n.nodeType === ELEMENT);
    if (kids.length < 2 || !kids.some((n) => n.nodeType === TEXT && /[A-Za-z]/.test(n.data))) return;
    const inner = kids.filter((n) => n.nodeType === ELEMENT);
    if (!inner.length) return;
    let i = 0;
    const key = kids.map((n) => n.nodeType === TEXT ? n.data : `<${++i}>`).join("").trim().replace(/\s+/g, " ");
    const to = match(key, 0);
    if (to == null) return;
    const parts = to.split(/<(\d+)>/), out = [];
    parts.forEach((p, k) => { if (k % 2) { if (inner[p - 1]) out.push(inner[p - 1]); } else if (p) out.push(document.createTextNode(p)); });
    if (inner.some((n) => !out.includes(n))) return; // never lose a button
    el.replaceChildren(...out);
  }
  function walk(node) {
    if (node.nodeType === TEXT) { const to = tr(node.data); if (to !== node.data) node.data = to; return; }
    if (node.nodeType !== ELEMENT) return;
    if (node.matches(SKIP)) { if (node.matches("textarea")) attributes(node); return; }
    attributes(node);
    line(node);
    node.childNodes.forEach(walk);
  }
  const kept = (node) => { const el = node.parentElement; return !!(el && el.closest(SKIP)); };
  function start() {
    new MutationObserver((changes) => {
      const todo = new Set();
      for (const c of changes) {
        if (c.type === "attributes") { if (!c.target.matches(SKIP) || c.target.matches("textarea")) { if (!kept(c.target)) attributes(c.target); } }
        else if (c.type === "characterData") todo.add(c.target);
        else c.addedNodes.forEach((n) => todo.add(n));
      }
      todo.forEach((n) => { if (n.isConnected && !kept(n)) walk(n); });
    }).observe(document.documentElement, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ATTRS });
    walk(document.documentElement);
  }
  // add: a word list (add-ons bring their own); t: one text; missed: what had no translation, for our own checks
  window.HDI18n = { add, t: tr, find: (s) => find(String(s)), missed: () => [...missed], start };
})();
