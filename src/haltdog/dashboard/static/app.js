/* Haltdog dashboard: vanilla JS, no build step, no network calls except to this machine.
   Each page has a render function fed by the JSON API and refreshed by Server-Sent Events from /api/v1/events. */
(() => {
  "use strict";
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => Array.from(el.querySelectorAll(s));
  const andList = (xs) => xs.length > 2 ? xs.slice(0, -1).join(", ") + " and " + xs[xs.length - 1] : xs.join(" and ");
  // text from us that names a command: `haltdog setup` is shown as code
  const withCode = (v) => esc(v).replace(/`([^`]+)`/g, "<code>$1</code>");
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  // Money arrives in US$. People who think in A$ can see it converted at the rate they set (no network lookups).
  const cur = { code: "USD", rate: 1 };
  const setCur = (s) => { cur.code = s && s.currency === "AUD" ? "AUD" : "USD"; cur.rate = cur.code === "AUD" ? (+s.aud_per_usd || 1) : 1; };
  const money = (v, d = 2) => (cur.code === "AUD" ? "A$" : "$") + (Number(v || 0) * cur.rate).toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d });
  // R2-03: limits are typed in that currency too and kept in US$ (the rate is the person's own)
  const curSym = () => (cur.code === "AUD" ? "A$" : "US$");
  const MONEY_KEYS = new Set(["daily_budget_usd", "global_daily_budget_usd", "burst_cost_usd", "spend_per_minute_usd", "customer_daily_budget_usd"]);
  const shown = (usd) => (usd === "" || usd == null ? "" : +(Number(usd) * cur.rate).toFixed(4));
  const toUsd = (v, rate = cur.rate) => (v === "" || v == null ? v : +(Number(v) / (rate || 1)).toFixed(6));
  const CUSTOMER_HINT = (reply) => `A customer who reaches it gets ${reply} instead; everyone else carries on, and the bot is never paused for it. 0 = no limit.
      <details class="for-it"><summary>For IT: how a customer is recognised</summary><p class="hint">The bot's calls name the person it is talking to: OpenAI <code>user</code> or <code>safety_identifier</code>, Anthropic <code>metadata.user_id</code>, or the <code>x-haltdog-user</code> header. Names are hashed and kept in memory only.</p></details>`;
  const num = (v) => Number(v || 0).toLocaleString("en-US");
  const tok = (v) => { v = Number(v || 0); return v >= 1e6 ? (v / 1e6).toFixed(2).replace(/\.?0+$/, "") + "M" : v >= 1e3 ? Math.round(v / 1e3) + "k" : String(v); };
  const ms = (v) => v == null ? "—" : v < 1 ? v.toFixed(2) + " ms" : v < 1000 ? v.toFixed(v < 10 ? 1 : 0) + " ms" : (v / 1000).toFixed(1) + " s";
  const ago = (t) => { if (!t) return "—"; const s = (Date.now() - t) / 1000; if (s < 45) return "Just now"; if (s < 3600) return Math.round(s / 60) + " min ago"; if (s < 86400) return Math.round(s / 3600) + " h ago"; return Math.round(s / 86400) + " d ago"; };
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : (many || one + "s")}`;
  const WORDS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];
  const word = (n) => WORDS[n] || num(n);
  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
  const icon = (name, cls = "") => `<svg class="ic ${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
  const pill = (cls, text) => `<span class="pill ${cls}">${esc(text)}</span>`;
  const status = (cls, text) => `<span class="status ${cls}">${esc(text)}</span>`;
  const initials = (name) => { const w = String(name || "?").split(/[\s_-]+/).filter(Boolean); return ((w[0] || "?")[0] + (w.length > 1 ? w[1][0] : (w[0] || "").slice(1, 2))).toUpperCase(); };
  const avatar = (name, i = 0) => `<span class="avatar c${i % 4}" aria-hidden="true">${esc(initials(name))}</span>`;
  const dayLabel = (d) => new Date(d + "T00:00:00").toLocaleDateString("en-AU", { day: "numeric", month: "short" });
  const LIGHT = { red: ["red", "Needs you"], yellow: ["orange", "Keep an eye"], green: ["green", "Healthy"] };
  const PROVIDERS = { anthropic: "Claude", openai: "OpenAI", gemini: "Gemini", deepseek: "DeepSeek", ollama: "Ollama", "demo-anthropic": "Demo" };
  const TOOLS = { preset: "Not connected yet", "claude-code": "Claude Code", claude_code: "Claude Code", anthropic: "Anthropic SDK", openai: "OpenAI SDK", langgraph: "LangGraph", crewai: "CrewAI", autogen: "AutoGen", gemini: "Gemini", deepseek: "DeepSeek", ollama: "Ollama", api: "API", demo: "Demo", openclaw: "OpenClaw", codex: "Codex CLI", aider: "Aider", "ollama-client": "Ollama client", "openai-sdk": "OpenAI SDK", "anthropic-sdk": "Anthropic SDK", "gemini-sdk": "Gemini SDK" };
  const view = window.HD.view;
  const root = $("#page");
  const state = { ov: null };

  async function api(path, opts = {}, again = true) {
    const init = { method: opts.method || (opts.body !== undefined ? "POST" : "GET"), headers: { "content-type": "application/json", "x-haltdog-token": window.HD.token || "" } };
    if (opts.body !== undefined) init.body = JSON.stringify(opts.body);
    const r = await fetch("/api/v1" + path, init);
    const ct = r.headers.get("content-type") || "";
    const data = ct.includes("json") ? await r.json() : await r.text();
    if (r.status === 401 && data && data.code === "unlock_needed") {
      // D4B1-P0-01: this browser may look; a change needs it unlocked once (haltdog open, or the key)
      if (again && await unlockBox()) return api(path, opts, false);
      throw new Error("Not changed: this browser is view only.");
    }
    if (r.status === 401 && !window.HD.token) throw new Error("Reload this page to make changes.");
    if (!r.ok) throw new Error((data && data.detail) || r.statusText);
    return data;
  }
  function unlockBox() {
    return new Promise((resolve) => {
      const d = document.createElement("dialog");
      d.className = "confirm";
      d.setAttribute("aria-labelledby", "unl-t");
      d.innerHTML = `<form class="box" method="dialog" novalidate><button class="icon-btn x" type="button" data-close aria-label="Close">${icon("x")}</button>
        <h2 id="unl-t">Unlock changes in this browser</h2>
        <p>Anything on this computer can open this page, so the dashboard starts view only. Run <code>haltdog open</code> in a terminal here (it opens an unlocked page), or paste the key from the <code>api-token</code> file in Haltdog's data folder. It stays unlocked for 30 days.</p>
        <label class="field"><span>Key</span><input name="key" type="password" autocomplete="off" spellcheck="false"></label>
        <div class="row"><button class="btn" type="button" data-close>Cancel</button><button class="btn primary" type="submit">Unlock</button></div></form>`;
      document.body.appendChild(d);
      let ok = false;
      d.addEventListener("click", (e) => { if (e.target.closest("[data-close]") || e.target === d) d.close(); });
      d.addEventListener("close", () => { d.remove(); resolve(ok); });
      $("form", d).addEventListener("submit", async (e) => {
        e.preventDefault();
        const key = $("input", d).value.trim();
        if (!key) return;
        const r = await fetch("/api/v1/session/unlock", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ key }) });
        if (r.ok) { ok = true; d.close(); toast("Unlocked: this browser can make changes for 30 days."); }
        else toast("That is not the key.");
      });
      d.showModal();
      $("input", d).focus();
    });
  }

  // ------------------------------------------------------------------ toast, dialogs, sheet
  function toast(text) {
    const t = document.createElement("div");
    t.className = "toast"; t.textContent = text;
    $("#toasts").appendChild(t);
    setTimeout(() => t.remove(), 2800);
  }
  // An action that fails says why (a refused value, a lost connection) instead of doing nothing.
  window.addEventListener("unhandledrejection", (e) => {
    const msg = (e.reason && e.reason.message) || String(e.reason || "");
    if (msg) toast(/failed to fetch|networkerror|load failed/i.test(msg) ? "Haltdog is not reachable. Is it still running?" : msg);
  });
  function confirmBox({ title, body, ok, danger = true, list = null }) {
    return new Promise((resolve) => {
      const d = document.createElement("dialog");
      d.className = "confirm";
      d.setAttribute("aria-labelledby", "dlg-t");
      d.innerHTML = `<div class="box"><button class="icon-btn x" type="button" data-v="0" aria-label="Close">${icon("x")}</button>
        <h2 id="dlg-t">${esc(title)}</h2><p>${esc(body)}</p>${list && list.length ? `<ul class="confirm-list">${list.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
        <div class="row"><button class="btn" type="button" data-v="0">Cancel</button>${ok ? `<button class="btn ${danger ? "danger" : "primary"}" type="button" data-v="1">${esc(ok)}</button>` : ""}</div></div>`;
      document.body.appendChild(d);
      let val = false;
      d.addEventListener("click", (e) => { const b = e.target.closest("[data-v]"); if (b) { val = b.dataset.v === "1"; d.close(); } else if (e.target === d) d.close(); });
      d.addEventListener("close", () => { d.remove(); resolve(val); });
      d.showModal();
      $$("[data-v='0']", d)[1].focus();
    });
  }
  function infoBox(title, body, extraHtml = "") {
    const d = document.createElement("dialog");
    d.className = "confirm";
    d.innerHTML = `<div class="box"><button class="icon-btn x" type="button" data-close aria-label="Close">${icon("x")}</button><h2>${esc(title)}</h2><p>${esc(body)}</p>
      <div class="row">${extraHtml}<button class="btn primary" type="button" data-close>Done</button></div></div>`;
    document.body.appendChild(d);
    d.addEventListener("click", (e) => { if (e.target.closest("[data-close]") || e.target === d) d.close(); });
    d.addEventListener("close", () => d.remove());
    d.showModal();
    $(".btn.primary", d).focus();
  }
  function sheet(title, bodyHtml, onSave) {
    const d = document.createElement("dialog");
    d.className = "sheet";
    d.setAttribute("aria-labelledby", "sheet-t");
    d.innerHTML = `<form class="box" method="dialog" novalidate><button class="icon-btn x" type="button" data-close aria-label="Close">${icon("x")}</button>
      <h2 id="sheet-t">${esc(title)}</h2>${bodyHtml}<div class="foot"><button class="btn" type="button" data-close>Cancel</button><button class="btn primary" type="submit">Save</button></div></form>`;
    document.body.appendChild(d);
    d.addEventListener("click", (e) => { if (e.target.closest("[data-close]") || e.target === d) d.close(); });
    d.addEventListener("close", () => d.remove());
    $("form", d).addEventListener("submit", async (e) => {
      e.preventDefault();
      try { await onSave($("form", d)); d.close(); } catch (err) { toast(err.message); }
    });
    d.showModal();
    const first = $("select, input", d); if (first) first.focus();
  }
  function fmtBytes(n) {
    const u = ["bytes", "KB", "MB", "GB", "TB"]; let i = 0; n = +n || 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${i ? n.toFixed(n < 10 ? 1 : 0) : n} ${u[i]}`;
  }
  async function copy(text, label = "Copied") {
    try { await navigator.clipboard.writeText(text); return true; } catch (_) {
      // without HTTPS (another computer on the network) there is no clipboard API. An open dialog makes the rest of the
      // page inert, so the text to copy goes inside it.
      const ta = document.createElement("textarea"), box = $$("dialog[open]").pop() || document.body, was = document.activeElement;
      ta.value = text; ta.style.cssText = "position:fixed;top:0;left:0;opacity:0"; box.appendChild(ta); ta.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch (__) { /* refused */ }
      ta.remove(); if (was && was.focus) was.focus();
      if (!ok) toast("Copy failed. Select the text and copy it by hand.");
      return ok;
    }
  }
  document.addEventListener("click", async (e) => {
    const c = e.target.closest("[data-copy]"); if (!c) return;
    if (await copy(c.dataset.copy)) {
      if (c.classList.contains("copy")) { const old = c.textContent; c.textContent = "Copied"; setTimeout(() => { c.textContent = old; }, 2000); }
      else toast(c.dataset.copied || "Copied");
    }
  });
  // expanders: any [data-expand=id] toggles the element with that id
  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-expand]"); if (!b) return;
    const el = document.getElementById(b.dataset.expand); if (!el) return;
    el.hidden = !el.hidden; b.setAttribute("aria-expanded", String(!el.hidden));
  });
  const codeBlock = (title, text, id = "") => `<div class="code"${id ? ` id="${id}"` : ""}><div class="code-head"><span class="grow">${esc(title)}</span><button class="copy" type="button" data-copy="${esc(text)}">Copy</button></div><pre>${esc(text)}</pre></div>`;
  const pageHead = (title, sub, right = "") => `<div class="page-head"><div class="t"><h1>${esc(title)}</h1>${sub ? `<p>${esc(sub)}</p>` : ""}</div>${right}</div>`;
  function spark(values, color, step = false) {
    const w = 90, h = 40, p = 4;
    const v = values.length ? values.map((x) => +x || 0) : [0, 0];
    const max = Math.max(...v), min = Math.min(...v), span = max - min || 1;
    const pts = v.map((x, i) => [p + (w - 2 * p) * i / Math.max(1, v.length - 1), max === min ? h - p : h - p - (h - 2 * p) * (x - min) / span]);
    let d = `M${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
    for (let i = 1; i < pts.length; i++) d += step ? ` H${pts[i][0].toFixed(1)} V${pts[i][1].toFixed(1)}` : ` L${pts[i][0].toFixed(1)} ${pts[i][1].toFixed(1)}`;
    return `<svg class="spark" viewBox="0 0 ${w} ${h}" aria-hidden="true"><path d="${d}" stroke="${color}"/></svg>`;
  }
  const accItem = (id, title, sub, body, open = false, lead = "") => `<details id="${id}"${open ? " open" : ""}><summary>${lead}<span class="t"><b>${esc(title)}</b>${sub ? `<small>${esc(sub)}</small>` : ""}</span>${icon("chevron", "chev")}</summary><div class="acc-body">${body}</div></details>`;
  const sessionPill = (s) => s.paused || s.status === "paused" ? pill("red", "Stopped") : s.status === "active" ? pill("green", "Running") : pill("", "Completed");

  // ------------------------------------------------------------------ theme + sidebar
  const themeBtn = $("#theme-btn");
  function paintThemeBtn() { $("use", themeBtn).setAttribute("href", document.documentElement.dataset.theme === "dark" ? "#i-sun" : "#i-moon"); }
  function setTheme(pref) {
    try { localStorage.setItem("hd-theme", pref); } catch (_) { }
    const t = pref === "light" || pref === "dark" ? pref : (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.documentElement.dataset.theme = t; paintThemeBtn();
  }
  const themePref = () => { try { return localStorage.getItem("hd-theme") || "system"; } catch (_) { return "system"; } };
  themeBtn.addEventListener("click", () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => { if (themePref() === "system") setTheme("system"); });
  paintThemeBtn();

  // The language is a setting, like the currency: every browser that opens this dashboard gets it, "auto" as it asks
  const LANGS = [["auto", "Automatic"], ["en", "English"], ["zh-Hant", "\u7e41\u9ad4\u4e2d\u6587"], ["zh-Hans", "\u7b80\u4f53\u4e2d\u6587"]];
  const langBtn = $("#lang-btn");
  if (langBtn) langBtn.addEventListener("click", async () => { await api("/settings", { method: "PUT", body: { language: langBtn.dataset.lang } }); location.reload(); });

  const sideBtn = $("#side-btn");
  function setSide(mode) {
    document.documentElement.dataset.side = mode;
    sideBtn.setAttribute("aria-expanded", String(mode === "full"));
    $$(".side-scrim").forEach((s) => s.remove());
    if (mode === "full" && innerWidth <= 1250) {
      const s = document.createElement("div"); s.className = "side-scrim"; s.onclick = () => setSide("rail"); document.body.appendChild(s);
      if (innerWidth > 760) s.style.background = "transparent";
    }
    if (innerWidth > 1250) { try { localStorage.setItem("hd-side", mode); } catch (_) { } }
  }
  sideBtn.addEventListener("click", () => setSide(document.documentElement.dataset.side === "full" ? "rail" : "full"));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && document.documentElement.dataset.side === "full" && innerWidth <= 1250) setSide("rail"); });
  sideBtn.setAttribute("aria-expanded", String(document.documentElement.dataset.side === "full"));

  // ------------------------------------------------------------------ top bar: mode, panic, banners
  async function setMode(mode) {
    if (mode === "shadow") {
      const ok = await confirmBox({ title: "Switch to Watch only?", body: "Global rules will record problems without stopping requests. Agent and rule overrides still apply.", ok: "Watch only" });
      if (!ok) return false;
    }
    if (mode === "enforce") {
      // R2-05: what Protect would have stopped in the last 7 days, before it starts stopping anything
      const p = await api("/protect-preview?days=7").catch(() => null);
      if (p && (p.would_stop || p.stays_watch_only)) {
        const list = p.by_rule.slice(0, 6).map((r) => `${r.name}: ${plural(r.count, "time")} (${r.agents.slice(0, 3).map((a) => a.agent).join(", ")}${r.agents.length > 3 ? ", …" : ""})`);
        const kept = p.stays_watch_only ? ` ${plural(p.stays_watch_only, "other record")} stay${p.stays_watch_only === 1 ? "s" : ""} Watch only, by an agent's or a rule's own setting.` : "";
        const body = p.would_stop
          ? `In the last 7 days Protect would have stopped ${p.from_hook === p.would_stop ? plural(p.would_stop, "command") : `${plural(p.would_stop, "call")}${p.from_hook ? ` (${num(p.from_hook)} of them commands)` : ""}`} from ${plural(p.by_agent.length, "agent")}.${kept} Check none of these was work you wanted before you switch.`
          : `Nothing in the last 7 days would have been stopped.${kept}`;
        const ok = await confirmBox({ title: "Turn on Protect?", body, list, ok: "Turn on Protect", danger: false });
        if (!ok) return false;
      }
    }
    await api("/mode", { body: { mode } });
    toast(mode === "enforce" ? "Protect is on. Runaway tasks will be stopped." : "Watch only is on. Problems are recorded, not stopped.");
    state.ov = null; await refreshTop(); render(true);
    return true;
  }
  async function panic(on) {
    if (on) {
      const ok = await confirmBox({ title: "Stop all agents?", body: "New model requests and commands of every connected agent will be refused until you resume.", ok: "Stop all agents" });
      if (!ok) return;
    }
    await api("/panic", { body: { on } });
    toast(on ? "All connected agents paused. New requests and commands are refused." : "All agents resumed.");
    state.ov = null; await refreshTop(); render(true);
  }
  async function refreshTop() {
    try {
      const [s, ov] = await Promise.all([api("/settings"), state.ov ? Promise.resolve(state.ov) : api("/overview")]);
      state.ov = ov; state.settings = s;
      if (s.currency !== cur.code || (s.currency === "AUD" && +s.aud_per_usd !== cur.rate)) { setCur(s); render(true); }
      $$("#mode-seg button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.mode === s.mode)));
      const p = $("#panic-btn");
      p.textContent = ov.global_pause ? "Resume all" : "Panic";
      p.className = ov.global_pause ? "btn primary" : "btn soft-red";
      p.dataset.on = ov.global_pause ? "1" : "";
      p.title = ov.global_pause ? "Resume every agent" : "Stop all agents now";
      let html = "";
      if (ov.global_pause) html = `<div class="banner red">${icon("info")}<span class="grow">All connected agents are paused. New requests and commands are refused.${(ov.pause_misses || []).length ? ` <b>Agents with their own model may still go on at: ${ov.pause_misses.map((n) => `<span translate="no">${esc(n)}</span>`).join(", ")}</b> · Stop them there, and update Haltdog on that computer.` : ""}</span><button class="btn primary" type="button" data-act="unpanic">Resume all agents</button></div>`;
      else if (s.mode === "shadow") html = `<div class="banner orange">${icon("info")}<span class="grow">Watch only. Global rules record problems without stopping tasks.</span><button class="btn" type="button" data-act="protect">Turn on Protect</button></div>`;
      $("#global-banner").innerHTML = html;
      const n = (ov.needs || []).filter((x) => x.paused).length;
      const b = $("#nav-badge"); if (b) { b.hidden = !n; b.textContent = n; }
    } catch (_) { /* first load race */ }
  }
  $("#mode-seg").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b && b.getAttribute("aria-pressed") !== "true") setMode(b.dataset.mode); });
  $("#panic-btn").addEventListener("click", () => panic(!$("#panic-btn").dataset.on));
  document.addEventListener("click", (e) => {
    const a = e.target.closest("[data-act]"); if (!a) return;
    if (a.dataset.act === "unpanic") panic(false);
    if (a.dataset.act === "panic") panic(true);
    if (a.dataset.act === "protect") setMode("enforce");
    if (a.dataset.act === "advanced") { // R3-01: the simple home, or everything; remembered on this browser
      if (homeAdvanced()) localStorage.removeItem("hd-home-advanced"); else localStorage.setItem("hd-home-advanced", "1");
      foldNav();
      render(true);
    }
  });

  // ------------------------------------------------------------------ calls on hold for a person (any page)
  let approvalTimer = null;
  async function showApprovals() {
    let data; try { data = await api("/approvals"); } catch (_) { return; }
    if (data.pending.length && document.fullscreenElement) document.exitFullscreen().catch(() => { }); // the office in full screen would hide the question
    let box = $("#approvals");
    if (!box) { box = document.createElement("div"); box.id = "approvals"; box.className = "approvals"; box.setAttribute("aria-live", "assertive"); document.body.appendChild(box); }
    box.innerHTML = data.pending.map((a) => `<div class="approval" role="alertdialog" aria-labelledby="ap-${esc(a.id)}">
        <div class="row" style="justify-content:space-between;align-items:baseline"><b id="ap-${esc(a.id)}">${esc(a.agent)} wants to run this</b><span class="muted mono" data-exp="${a.expires_ms}"></span></div>
        <p class="muted" style="margin:6px 0 8px;font-size:14px">${esc(a.summary)}${a.project ? ` · ${esc(a.project)}` : ""}</p>
        ${(a.calls && a.calls.length > 1) ? `<p style="margin:0 0 6px"><b>${a.calls.length} calls at once.</b> Read each one: Allow once runs them all.</p>` : ""}
        ${(a.calls && a.calls.length ? a.calls : [{ text: a.preview }]).map((c, i, all) => `${all.length > 1 ? `<div class="muted mono" style="font-size:12px;margin-top:6px">Call ${i + 1} of ${all.length}</div>` : ""}<pre class="approval-call">${esc(c.text)}</pre>`).join("")}
        ${a.complete === false ? `<p class="hint" style="margin:8px 0 0;color:var(--danger,#c0392b)">A call is too long to show in full, so it can only be denied.</p>` : ""}
        <p class="hint" style="margin:8px 0 12px">${a.wants ? esc(a.wants) + " " : ""}It is on hold. If nobody answers in time, it is not run.</p>
        <div class="row" style="gap:8px;justify-content:flex-end"><button class="btn" data-ap-deny="${esc(a.id)}">Deny</button>${a.complete === false || a.wants ? "" : `<button class="btn primary" data-ap-allow="${esc(a.id)}">${a.calls && a.calls.length > 1 ? `Allow all ${a.calls.length} once` : "Allow once"}</button>`}</div></div>`).join("");
    const answer = async (id, allow) => {
      try { await api(`/approvals/${encodeURIComponent(id)}`, { body: { allow } }); toast(allow ? "Allowed once." : "Denied. It was not run."); }
      catch (e) { toast(e.message); }
      showApprovals();
    };
    $$("[data-ap-allow]", box).forEach((b) => b.onclick = () => answer(b.dataset.apAllow, true));
    $$("[data-ap-deny]", box).forEach((b) => b.onclick = () => answer(b.dataset.apDeny, false));
    const tick = () => {
      let live = 0;
      $$("[data-exp]", box).forEach((el) => { const s = Math.max(0, Math.ceil((+el.dataset.exp - Date.now()) / 1000)); el.textContent = s + " s left"; if (s > 0) live++; else el.closest(".approval").remove(); });
      if (!live) { clearInterval(approvalTimer); approvalTimer = null; }
    };
    clearInterval(approvalTimer); tick();
    if ($$("[data-exp]", box).length) approvalTimer = setInterval(tick, 1000);
  }

  // ------------------------------------------------------------------ live events
  let pending = null;
  function connect() {
    const es = new EventSource("/api/v1/events");
    const live = $("#live"), txt = $("#live-text");
    es.onopen = () => { live.classList.remove("warn"); txt.textContent = "Live on this machine"; };
    es.onerror = () => { live.classList.add("warn"); txt.textContent = "Reconnecting…"; };
    es.onmessage = (m) => {
      let ev; try { ev = JSON.parse(m.data); } catch (_) { return; }
      if (ev.type === "demo") { if (view === "demo") demoEvent(ev); return; }
      if (ev.type === "activity") { if (view === "office") officeDoing(ev); return; }
      if (ev.type === "approval" || ev.type === "approval_done") { showApprovals(); return; }
      if (ev.type === "signal" && view !== "demo" && (ev.disposition === "paused" || ev.disposition === "blocked")) toast(`${ev.agent || "An agent"} ${ev.disposition === "paused" ? "stopped" : "blocked"}: ${ev.summary || ""}`);
      if (["overview", "office", "sessions", "session", "agents", "providers", "connect"].includes(view)) {
        clearTimeout(pending); pending = setTimeout(() => { state.ov = null; render(true); refreshTop(); }, 500);
      }
    };
  }

  // ------------------------------------------------------------------ shared task actions
  async function resumeTask(id, steps = 10, msg = "Resumed. Loop checks wait for 10 steps.") {
    await api(`/sessions/${encodeURIComponent(id)}/resume`, { body: { steps } }); toast(msg); state.ov = null; render(true); refreshTop();
  }
  async function pauseTask(id) { await api(`/sessions/${encodeURIComponent(id)}/pause`, { body: {} }); toast("Task paused."); state.ov = null; render(true); refreshTop(); }
  async function feedback(sig, value) { await api(`/signals/${encodeURIComponent(sig)}/feedback`, { body: { value } }); toast(value === "correct" ? "Marked as a right call. Thanks." : "Marked as a false alarm. Thanks."); render(true); }
  root.addEventListener("click", (e) => {
    const b = e.target.closest("[data-resume],[data-extend],[data-pause],[data-fb]"); if (!b) return;
    e.preventDefault();
    if (b.dataset.resume) resumeTask(b.dataset.resume);
    else if (b.dataset.extend) resumeTask(b.dataset.extend, 10, "10 more steps granted.");
    else if (b.dataset.pause) pauseTask(b.dataset.pause);
    else if (b.dataset.fb) feedback(b.dataset.sig, b.dataset.fb);
  });
  function sigTag(s) {
    if (s.disposition === "paused") return pill("red", "Stopped");
    if (s.disposition === "blocked") return pill("red", "Blocked");
    if (s.repeat) return pill("", "Repeated");
    if (s.disposition === "also") return pill("", "Also matched");
    if (s.disposition === "shadow") return pill("blue", "Would stop");
    if (s.disposition === "alerted") return pill("orange", "Alerted");
    if (s.disposition === "noted") return pill("blue", "Remembered");
    return pill("", s.suspected ? "Suspected" : "Logged");
  }
  function fbControls(s) {
    if (s.feedback) return s.feedback === "correct" ? pill("green", "Right call") : pill("orange", "False alarm");
    return `<button class="link-btn" type="button" data-fb="correct" data-sig="${esc(s.id)}">Right call</button><button class="btn sm" type="button" data-fb="incorrect" data-sig="${esc(s.id)}">False alarm</button>`;
  }
  // a key sent to a host of yours (your own API, server or Supabase project) is not a leak: say where to allow it
  const sigHint = (s) => s.rule_id === "X06" && /^Sends /.test(s.summary || "")
    ? `<p class="hint">If that host is yours, add it in <a href="/settings">Settings</a> under Hosts that may receive keys.</p>` : "";
  const sigRow = (s) => `<div class="sig"><div><div class="name">${esc(s.rule_name || s.rule_id)}</div><p class="why">${esc(s.rule_id)} · ${esc(s.summary)}</p>${s.evidence ? `<div class="ev mono">${esc(s.evidence)}</div>` : ""}${sigHint(s)}</div><div class="right">${sigTag(s)}${fbControls(s)}</div></div>`;

  // ------------------------------------------------------------------ pages
  const PAGES = {};
  // Add-on pages (Haltdog Pro): their script, loaded before this one, sets window.HD.addonPages[key].
  Object.entries(window.HD.addonPages || {}).forEach(([k, draw]) => {
    PAGES[k] = () => draw({ root, api, esc, pageHead, toast, sheet, status, pill, icon, money, ago, plural, render });
  });

  // ---------------- command center
  PAGES.overview = async () => {
    const ov = state.ov = await api("/overview");
    const t = ov.today, needs = ov.needs || [];
    const noTraffic = !t.requests && !needs.length && !(ov.agents || []).length;
    const waiting = needs.filter((n) => n.paused);
    let st, title, sub;
    if (ov.global_pause) { st = ["red", "Panic active"]; title = "All connected agents are paused."; sub = "New requests and commands are refused until you resume."; }
    else if (noTraffic) { st = ["blue", "Waiting for traffic"]; title = "Connect your first agent."; sub = "Agent tools take one click, your own apps one line."; }
    else if (ov.mode === "shadow") { st = ["orange", "Automatic stops off"]; title = "Watch only is on."; sub = "New problems will be recorded, not stopped."; }
    else if (waiting.length) {
      st = ["green", "Protection on"]; title = `${cap(word(waiting.length))} task${waiting.length === 1 ? " needs" : "s need"} you.`;
      const names = [...new Set(waiting.map((w) => w.agent || "An agent"))];
      sub = `${num(ov.running)} running. ${names.length > 2 ? names.slice(0, 2).join(", ") + " and others" : names.join(" and ")} ${waiting.length === 1 ? "is" : "are"} paused for review.`;
    } else { st = ["green", "Protection on"]; title = "All quiet."; sub = `${plural(ov.running, "task")} ${ov.running === 1 ? "is" : "are"} running. Nothing needs your attention.`; }
    const adv = homeAdvanced();
    const panicBtn = ov.global_pause ? `<button class="btn primary" type="button" data-act="unpanic">Resume all agents</button>`
      // nothing to stop yet: the first screen leads with connecting (Panic stays in the top bar)
      : noTraffic ? `<span id="first-connect"><a class="btn primary" href="/connect">Connect an agent</a></span><a class="btn" href="/demo">Try the demo</a>`
      : `<button class="btn danger" type="button" data-act="panic">Panic: stop all agents</button>`;
    let html = `<section class="hero" aria-label="Status"><div class="state">${status(st[0], st[1])}</div><h1>${esc(title)}</h1><p>${esc(sub)}</p>
      <div class="row hero-actions">${panicBtn}<button class="btn quiet" type="button" data-act="advanced" aria-pressed="${adv}">${adv ? "Simple view" : "Advanced"}</button></div></section>`;
    // An agent that no longer goes through us sends nothing, so this shows on the empty page too.
    for (const problem of [ov.config_problem, ov.storage_problem]) if (problem) html += `<div class="banner orange">${icon("info")}<span class="grow">${esc(problem)}</span></div>`;
    const broken = ov.selfcheck_problems || [];
    if (broken.length) html += `<div class="banner orange">${icon("info")}<span class="grow">Self-check: ${esc(broken.length > 2 ? broken.slice(0, 2).join(", ") + " and others" : broken.join(" and "))} ${broken.length === 1 ? "needs" : "need"} a look.</span><a class="btn primary sm" href="/settings#selfcheck">Open self-check</a></div>`;
    if (noTraffic) {
      html += `<div class="card"><div class="empty">${icon("plug", "ic-big")}<h2>No traffic yet</h2><p id="empty-hint">Point your agent at ${esc(window.HD.brand)}. The first request will show up here.</p>
        <div class="row"><a class="btn" href="/connect">Connect an app or another computer</a></div></div></div>`;
      html += `<div id="cov-slot"></div>` + (adv ? `<div id="conn-slot"></div>` : "");
      root.innerHTML = html; loadFirstConnect(); loadCoverage(); loadConnections(); return;
    }
    const series = ov.series || [];
    html += `<div class="card flush"><div class="stats">
      <div class="stat"><div class="t"><div class="label">Saved today</div><div class="value green">${money(t.saved_usd)}</div><div class="sub">Estimated · 30 min</div></div>${spark(series.map((d) => d.saved_usd), "var(--green)")}</div>
      <div class="stat"><div class="t"><div class="label">AI spend today</div><div class="value">${money(t.cost_usd)}</div><div class="sub">${plural(t.requests, "call")} · ${tok(t.tokens)} tokens</div></div>${spark(series.map((d) => d.cost_usd), "var(--blue)")}</div>
      <div class="stat"><div class="t"><div class="label">Stopped</div><div class="value">${num(t.stops)}</div><div class="sub">${plural(t.blocked, "request")} refused</div></div>${spark(series.map((d) => d.blocked), "var(--text-3)", true)}</div>
    </div></div>`;
    if (needs.length || adv) {
      html += `<div><div class="section-head"><h2>Needs you</h2><a href="/sessions">All tasks</a></div>`;
      html += needs.length ? `<div class="card flush">${needs.map(needItem).join("")}</div>`
        : `<div class="card flush"><div class="quiet-row">${icon("check-circle")}<span class="grow">No tasks waiting for review.</span><a href="/sessions">Review recent stops</a></div></div>`;
      html += `</div>`;
    }
    html += `<div id="cov-slot"></div>`;
    if (!ov.alerts_configured) html += `<div class="banner blue">${icon("bell")}<span class="grow">Get an alert on your phone when an agent stops.</span><a class="btn primary sm" href="/alerts">Set up alerts</a></div>`;
    const hint = ov.upgrade_hint;
    if (hint && !hintHidden(hint.reason)) html += hintBanner(hint);
    if (!adv) {  // R3-01: the simple home stops here; the rest is one click away and remembered
      html += `<p class="sub center"><button class="link-btn" type="button" data-act="advanced">Show provider health, trends, tips and every agent tool</button></p>`;
      root.innerHTML = html;
      wireHint();
      loadCoverage();
      return;
    }
    const L = ov.lights || {};
    html += `<div class="grid g2">
      <div class="card"><div class="card-head"><h2>Last 24 hours</h2><a href="/sessions">View tasks</a></div>
        <div class="lights">${status("red", `${num(L.red || 0)} needs review`)}${status("orange", `${num(L.yellow || 0)} to watch`)}${status("green", `${num(L.green || 0)} healthy`)}</div>
        <button class="link-btn" type="button" data-expand="perf" aria-expanded="false" style="margin-top:8px">Performance ${icon("chevron")}</button></div>
      <div class="card"><div class="card-head"><h2>Last 7 days</h2>${pill("blue", "Spend")}${pill("green", "Saved · est.")}</div>${bars(series)}</div>
    </div>
    <div id="tips-slot"></div>
    <div id="conn-slot"></div>
    <div id="perf" class="stack" hidden>
      <div class="card"><div class="kpis" style="grid-template-columns:repeat(3,minmax(0,1fr))">
        <div class="kpi"><div class="label">Time to stop · median</div><div class="value">${ms(ov.kill_ms_median)}</div></div>
        <div class="kpi"><div class="label">Proxy overhead · average</div><div class="value">${ms(ov.proxy_overhead_ms)}</div></div>
        <div class="kpi"><div class="label">Fail-open bypass</div><div class="value">${ov.fail_open_count ? "Used " + num(ov.fail_open_count) + "×" : "Never needed"}</div></div></div></div>
      <div class="grid g2">
        <div class="card flush"><div class="card-head" style="padding:20px 22px 0;margin:0"><h3>Agents</h3><a href="/agents">Manage</a></div>${agentMini(ov.agents || [])}</div>
        <div class="card flush"><div class="card-head" style="padding:20px 22px 0;margin:0"><h3>Provider health</h3><a href="/providers">Details</a></div>${providerMini(ov.providers || [])}</div>
      </div></div>`;
    root.innerHTML = html;
    wireHint();
    loadTips();
    loadCoverage();
    loadConnections();
  };
  function homeAdvanced() { return localStorage.getItem("hd-home-advanced") === "1"; }
  // R3-01: Provider health, Report cards and API docs are folded away until Advanced is on (the page you are on stays)
  function foldNav() {
    const adv = homeAdvanced();
    $$('#side a[href="/providers"], #side a[href="/reports"], #side a[href="/policy"], #side a[href="/api/docs"]').forEach((a) => {
      a.hidden = !adv && a.getAttribute("aria-current") !== "page";
    });
  }
  foldNav();
  // ---------------- R3-01: the coverage map: through Haltdog, commands only, not protected
  async function loadCoverage() {
    const slot = $("#cov-slot");
    if (!slot) return;
    let c;
    try { c = await api("/coverage"); } catch (e) { return; }
    const cols = c.columns || {};
    const hint = $("#empty-hint"), through = (cols.through_proxy || []).map((i) => i.tool);
    // connected, but nothing yet: the session that was already open when it was connected still goes direct
    if (hint && through.length) {
      const names = andList(through);
      hint.textContent = through.length === 1
        ? `${names} goes through ${window.HD.brand}. Start a new ${names} session (one already open keeps going direct until you restart it); its first call shows up here.`
        : `${names} go through ${window.HD.brand}. Start a new session in one of them (one already open keeps going direct until you restart it); its first call shows up here.`;
      const h1 = $(".hero h1"), sub = $(".hero p");
      if (h1) h1.textContent = "Waiting for the first call.";
      if (sub) sub.textContent = `${plural(through.length, "agent tool")} connected. Nothing has gone through yet.`;
    }
    if (!["through_proxy", "commands_only", "not_protected"].some((k) => (cols[k] || []).length)) { slot.innerHTML = ""; return; }
    const col = (key, title, color, blurb, empty) => {
      const items = cols[key] || [];
      const rows = items.length ? items.map((i) => `<li><b>${esc(i.tool)}</b><span class="sub">${esc(i.what)}</span>${i.fix && i.action !== "connect" ? `<span class="fix">${withCode(i.fix)}</span>` : ""}${i.action === "connect" ? ` <button class="link-btn" type="button" data-connect-tool="${esc(i.tool)}">Connect</button>` : i.action === "reconnect" ? ` <a class="link-btn" href="/settings#selfcheck">Connect again</a>` : ""}</li>`).join("")
        : `<li class="sub">${esc(empty)}</li>`;
      return `<div class="cov-col"><div class="cov-head">${status(color, title)}</div><p class="sub">${esc(blurb)}</p><ul class="cov-list">${rows}</ul></div>`;
    };
    slot.innerHTML = `<div class="card"><div class="card-head"><h2>What ${esc(window.HD.brand)} covers</h2><a href="/connect">Connect an agent</a></div>
      <div class="grid g3 cov">
        ${col("through_proxy", "Through " + window.HD.brand, "green", "Model calls: budgets, loops, your stop and dangerous commands.", "Nothing yet. Connect an agent or point an app's base URL here.")}
        ${col("commands_only", "Commands only", "orange", "A hook checks commands, MCP calls and files read. No budgets for their chat.", "None.")}
        ${col("not_protected", "Not protected", "red", "What this computer's agents do that Haltdog cannot see.", "Nothing found. Every agent tool here is covered.")}
      </div></div>`;
    bindConnect(slot, loadCoverage);
  }
  // The agent tools here that aren't connected, all with one click
  async function connectTools(names, btn) {
    btn.disabled = true; btn.textContent = "Connecting…";
    const done = [], said = [];
    for (const tool of names) {
      try { const r = await api("/connections/connect", { method: "POST", body: { tool } }); done.push(r.tool); said.push(...(r.notes || [])); }
      catch (e) { said.push(String(e.message || e)); if (/view only|Reload this page/.test(said[said.length - 1])) break; }
    }
    if (done.length) said.unshift(`${andList(done)} now ${done.length === 1 ? "goes" : "go"} through ${window.HD.brand}. Start a new session of ${done.length === 1 ? "it" : "each"} to use it.`);
    toast(said.join(" "));
    render(true);
  }
  async function loadFirstConnect() {
    let c;
    try { c = await api("/connections"); } catch (e) { return; }
    const slot = $("#first-connect"), names = (c.tools || []).filter((t) => t.status === "not_connected").map((t) => t.tool);
    if (!slot || !c.this_computer) return;
    if (!names.length) { if ((c.tools || []).some((t) => t.status === "connected")) slot.remove(); return; }
    slot.innerHTML = `<button class="btn primary" type="button">Connect ${esc(names.length > 2 ? `${names.length} agent tools` : andList(names))}</button>`;
    $("button", slot).onclick = (e) => connectTools(names, e.currentTarget);
    const sub = $(".hero p");
    if (sub && !(c.tools || []).some((t) => t.status === "connected")) sub.textContent = `${window.HD.brand} found ${andList(names)} here. Your settings are copied first, so you can undo it.`;
  }
  // Connect an agent tool here from the dashboard (its settings file changes; `haltdog setup --undo` puts it back)
  function bindConnect(slot, reload) {
    slot.querySelectorAll("[data-connect-tool]").forEach((b) => b.addEventListener("click", async () => {
      b.disabled = true; b.textContent = "Connecting…";
      try {
        const r = await api("/connections/connect", { method: "POST", body: { tool: b.dataset.connectTool } });
        toast(`${r.tool} now goes through ${window.HD.brand}. Start a new session of it to use it.${(r.notes || []).length ? " " + r.notes.join(" ") : ""}`);
      } catch (e) { toast(String(e.message || e)); }
      reload();
    }));
  }
  // Tools setup has no code for (adapt.py): how Haltdog connected them by itself, and the AI model that may help
  async function loadHelped() {
    const slot = $("#helped-slot");
    if (!slot) return;
    let h, s;
    try { [h, s] = await Promise.all([api("/ai-help"), api("/settings")]); } catch (e) { return; }
    if (!h.this_computer) { slot.innerHTML = ""; return; }
    const label = { works: ["green", "Connected"], waiting: ["blue", "Waiting for its first call"], failed: ["orange", "Its first calls failed, so its settings are as they were"], nothing: ["grey", "Not connected"], out: ["grey", "Taken out"], "": ["grey", "Not tried yet"] };
    const by = { "what worked here before": "What worked here before", "a recipe that comes with Haltdog": "A recipe that comes with Haltdog", "the address in its settings": "The address in its settings", "an AI model": "An AI model found the place" };
    const on = (t) => t.state === "works" || t.state === "waiting";
    const how = (t) => on(t) ? `<span>${esc(by[t.by] || "")}</span>${t.model ? ` · <span translate="no">${esc(t.model)}</span>` : ""}` : t.commands ? `<span>Its commands are checked. With an API key instead of a sign-in, its model calls can go through Haltdog too.</span>` : `<span>By hand: set its Base URL to the address below.</span>`;
    const act = (t) => on(t) ? `<button class="link-btn" type="button" data-help-do="undo" data-tool="${esc(t.tool)}">Take out</button>` : `<button class="btn sm" type="button" data-help-do="connect" data-tool="${esc(t.tool)}"${h.busy ? " disabled" : ""}>${h.busy ? "Working…" : "Try now"}</button>`;
    const row = (t) => `<div class="quiet-row"><span class="grow"><b translate="no">${esc(t.tool)}</b> ${status(...(t.commands && !on(t) ? ["blue", "Commands only"] : label[t.state]))}<br><span class="sub">${how(t)}</span></span>${act(t)}</div>`;
    const cloud = h.mode === "cloud" ? `<form id="help-cloud" class="grid g2" style="padding:0 22px 16px"><div><label class="f" for="hc-key">Its API key</label><input id="hc-key" type="password" name="ai_help_secret" value="${esc(s.ai_help_secret)}" autocomplete="off"></div><div><label class="f" for="hc-url">Address, if it isn't Anthropic's</label><input id="hc-url" name="ai_help_url" value="${esc(s.ai_help_url)}" placeholder="https://api.example.com/v1"></div><div><label class="f" for="hc-model">Model</label><input id="hc-model" name="ai_help_model" value="${esc(s.ai_help_model)}" placeholder="claude-haiku-5-5"></div><div style="align-self:end"><button class="btn primary" type="submit">Save</button></div></form>` : "";
    const sees = h.mode === "off" ? "Off: only known addresses and recipes are used."
      : h.model ? `<span>It sees the names in a settings file, never a value or a key, and only says which address is a model's. Used now:</span> <span translate="no">${esc(h.model)}</span>`
      : h.mode === "cloud" ? "It sees the names in a settings file, never a value or a key, and only says which address is a model's. It needs a key."
      : "No model runs on this computer now (Ollama or LM Studio). Known addresses and recipes work without one.";
    const modes = [["local", "Only on this computer"], ["cloud", "A cloud model"], ["off", "Off"]].map(([v, t]) => `<option value="${v}"${h.mode === v ? " selected" : ""}>${t}</option>`).join("");
    slot.innerHTML = `<div class="card flush"><div class="card-head" style="padding:20px 22px 0;margin:0"><h2>Other AI tools here</h2></div>
      ${h.tools.map(row).join("") || `<div class="quiet-row"><span class="grow muted">No other AI tool that takes an address was found.</span></div>`}
      <div class="field-row" style="margin:0 22px;flex-wrap:wrap"><div class="t" style="flex:1 1 220px"><b>An AI model may help find the place</b><small>${sees}</small></div><select id="help-mode" aria-label="An AI model may help find the place" style="width:auto">${modes}</select></div>${cloud}</div>`;
    const save = async (body) => { try { await api("/settings", { method: "PUT", body }); toast("Saved."); } catch (e) { toast(String(e.message || e)); } loadHelped(); };
    $("#help-mode").onchange = (e) => save({ ai_help: e.target.value });
    if ($("#help-cloud")) $("#help-cloud").onsubmit = (e) => { e.preventDefault(); save(Object.fromEntries(new FormData(e.target))); };
    $$("[data-help-do]", slot).forEach((b) => b.onclick = async () => {
      b.disabled = true;
      try { await api(`/ai-help/${encodeURIComponent(b.dataset.tool)}/${b.dataset.helpDo}`, { method: "POST", body: {} }); toast(b.dataset.helpDo === "undo" ? "Its settings are as they were." : "Haltdog looks for the place now. This can take a few minutes."); } catch (e) { toast(String(e.message || e)); }
      loadHelped();
    });
  }
  // ---------------- R1-04: the agent tools on this computer, and a test signal for each that costs nothing
  async function loadConnections(onConnectPage) {
    const slot = $("#conn-slot");
    if (!slot) return;
    let c;
    try { c = await api("/connections"); } catch (e) { return; }
    if (!c.this_computer || !(c.tools || []).length) { slot.innerHTML = ""; return; }
    const label = { connected: ["green", "Connected"], problem: ["orange", "Needs a look"], not_connected: ["blue", "Not connected"] };
    slot.innerHTML = `<div class="card flush"><div class="card-head" style="padding:20px 22px 0;margin:0"><h2>Agent tools on this computer</h2>${onConnectPage ? "" : `<a href="/connect">Connect another</a>`}</div>
      ${c.tools.map((t) => {
        const [col, txt] = label[t.status] || ["blue", t.status];
        const last = t.last_test;
        const said = last ? `${last.ok ? "Test signal passed" : "Test signal failed"} ${ago(last.at * 1000).toLowerCase()}` : t.detail;
        const act = t.can_test ? `<button class="btn sm" type="button" data-test-tool="${esc(t.tool)}">Send test signal</button>` : t.status === "not_connected" ? `<button class="btn sm primary" type="button" data-connect-tool="${esc(t.tool)}">Connect</button>` : `<a class="btn sm" href="/connect">Connect</a>`;
        const calls = t.status === "connected" && t.model_calls !== undefined ? `<div class="field-row" style="margin:0 22px"><div class="t"><b>Model calls too</b><small>Budgets, loop stops and your stop need them. Turn this off to use Remote Control in every ${esc(t.tool)} session: its commands are still checked.</small></div><label class="switch"><input type="checkbox" role="switch" data-model-calls="${esc(t.tool)}" aria-label="Model calls too"${t.model_calls ? " checked" : ""}><span class="track"></span></label></div>` : "";
        return `<div class="quiet-row"><span class="grow"><b>${esc(t.tool)}</b> ${status(col, txt)}<br><span class="sub">${esc(said)}</span></span>${act}</div>${calls}`;
      }).join("")}
      ${onConnectPage ? `<div class="field-row" style="margin:0 22px"><div class="t"><b>Connect new agent tools by itself</b><small>An agent tool you install later is found within 10 minutes and connected without asking. One you take out again stays out.</small></div><label class="switch"><input type="checkbox" role="switch" id="auto-connect" aria-label="Connect new agent tools by itself"${c.auto_connect ? " checked" : ""}><span class="track"></span></label></div>` : ""}
      <p class="sub" style="padding:0 22px 16px">${c.tools.some((t) => t.can_test) ? "A test signal never reaches your AI provider and costs nothing. " : ""}Connect changes that tool's settings file (a copy is kept; <code>haltdog setup --undo</code> puts it back).</p></div>`;
    bindConnect(slot, () => loadConnections(onConnectPage));
    const auto = $("#auto-connect");
    if (auto) auto.addEventListener("change", async () => {
      auto.disabled = true;
      try { await api("/settings", { method: "PUT", body: { auto_connect: auto.checked } }); toast(auto.checked ? "New agent tools are connected by themselves." : "New agent tools wait for you to connect them."); }
      catch (e) { toast(String(e.message || e)); }
      loadConnections(onConnectPage);
    });
    slot.querySelectorAll("[data-model-calls]").forEach((b) => b.addEventListener("change", async () => {
      const tool = b.dataset.modelCalls, on = b.checked;
      b.disabled = true;
      try {
        await api("/connections/connect", { method: "POST", body: { tool, model_calls: on } });
        toast(on ? `From the next session you start, ${tool}'s model calls go through ${window.HD.brand} too.`
          : `From the next session you start, ${tool}'s model calls go direct and Remote Control works. Its commands are still checked.`);
      } catch (e) { toast(String(e.message || e)); }
      loadConnections(onConnectPage);
    }));
    slot.querySelectorAll("[data-test-tool]").forEach((b) => b.addEventListener("click", async () => {
      b.disabled = true; b.textContent = "Testing…";
      try {
        const r = await api("/connections/test", { method: "POST", body: { tool: b.dataset.testTool } });
        const bad = (r.checks || []).find((x) => !x.ok);
        toast(`${r.tool}: ${r.ok ? (r.checks || []).map((x) => x.detail).join(" ") : (bad || r).detail}`);
      } catch (e) { toast(String(e.message || e)); }
      loadConnections(onConnectPage);
    }));
  }
  // ---------------- savings tips (read-only): money Haltdog stopped vs lasting cuts the owner can make
  let tipsCache = null;
  async function loadTips() {
    const slot = $("#tips-slot");
    if (!slot) return;
    if (!tipsCache || Date.now() - tipsCache.at > 300000) {
      try { tipsCache = { at: Date.now(), data: await api("/tips?days=7") }; } catch { return; }
    }
    const d = tipsCache.data;
    if (!d.calls || !$("#tips-slot")) return;
    const rows = d.tips.length ? d.tips.map((t) => `<div class="tip"><div class="grow"><b>${esc(t.title)}</b><p>${esc(t.detail)}</p></div><div class="save">${money(t.saving_usd)}<small>a week</small></div></div>`).join("")
      : `<div class="quiet-row" style="padding:14px 0 0">${icon("check-circle")}<span class="grow">No savings found. Your agents already use caching and fitting models.</span></div>`;
    $("#tips-slot").innerHTML = `<div class="card"><div class="card-head"><h2>Spend less</h2><span class="hint" style="margin:0">Last ${d.days} days · estimates</span></div>
      <div class="kpis" style="grid-template-columns:repeat(2,minmax(0,1fr))">
        <div class="kpi"><div class="label">Stopped by ${esc(window.HD.brand)}</div><div class="value green">${money(d.stopped_usd)}</div><div class="sub">Runaway spend cut off</div></div>
        <div class="kpi"><div class="label">You could still save</div><div class="value">${money(d.could_save_usd)}</div><div class="sub">With the changes below</div></div></div>
      <div class="tips">${rows}</div></div>`;
  }
  function needItem(n, i) {
    const lead = n.lead || {};
    const tag = n.paused ? pill("red", "Stopped") : n.stopped ? pill("", "Resumed") : n.light === "red" ? pill("red", "Needs you") : pill("orange", "Keep an eye");
    const cnt = n.signals.length;
    const act = n.paused ? `<button class="btn primary" type="button" data-resume="${esc(n.session_id)}">Resume</button>`
      : (n.stopped || n.status !== "active") ? "" : `<button class="btn" type="button" data-pause="${esc(n.session_id)}">Pause</button>`;
    const id = "need-" + i;
    return `<div class="need">${avatar(n.agent, 0)}
      <div><div class="who"><b translate="no">${esc(n.agent || "Agent")}</b>${tag}<span class="meta">${ago(n.last_ms)} · ${money(n.cost_usd)} spent</span></div>
        <p class="why">${esc(lead.summary || "")}</p></div>
      <div class="act">${act}</div>
      <div class="more"><button class="link-btn" type="button" data-expand="${id}" aria-expanded="false">${cnt > 1 ? `${cnt} alerts for one task` : "Details"} ${icon("chevron")}</button></div>
      <div class="detail" id="${id}" hidden>
        <div class="row" style="margin:4px 0 6px"><a class="btn sm" href="/sessions/${encodeURIComponent(n.session_id)}">Open task</a>${n.paused ? `<button class="btn sm" type="button" data-extend="${esc(n.session_id)}">+10 steps</button>` : ""}</div>
        <div class="sig-list">${n.signals.map(sigRow).join("")}</div></div></div>`;
  }
  function agentMini(list) {
    if (!list.length) return `<div class="quiet-row muted">No agents yet.</div>`;
    return `<table><tbody>${list.slice(0, 8).map((a) => `<tr><td><div class="t1" translate="no">${esc(a.name)}</div><div class="t2">${money(a.cost_usd)} · ${plural(a.sessions, "task")}</div></td><td class="num">${a.paused ? pill("red", "Paused") : a.light === "red" ? pill("red", "Stopped") : pill("green", "Running")}</td></tr>`).join("")}</tbody></table>`;
  }
  function providerMini(list) {
    if (!list.length) return `<div class="quiet-row muted">No provider traffic in the last 15 minutes.</div>`;
    return `<table><tbody>${list.slice(0, 6).map((p) => `<tr><td><div class="t1">${esc(PROVIDERS[p.provider] || p.provider)}</div><div class="t2">${esc(p.model)} · ${ms(p.ttft_p50_ms)} · ${(p.rate_limited_pct + p.server_error_pct).toFixed(0)}% errors${p.paused_s ? ` · held ${Math.ceil(p.paused_s)} s` : ""}</div></td><td class="num">${healthPill(p.light)}</td></tr>`).join("")}</tbody></table>`;
  }
  const healthPill = (light) => light === "red" ? pill("red", "Degraded") : light === "yellow" ? pill("orange", "Slow") : pill("green", "Healthy");
  function bars(series) {
    const peak = Math.max(0.01, ...series.map((d) => Math.max(+d.cost_usd || 0, +d.saved_usd || 0)));
    return `<div class="bars" role="img" aria-label="Spend and estimated savings, last 7 days">${series.map((d) => `<div class="day" title="${esc(dayLabel(d.day))}: spend ${money(d.cost_usd)}, saved ${money(d.saved_usd)}"><div class="cols"><i style="height:${(100 * (+d.cost_usd || 0) / peak).toFixed(1)}%"></i><i class="saved" style="height:${(100 * (+d.saved_usd || 0) / peak).toFixed(1)}%"></i></div><small>${esc(dayLabel(d.day))}</small></div>`).join("")}</div>`;
  }

  // ---------------- tasks
  let sessFilter = "", sessQuery = "", sessRows = [];
  const FILTERS = [["", "All"], ["red", "Needs you"], ["yellow", "Keep an eye"], ["green", "Healthy"], ["paused", "Paused"]];
  PAGES.sessions = async () => {
    sessRows = await api("/sessions?limit=300");
    const n = sessRows.filter((s) => s.light === "red" || s.paused).length;
    const title = n ? `${cap(word(n))} task${n === 1 ? " needs" : "s need"} review.` : sessRows.length ? "No tasks need review." : "No tasks yet.";
    root.innerHTML = pageHead(title, "Search by task, agent, ID or model.", `<a class="btn" href="/api/v1/export" download>Export masked JSON</a>`) +
      `<div class="row between" style="margin-bottom:18px;gap:14px"><input type="search" id="task-q" placeholder="Search tasks" aria-label="Search tasks" value="${esc(sessQuery)}" style="max-width:420px;flex:1 1 260px">
       <div class="seg" role="group" aria-label="Filter tasks">${FILTERS.map(([k, l]) => `<button type="button" data-filter="${k}" aria-pressed="${sessFilter === k}">${l}</button>`).join("")}</div></div>
       <div class="card flush"><div class="table-wrap" id="task-table"></div></div>`;
    drawTasks();
    $("#task-q").addEventListener("input", (e) => { sessQuery = e.target.value; drawTasks(); });
    $$("[data-filter]").forEach((b) => b.onclick = () => { sessFilter = b.dataset.filter; $$("[data-filter]").forEach((x) => x.setAttribute("aria-pressed", String(x === b))); drawTasks(); });
  };
  function drawTasks() {
    const q = sessQuery.trim().toLowerCase();
    const rows = sessRows.filter((s) => (!sessFilter || (sessFilter === "paused" ? s.paused : s.light === sessFilter)) &&
      (!q || [s.title, s.agent, s.id, s.model].some((v) => String(v || "").toLowerCase().includes(q))));
    const el = $("#task-table");
    if (!rows.length) { el.innerHTML = `<div class="empty">${icon("tasks", "ic-big")}<h2>${sessRows.length ? "No tasks match" : "No tasks yet"}</h2><p>${sessRows.length ? "Try another search or filter." : "Tasks appear after your agent's first request."}</p></div>`; return; }
    el.innerHTML = `<table class="rows-76"><thead><tr><th>Task</th><th>Agent</th><th>Status</th><th class="num">Steps</th><th class="num">Tokens</th><th class="num">Spend</th><th class="num">Saved (est.)</th><th>Last activity</th></tr></thead><tbody>
      ${rows.map((s) => { const L = LIGHT[s.light] || LIGHT.green; const tokens = (s.input_tokens || 0) + (s.output_tokens || 0) + (s.cache_read_tokens || 0) + (s.cache_write_tokens || 0);
        return `<tr class="click${s.light === "red" ? " hot" : ""}" data-href="/sessions/${encodeURIComponent(s.id)}"><td><a class="t1" translate="no" href="/sessions/${encodeURIComponent(s.id)}" style="color:inherit">${esc(String(s.title || "").trim() || s.id)}</a><div class="t2 reveal mono">${esc(s.id)}${s.model ? " · " + esc(s.model) : ""}</div></td>
        <td><div translate="no">${esc(s.agent)}</div><div class="t2">${L[1]}</div></td><td>${sessionPill(s)}</td><td class="num">${num(s.steps)}</td><td class="num">${tok(tokens)}</td>
        <td class="num">${money(s.cost_usd)}${s.equiv_cost ? `<div class="t2">equiv.</div>` : ""}</td><td class="num">${s.saved_usd ? money(s.saved_usd) : "—"}</td><td>${ago(s.last_ms)}</td></tr>`; }).join("")}
      </tbody></table>`;
    $$("tr[data-href]", el).forEach((tr) => tr.addEventListener("click", (e) => { if (!e.target.closest("a")) location.href = tr.dataset.href; }));
  }

  // ---------------- task detail
  PAGES.session = async () => {
    const d = await api("/sessions/" + encodeURIComponent(window.HD.id));
    const s = d.session;
    const tokens = s.input_tokens + s.output_tokens + s.cache_read_tokens + s.cache_write_tokens;
    const stopSig = d.signals.find((g) => g.disposition === "paused" || g.disposition === "blocked");
    const leadSig = stopSig || d.signals.find((g) => g.severity === "critical") || d.signals[d.signals.length - 1];
    const stopAct = d.actions.find((a) => (a.kind === "pause" || a.kind === "block") && a.by === "rule");
    const manual = d.actions.find((a) => a.kind === "pause" && a.by !== "rule");
    const paused = s.paused || s.status === "paused";
    // calls refused before they were sent (a paused agent or project, a spent budget, a personal ID) are not signals
    const refused = d.actions.filter((a) => a.kind === "reject" && a.by === "gate");
    const firstSentence = (t) => { const i = (t || "").indexOf(". "); return i > 0 ? t.slice(0, i + 1) : (t || ""); };
    const happened = leadSig ? leadSig.summary : refused.length ? firstSentence(refused[0].reason) : "No problems found. This task looks healthy.";
    const refusedDid = refused.length ? `${window.HD.brand} refused ${plural(refused.length, "call")} before ${refused.length > 1 ? "they were" : "it was"} sent${refused.some((a) => a.rule_id === "X09") ? "; nothing reached the model, and the agent was told to remove or mask the number" : ""}.` : "";
    const did = stopAct ? `${window.HD.brand} ${stopAct.kind === "block" ? "blocked the request" : "stopped the next retry"} in ${ms(stopAct.latency_ms)}. ${paused ? "The task is paused." : "The task was resumed afterwards."}`
      : manual ? `The task was paused by ${manual.by === "dashboard" ? "you" : esc(manual.by)}.` : refusedDid ? refusedDid : d.signals.some((g) => g.disposition === "shadow") ? "Watch only: it recorded that it would have stopped this task." : "Nothing. It watched every call.";
    const can = paused ? "Check the last result before you resume. Loop checks wait for 10 steps." : s.status === "active" ? "Nothing needed. You can pause this task at any time." : "Nothing needed. The task has finished.";
    const sigByStep = {};
    d.signals.forEach((g) => { (sigByStep[g.step_id] = sigByStep[g.step_id] || []).push(g); });
    const steps = d.steps.map((st) => {
      const tool = (st.tool_calls || [])[0];
      const head = tool ? `${esc(tool.name)}${tool.summary ? ` · <span class="mono">${esc(tool.summary)}</span>` : ""}` : "Model call";
      const sigs = sigByStep[st.id] || [];
      const tags = [st.progress === false ? pill("orange", "No progress") : "", st.blocked ? pill("red", "Blocked") : "", ...sigs.map((g) => pill(g.severity === "critical" ? "red" : "orange", `${g.rule_id} · ${g.rule_name}`))].join("");
      const inTok = (st.input_tokens || 0) + (st.cache_read_tokens || 0) + (st.cache_write_tokens || 0);
      const meta = [esc(st.model || ""), `${num(inTok)} in${st.cache_read_tokens ? ` (${num(st.cache_read_tokens)} cached)` : ""}`, `${num(st.output_tokens)} out`, ms(st.latency_ms),
        st.ttft_ms != null ? "first token " + ms(st.ttft_ms) : "", st.status_code ? "HTTP " + st.status_code : "", money(st.cost_usd, 4), st.rule_ms != null ? "rules " + ms(st.rule_ms) : "", st.estimated ? "estimated" : ""].filter(Boolean).join(" · ");
      return `<div class="tl-step${sigs.length || st.blocked ? " bad" : ""}"><div class="h">#${st.seq} ${head} ${tags}</div>${st.evidence && st.evidence.reply ? `<div class="say">${esc(st.evidence.reply)}</div>` : ""}<div class="m">${meta}</div></div>`;
    }).join("");
    // span waterfall for engineers: when each call started, how long it took, where the first token came
    const spans = d.steps.slice(-200).map((st) => ({ st, end: +st.created_ms || 0, start: (+st.created_ms || 0) - (+st.latency_ms || 0) }));
    const t0 = spans.length ? Math.min(...spans.map((x) => x.start)) : 0, total = spans.length ? Math.max(1, Math.max(...spans.map((x) => x.end)) - t0) : 1;
    const waterfall = spans.map(({ st, start, end }) => {
      const tool = (st.tool_calls || [])[0], bad = st.blocked || (sigByStep[st.id] || []).length;
      const ttft = st.ttft_ms != null && st.latency_ms ? Math.min(100, 100 * st.ttft_ms / st.latency_ms) : null;
      return `<div class="wf-row" title="${esc(`#${st.seq} · ${ms(st.latency_ms)}${st.ttft_ms != null ? " · first token " + ms(st.ttft_ms) : ""} · ${money(st.cost_usd, 4)}`)}"><div class="wf-label">#${st.seq} ${esc(tool ? tool.name : st.model || "Model call")}</div>
        <div class="wf-track"><i class="wf-bar${bad ? " bad" : ""}" style="left:${(100 * (start - t0) / total).toFixed(2)}%;width:${Math.max(0.4, 100 * (end - start) / total).toFixed(2)}%">${ttft != null ? `<b style="left:${ttft.toFixed(1)}%"></b>` : ""}</i></div><div class="wf-ms">${ms(st.latency_ms)}</div></div>`;
    }).join("");
    root.innerHTML = `<div class="crumbs">${sessionPill(s)}<a href="/sessions">Tasks</a></div>
      ${(String(s.title || "").trim() ? (h) => h.replace("<h1>", `<h1 translate="no">`) : (h) => h)(pageHead(String(s.title || "").trim() || "Untitled task", [s.agent, s.id, PROVIDERS[s.provider] || s.provider, s.model].filter(Boolean).join(" · "), stopSig ? `<a class="btn" href="/reports?card=${encodeURIComponent(stopSig.id)}">Share report card</a>` : ""))}
      <div class="card story">
        <div class="item"><span class="tile">${icon("activity")}</span><div><b>What happened</b><p>${esc(happened)}</p></div></div>
        <div class="item"><span class="tile">${icon("shield")}</span><div><b>What ${esc(window.HD.brand)} did</b><p>${esc(did)}</p></div></div>
        <div class="item"><span class="tile">${icon("play")}</span><div><b>What you can do</b><p>${esc(can)}</p>
          <div class="row">${paused ? `<button class="btn primary" type="button" data-resume="${esc(s.id)}">Resume</button><button class="btn" type="button" data-extend="${esc(s.id)}">+10 steps</button>` : s.status === "active" ? `<button class="btn" type="button" data-pause="${esc(s.id)}">Pause task</button>` : ""}</div></div></div>
      </div>
      <div class="card"><div class="kpis">
        <div class="kpi"><div class="label">Spend${s.equiv_cost ? " (equiv.)" : ""}</div><div class="value">${money(s.cost_usd)}</div></div>
        <div class="kpi"><div class="label">Saved · estimate</div><div class="value">${money(s.saved_usd)}</div></div>
        <div class="kpi"><div class="label">Model calls</div><div class="value">${num(s.steps)}</div></div>
        <div class="kpi"><div class="label">Tokens</div><div class="value">${num(tokens)}</div></div></div></div>
      <div class="acc">
        ${spans.length ? accItem("waterfall", "Timeline", `Span waterfall · ${ms(total)} · first token marked`, `<div class="wf">${waterfall}</div><div class="wf-axis"><span>0</span><span>${ms(total)}</span></div>`) : ""}
        ${accItem("log", "Step-by-step log", `${plural(d.steps.length, "call")} · oldest first`, d.steps.length ? `<div class="timeline">${steps}</div>` : `<p class="muted">No steps recorded.</p>`).replace('class="acc-body"', 'class="acc-body flush"')}
        ${accItem("matches", "Rule matches", `${plural(d.signals.length, "event")}${d.signals.some((g, i) => d.signals.findIndex((x) => x.rule_id === g.rule_id) !== i) ? " · includes repeated alerts" : ""}`, d.signals.length ? `<div class="sig-list" style="border-top:0">${d.signals.map(sigRow).join("")}</div>` : `<p class="muted">No rule matched. This task looks healthy.</p>`)}
        ${accItem("acts", "Actions", "Who acted and when", d.actions.length ? `<table><tbody>${d.actions.map((a) => `<tr><td><div class="t1">${esc(cap(a.kind))}</div><div class="t2">by ${esc(a.by === "rule" || a.by === "gate" ? window.HD.brand : a.by === "dashboard" ? "you" : a.by)}${a.rule_id ? " · " + esc(a.rule_id) : ""}</div></td><td class="num muted">${[a.latency_ms != null ? ms(a.latency_ms) : "", a.saved_usd ? money(a.saved_usd) + " saved (est.)" : "", ago(a.created_ms)].filter(Boolean).join(" · ")}</td></tr>`).join("")}</tbody></table>` : `<p class="muted">Nobody needed to act.</p>`)}
      </div>`;
  };

  // ---------------- agents
  let agentQuery = "";
  const drawAgentFilter = () => {
    const q = agentQuery.trim().toLowerCase();
    let shown = 0;
    $$(".agents .card.agent").forEach((c) => { const hit = !q || c.dataset.find.includes(q); c.hidden = !hit; shown += hit ? 1 : 0; });
    const none = $("#agent-none");
    if (none) none.hidden = shown > 0;
  };
  PAGES.agents = async () => {
    const [rows, projects] = await Promise.all([api("/agents"), api("/projects").catch(() => [])]);
    if (!rows.length) {
      root.innerHTML = pageHead("No agents yet.", "Agents appear after their first request.") + `<div class="card"><div class="empty">${icon("users", "ic-big")}<h2>No agents yet</h2><p>Name each agent with the <code>x-haltdog-agent</code> header so it gets its own limits. You can set one up before it connects, such as a support bot's reply to customers.</p><div class="row"><a class="btn primary" href="/connect">Connect an agent</a><button class="btn" type="button" data-add-agent>Set up an agent first</button><a class="btn" href="/demo">Try the demo</a></div></div></div>`;
      $("[data-add-agent]").onclick = addAgent;
      return;
    }
    const many = rows.length > 6;
    const waiting = rows.filter((a) => a.tool === "preset").length, joined = rows.length - waiting;
    const head = joined ? `${cap(word(joined))} agent${joined === 1 ? "" : "s"} connected.${waiting ? ` ${cap(word(waiting))} waiting for ${waiting === 1 ? "its" : "their"} first call.` : ""}`
      : `${cap(word(waiting))} agent${waiting === 1 ? "" : "s"} waiting for ${waiting === 1 ? "its" : "their"} first call.`;
    root.innerHTML = pageHead(head, "Each agent can have its own spending and step limits.", `<button class="btn" type="button" data-add-agent>Set up an agent first</button><a class="btn primary" href="/connect">Connect an agent</a>`) +
      (many ? `<div class="row" style="margin-bottom:18px"><input type="search" id="agent-q" placeholder="Find an agent" aria-label="Find an agent by name or ID" value="${esc(agentQuery)}" style="max-width:420px;flex:1 1 260px"></div>
       <div class="card" id="agent-none" hidden><div class="empty">${icon("users", "ic-big")}<h2>No agents match</h2><p>Try part of the name or the ID.</p></div></div>` : "") +
      `<div class="agents">${rows.map((a, i) => {
        const used = +a.today.cost_usd || 0, b = a.effective.daily_budget_usd || 0, pct = b ? Math.min(100, 100 * used / b) : 0;
        const fresh = a.last_seen_ms && Date.now() - a.last_seen_ms < 3600e3;
        const tool = [TOOLS[a.tool] || cap(String(a.tool || "API")), a.billing === "subscription" ? "Subscription" : ""].filter(Boolean).join(" · ");
        return `<div class="card agent" data-find="${esc((a.name + " " + a.id).toLowerCase())}"><div class="head">${avatar(a.name, i)}<div><b translate="no">${esc(a.name)}</b><small>${esc(tool)}</small></div></div>
          <div class="line">${a.paused ? status("red", "Paused") : a.tool === "preset" ? status("blue", "Waiting for its first call") : fresh ? status("green", "Connected") : status("grey", "Idle")}${a.effective.mode === "enforce" ? pill("", "Protect") : pill("orange", "Watch only")}</div>
          <div class="line"><span class="spend">${money(used)} today</span><span class="muted">${b ? "of " + money(b) : "no budget"}</span></div>
          <div class="meter" role="progressbar" aria-label="Daily budget used" aria-valuenow="${pct.toFixed(0)}" aria-valuemin="0" aria-valuemax="100"><i class="${pct >= 100 ? "red" : pct >= 80 ? "orange" : ""}" style="width:${pct.toFixed(1)}%"></i></div>
          <div class="facts">${plural(a.today.requests, "call")} · ${num(a.today.blocked)} blocked · ${ago(a.last_seen_ms)}<br>${num(a.effective.max_steps_per_session)} calls per task${a.effective.customer_reply ? " · customer reply on" : ""}${(a.effective.opt_in_rules_on || []).includes("X09") ? (a.effective.personal_id_action === "replace" ? " · personal IDs replaced" : " · personal IDs kept back") : ""} · <span class="mono">${esc(a.id)}</span></div>
          ${a.instruction ? `<div class="facts">Waiting for your go-ahead${a.instruction.quote ? `: you said \u201c${esc(a.instruction.quote)}\u201d` : ""} <button class="link-btn" type="button" data-unhold="${esc(a.id)}">Let it go ahead</button></div>` : ""}
          <div class="foot">${a.paused ? `<button class="btn primary" type="button" data-aresume="${esc(a.id)}">Resume</button>` : `<button class="btn" type="button" data-apause="${esc(a.id)}">Pause</button>`}<button class="link-btn" type="button" data-edit="${esc(a.id)}">Edit rules</button></div></div>`;
      }).join("")}</div>` + (projects.length ? `<div class="section-head" style="margin-top:28px"><h2>Projects</h2><span class="muted">One project running away stops only that project.</span></div>
      <div class="card"><div class="table-wrap narrow cards"><table><thead><tr><th>Project</th><th class="num">Today</th><th class="num">Daily budget</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${projects.map((p) => {
        const b = +p.daily_budget_usd || 0, used = +p.cost_today_usd || 0;
        return `<tr><td><b translate="no">${esc(p.name)}</b>${p.paused ? `<div class="t2 muted">${esc(p.pause_reason || "")}</div>` : ""}</td><td class="num" data-l="Today">${money(used)}</td><td class="num" data-l="Daily budget">${b ? money(b) : `<span class="muted">none</span>`}</td>
          <td>${p.paused ? status("red", "Paused") : b && used >= b ? status("red", "Budget reached") : status("green", "Running")}</td>
          <td class="num"><button class="link-btn" type="button" data-pbudget="${esc(p.name)}" data-pcur="${b}">Budget</button> ${p.paused ? `<button class="btn primary" type="button" data-presume="${esc(p.name)}">Resume</button>` : `<button class="btn" type="button" data-ppause="${esc(p.name)}">Pause</button>`}</td></tr>`;
      }).join("")}</tbody></table></div><p class="hint" style="margin-top:10px">Name projects with the <code>x-haltdog-project</code> header, or let <code>haltdog env</code> do it.</p></div>` : "");
    const pj = (n) => `/projects/${encodeURIComponent(n)}`;
    $$("[data-ppause]").forEach((b) => b.onclick = async () => { await api(pj(b.dataset.ppause) + "/pause", { body: {} }); toast("Project paused. Other projects keep running."); render(true); });
    $$("[data-presume]").forEach((b) => b.onclick = async () => { await api(pj(b.dataset.presume) + "/resume", { body: {} }); toast("Project resumed."); render(true); });
    $$("[data-pbudget]").forEach((b) => b.onclick = () => sheet(`Budget for ${b.dataset.pbudget}`, `<div class="field-row"><label class="t" for="f-pb"><b>Daily budget (${curSym()})</b><small>0 means no limit for this project. Blank follows the default.</small></label><input id="f-pb" type="number" min="0" step="any" name="daily_budget_usd" value="${esc(b.dataset.pcur === "0" ? "" : shown(b.dataset.pcur))}"></div>`, async (f) => {
      const v = f.daily_budget_usd.value;
      await api(pj(b.dataset.pbudget), { method: "PUT", body: { daily_budget_usd: v === "" ? null : toUsd(v) } });
      toast("Saved. The new budget applies to the next request."); render(true);
    }));
    $$("[data-apause]").forEach((b) => b.onclick = async () => { await api(`/agents/${encodeURIComponent(b.dataset.apause)}/pause`, { body: {} }); toast("Agent paused."); render(true); });
    $$("[data-aresume]").forEach((b) => b.onclick = async () => { await api(`/agents/${encodeURIComponent(b.dataset.aresume)}/resume`, { body: {} }); toast("Agent resumed."); render(true); });
    $$("[data-edit]").forEach((b) => b.onclick = () => editAgent(rows.find((a) => a.id === b.dataset.edit)));
    $$("[data-add-agent]").forEach((b) => b.onclick = addAgent);
    if (many) { drawAgentFilter(); $("#agent-q").addEventListener("input", (e) => { agentQuery = e.target.value; drawAgentFilter(); }); }
  };
  // R2-03: a support bot's reply and budgets can be ready before its first call
  function addAgent() {
    const rate = cur.rate;
    sheet("Set up an agent first", `<label class="f" for="f-name">Name</label><input id="f-name" name="name" maxlength="80" required placeholder="Support bot" autocomplete="off">
      <p class="hint">The name its calls will send (the <code>x-haltdog-agent</code> header), or use the address Haltdog shows after saving.</p>
      <label class="f" for="f-reply" style="margin-top:18px">Reply to customers when stopped</label><textarea id="f-reply" name="customer_reply" rows="3" maxlength="1000" placeholder="Thanks for waiting! A colleague will reply to you here shortly."></textarea>
      <p class="hint">When this agent is stopped, its users get this text as a normal reply instead of an error.</p>
      <div class="field-row"><label class="t" for="f-cdb"><b>Each customer's limit per day (${curSym()})</b><small>Start with ${curSym()}0.50.</small></label><input id="f-cdb" type="number" min="0" step="any" name="customer_daily_budget_usd" placeholder="0.50"></div>
      <p class="hint">${CUSTOMER_HINT("the reply above")}</p>
      <div class="field-row"><label class="t" for="f-adb"><b>Daily budget for this agent (${curSym()})</b><small>Blank follows Settings.</small></label><input id="f-adb" type="number" min="0" step="any" name="daily_budget_usd"></div>`, async (f) => {
      const body = { name: f.name.value.trim() };
      if (f.customer_reply.value.trim()) body.customer_reply = f.customer_reply.value.trim();
      for (const k of ["customer_daily_budget_usd", "daily_budget_usd"]) if (f[k].value !== "") body[k] = toUsd(f[k].value, rate);
      const r = await api("/agents", { body });
      infoBox(`${r.name} is ready`, `Its first call takes these settings. Send the header ${r.header}, or call through ${location.origin}${r.path}<provider>/... from a tool that can't add headers.`);
      render(true);
    });
  }
  function editAgent(a) {
    const c = a.config || {}, e = a.effective;
    const m = MONEY_KEYS, rate = cur.rate;
    const row = (k, label, step = "any") => `<div class="field-row"><label class="t" for="f-${k}"><b>${label}</b></label><input id="f-${k}" type="number" min="0" step="${step}" name="${k}" value="${esc(m.has(k) ? shown(c[k]) : c[k] ?? "")}" placeholder="${esc(m.has(k) ? shown(e[k]) : e[k])}"></div>`;
    const own = new Set(c.enabled_rules || []), onAll = new Set((e.opt_in_rules_on || []).filter((r) => !own.has(r)));
    const optIn = (rid, label, sub) => `<div class="field-row"><div class="t"><b>${label}</b><small>${onAll.has(rid) ? "On for every agent in Rules & modes." : esc(sub)}</small></div><label class="switch"><input type="checkbox" role="switch" name="enabled_rules" value="${rid}" aria-label="${esc(label)}"${own.has(rid) || onAll.has(rid) ? " checked" : ""}${onAll.has(rid) ? " disabled" : ""}><span class="track"></span></label></div>`;
    sheet(a.name, `<label class="f" for="f-mode">Mode</label><select id="f-mode" name="mode"><option value="">Use global mode</option><option value="enforce"${c.mode === "enforce" ? " selected" : ""}>Protect</option><option value="shadow"${c.mode === "shadow" ? " selected" : ""}>Watch only</option></select>
      <p class="hint" style="margin-bottom:14px">Blank limits follow global settings.</p>
      ${row("daily_budget_usd", `Daily budget per agent (${curSym()})`)}${row("burst_cost_usd", `Stop after wasting (${curSym()})`)}${row("spend_per_minute_usd", `Max spend per minute (${curSym()})`)}
      ${row("loop_repeat", "Identical calls in a row", "1")}${row("drift_steps", "Steps without progress", "1")}${row("max_steps_per_session", "Max model calls per task", "1")}
      ${row("max_tokens_per_session", "Max tokens per task, cached ones too", "1")}${row("tokens_per_minute", "Max tokens per minute", "1")}${row("requests_per_minute", "Max model calls per minute", "1")}
      <label class="f" for="f-dom" style="margin-top:18px">Hosts that may receive keys</label><input id="f-dom" type="text" name="allowed_domains" value="${esc((c.allowed_domains || []).join(", "))}" placeholder="api.mycorp.com">
      <p class="hint">For this agent, on top of the hosts in Settings. A key or credentials file sent anywhere else is stopped.</p>
      <label class="f" for="f-guard" style="margin-top:18px">Tools that always need a person</label><input id="f-guard" type="text" name="guarded_tools" value="${esc((c.guarded_tools || []).join(", "))}" placeholder="${esc((e.guarded_tools || []).join(", ") || "deploy_prod, send_email")}">
      <p class="hint">Added to the ones in Settings. * as a wildcard.</p>
      <div class="f" style="margin-top:18px">Extra checks for this agent</div>
      ${optIn("X09", "Keep personal IDs from the model", "Tax file, Medicare, card, IBAN, HKID and UK NI numbers are refused before they are sent. For accounting, health and finance agents.")}
      <div class="field-row stack"><label class="t" for="f-pid"><b>When one is found</b><small>Replace sends [TFN_1] instead of the number and puts the real one back in the answer. Works in Protect; the table stays in memory on this computer.</small></label><select id="f-pid" name="personal_id_action"><option value="">Use Settings (${e.personal_id_action === "replace" ? "replace" : "refuse"})</option><option value="refuse"${c.personal_id_action === "refuse" ? " selected" : ""}>Refuse the call</option><option value="replace"${c.personal_id_action === "replace" ? " selected" : ""}>Replace, then restore</option></select></div>
      ${optIn("X07", "Flag refund or discount promises", "A reply that promises money or goods is flagged. For support bots.")}
      <label class="f" for="f-reply" style="margin-top:18px">Reply to customers when stopped</label><textarea id="f-reply" name="customer_reply" rows="3" maxlength="1000" placeholder="Thanks for waiting! A colleague will reply to you here shortly.">${esc(c.customer_reply || "")}</textarea>
      <p class="hint">For support bots. When this agent is stopped, its users get this text as a normal reply instead of an error. Blank keeps the error.</p>
      ${row("customer_daily_budget_usd", `Each customer's limit per day (${curSym()}; start with ${curSym()}0.50)`)}
      <p class="hint">For support bots: one customer can't run up the bill. ${CUSTOMER_HINT("the reply above")}</p>`, async (f) => {
      const body = c.disabled_rules ? { disabled_rules: c.disabled_rules } : {};  // set through the API; keep it
      for (const [k, v] of new FormData(f).entries()) {
        if (v.trim() === "") continue;
        if (k === "enabled_rules") { (body.enabled_rules = body.enabled_rules || []).push(v); continue; }
        body[k] = k === "allowed_domains" || k === "guarded_tools" ? v.split(/[\s,]+/).filter(Boolean) : k === "mode" || k === "customer_reply" || k === "personal_id_action" ? v : m.has(k) ? toUsd(v, rate) : Number(v);
      }
      await api(`/agents/${encodeURIComponent(a.id)}/config`, { method: "PUT", body });
      toast("Saved. New limits apply to the next request."); render(true);
    });
  }

  // ---------------- agent office
  // Each agent at its desk on the machine it runs on: really working (making progress), going round in circles,
  // waiting for you, paused or idle. Refreshed live, and every 20 s so "idle" and "min ago" stay true.
  const DESK = { waiting: ["blue", "Needs you"], paused: ["red", "Paused"], looping: ["orange", "Looping"], check: ["orange", "Check its work"], stuck: ["orange", "No progress"], working: ["green", "Working"], unseen: ["orange", "Open, nothing seen"], outside: ["grey", "Not protected"], idle: ["grey", "Idle"] };
  // a work computer without a desk still says why
  const PLACE = { off: "Found on your network, not connected. Haltdog neither sees nor stops the agents there.", own: "It has its own Haltdog.", none: "Connected. No AI agent is running there now.",
    silent: "Connected, but the helper there has not reported yet, so Haltdog can't tell which agents run there.", quiet: "Connected, but nothing heard from it lately. It may be asleep or off.", blocked: "Calls from this machine are refused." };
  const PLACE_PILL = { off: ["grey", "Not connected"], own: ["grey", "Has its own Haltdog"], silent: ["orange", "No report"], quiet: ["grey", "No report"], none: ["grey", "No agents"] };
  let officeTimer = null;
  const deskText = (a) => a.status === "working" && a.doing ? a.doing.text : a.status_text;
  // An agent started thinking or picked up a tool: only its own line changes, the page is not drawn again.
  function officeDoing(ev) {
    if (office3d) office3d.doing(ev);
    const el = ev.doing && $$("[data-doing]").find((x) => x.dataset.doing === ev.session_id);
    if (el) el.textContent = ev.doing.text;
  }
  // The office in 3D (office3d.js), or as a list: the same agents, the same buttons. The list is there for whoever
  // prefers it, and when the browser cannot draw in 3D. The stage stays in the page while the rest is drawn again.
  let office3d = null, officePick = null, officeRoom = null, officeFlat = false, officeScripts = null;
  const officeMode = () => { if (officeFlat) return "list"; try { return localStorage.getItem("hd-office") || "3d"; } catch (_) { return "3d"; } };
  const addScript = (src) => new Promise((ok, bad) => { const el = document.createElement("script"); el.src = `/static/${src}?v=${window.HD.version}`; el.onload = ok; el.onerror = () => bad(new Error(src)); document.head.append(el); });
  const officeEnd = () => { if (office3d) office3d.dispose(); office3d = null; root.textContent = ""; if (document.fullscreenElement) document.exitFullscreen(); };
  const officeClose = () => { officePick = officeRoom = null; if (office3d) { office3d.select(null); $("#of-card").hidden = true; } render(true); };
  async function officeStage() {
    if (office3d) return true;
    try {
      officeScripts = officeScripts || addScript("vendor/three.min.js").then(() => addScript("office3d.js"));
      await officeScripts;
      if (office3d) return true;
      if (!window.HDOffice3D.supported()) throw new Error("no WebGL");
      const cam = (id, name, ic) => `<button type="button" data-cam="${id}" aria-label="${name}" title="${name}">${icon(ic)}</button>`;
      root.innerHTML = `<div id="of-head"></div><div class="o3" id="of-3d" aria-live="off"><div class="o3-stage" id="of-stage" role="group" aria-label="The office in 3D. Each agent is a button; the list view shows the same."></div>
        <div class="o3-empty card" id="of-empty" hidden></div><div class="o3-card" id="of-card" hidden></div><p class="o3-more muted" id="of-more" hidden></p>
        <div class="o3-tools" role="group" aria-label="Camera">${cam("in", "Zoom in", "plus")}${cam("out", "Zoom out", "minus")}${cam("home", "Reset view", "reset")}${cam("full", "Full screen", "full")}</div></div>`;
      office3d = window.HDOffice3D.create($("#of-stage"), {
        onAgent: (id) => { officeRoom = null; officePick = id === officePick ? null : id; office3d.select(officePick); render(true); },
        onRoom: (key) => { officePick = null; officeRoom = key === officeRoom ? null : key; office3d.select(null); render(true); },
        onLost: () => { officeFlat = true; officeEnd(); render(true); },
      });
      $$("[data-cam]").forEach((b) => b.onclick = () => {
        const c = b.dataset.cam;
        if (c === "full") { if (document.fullscreenElement) document.exitFullscreen(); else if ($("#of-3d").requestFullscreen) $("#of-3d").requestFullscreen(); }
        else if (c === "home") office3d.reset(); else office3d.zoom(c === "in" ? 1.3 : 1 / 1.3);
      });
      return true;
    } catch (e) { console.warn("The 3D office is off, showing the list:", e); officeFlat = true; office3d = null; root.textContent = ""; return false; }
  }
  document.addEventListener("keydown", (e) => {
    if (!office3d || $("dialog[open]") || /^(input|select|textarea)$/i.test(e.target.tagName) || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === "Escape" && (officePick || officeRoom)) officeClose();
    else if (e.key === "+" || e.key === "=") office3d.zoom(1.3);
    else if (e.key === "-") office3d.zoom(1 / 1.3);
    else if (e.key === "0") office3d.reset();
  });
  // Computers found on the local network (network.py): the work computers, and whether their agents come through here.
  let netShown = "", netOpen = false, netJumped = false;
  function netCard(f) {
    if (!f) return "";
    const from = (r) => [r.name || r.machine || r.also.length ? `<span class="mono">${esc([r.ip, ...r.also].join(", "))}</span>` : "", r.system || r.what ? `<span>${esc(r.system || r.what)}</span>` : "", r.tools.length ? `<span translate="no">${esc(r.tools.join(", "))}</span>` : ""].filter(Boolean).join(" · ");
    const name = (r) => `<b translate="no">${esc(r.machine || r.name || r.ip)}</b>`;
    const state = (r) => r.blocked.length ? status("red", "Blocked") : r.through ? status("green", "Connected") : r.tools.includes(window.HD.brand) ? status("green", "Has its own Haltdog") : status(r.kind === "agents" ? "orange" : "blue", "Not connected");
    const listOf = (tools) => tools.map((t) => t.count > 1 ? `${t.name} × ${t.count}` : t.name).join(" · ");
    const count = (n) => n ? status("green", `${plural(n, "AI agent")} running`) : status("grey", "No AI agent running");
    // what a computer that joined says about itself every ten minutes
    const said = (r) => !r.said ? (r.through && r.silent ? `<br><span class="sub">${r.system === "macOS" ? "The helper there has not reported yet. If that Mac asks to find devices on the local network, press Allow." : "The helper there has not reported yet."}</span>` : "") : r.said.fresh ? `<br>${count(r.said.agents)} <span class="sub" translate="no">${esc(listOf(r.said.tools))}</span>` : `<br><span class="sub"><span>Last word from it:</span> <span>${ago(r.said.at_ms)}</span></span>`;
    const going = (r) => !r.connecting ? "" : r.connecting.state === "running" ? `<br><span class="sub">Connecting over SSH… this can take a few minutes.</span>` : `<br><span class="sub">${esc(r.connecting.why)}</span>`;
    const work = f.work.map((r) => `<div class="quiet-row">${icon("grid")}<span class="grow">${name(r)} ${state(r)}<br><span class="sub">${from(r)}</span>${said(r)}${r.through || r.blocked.length ? "" : going(r)}</span>${r.through || (r.connecting || {}).state === "running" ? "" : r.blocked.length ? `<button class="btn sm" type="button" data-netallow="${esc(JSON.stringify(r.blocked))}">Allow again</button>` : `<button class="btn sm primary" type="button" data-netjoin data-key="${esc(r.key)}" data-ip="${esc(r.ip)}" data-sys="${esc(r.system)}"${r.ssh ? ` data-ssh="1"` : ""}>Connect</button><button class="link-btn" type="button" data-netmark="other" data-key="${esc(r.key)}">Not a work computer</button>`}</div>`).join("");
    const others = f.other.length ? `<details id="net-other"><summary><span class="t"><b>Other devices</b><small>${num(f.other.length)} that Haltdog did not take for a work computer: phones, printers, TVs, the router</small></span>${icon("chevron", "chev")}</summary><div class="acc-body">${f.other.map((r) => `<div class="quiet-row"><span class="grow">${name(r)}<br><span class="sub">${from(r)}</span></span><button class="link-btn" type="button" data-netmark="work" data-key="${esc(r.key)}">It is a work computer</button></div>`).join("")}</div></details>` : "";
    const here = `<div class="quiet-row">${icon("office")}<span class="grow"><b>This computer</b> ${count(f.here.agents)}<br><span class="sub" translate="no">${esc(listOf(f.here.tools))}</span></span></div>`;
    const boxes = (f.here.boxes || []).map((b) => `<div class="quiet-row">${icon("cube")}<span class="grow"><b translate="no">${esc(b.name)}</b> ${b.running ? status("green", "Running") : status("grey", "Off")}<br><span class="sub">${b.kind === "wsl" ? "Linux on Windows (WSL)" : `Docker <span translate="no">${esc(b.image)}</span>`} · <span>Only listed. Haltdog changes nothing in it.</span></span></span></div>`).join("");
    const note = !f.lan ? "To see the other computers on your network too, run npx haltdog setup --lan here once." : !f.on ? "Haltdog is not looking for computers now." : f.mac_permission ? "This Mac keeps Haltdog from seeing the network. Allow it in System Settings > Privacy & Security > Local Network, then look again."
      : f.error ? "The last look failed. Haltdog tries again within half an hour." : f.work.length ? "" : f.at_ms ? "No other work computer found on your network yet." : "Haltdog looks round your network soon after it starts.";
    return `<section id="computers"><div class="section-head machine-head"><h2>${icon("grid")} <span>Work computers</span></h2><span class="aside">${f.at_ms ? ago(f.at_ms) : ""}</span>${f.on ? `<button class="btn sm" type="button" id="net-look"${f.looking ? " disabled" : ""}>${f.looking ? "Looking…" : "Look now"}</button>` : ""}</div>
      <div class="acc">${here}${boxes}${note ? `<div class="quiet-row"><span class="grow muted">${esc(note)}</span></div>` : ""}${work}${others}
      ${!f.lan ? "" : `<div class="field-row" style="margin:0 22px"><div class="t"><b>Find computers by itself</b><small>Every half hour Haltdog looks which computers are on your local network. Nothing on them is changed and nothing leaves your network.</small></div><label class="switch"><input type="checkbox" role="switch" id="net-on" aria-label="Find computers by itself"${f.on ? " checked" : ""}><span class="track"></span></label></div>`}</div></section>`;
  }
  function drawNet(f) {
    let el = $("#of-net");
    if (!el) { root.insertAdjacentHTML("beforeend", `<div id="of-net"></div>`); el = $("#of-net"); netShown = ""; }
    const html = netCard(f);
    if (html === netShown) return;
    el.innerHTML = html;
    netShown = html;
    const other = $("#net-other");
    if (other) { other.open = netOpen; other.ontoggle = () => { if (other.isConnected) netOpen = other.open; }; }
    if (!netJumped && location.hash === "#computers" && $("#computers")) $("#computers").scrollIntoView();
    netJumped = true;
    if ($("#net-look")) $("#net-look").onclick = async (e) => {
      e.target.disabled = true; e.target.textContent = "Looking…";
      try { const got = await api("/computers/look", { body: {} }); toast(`Found ${plural(got.work.length, "work computer")}.`); } catch (err) { toast(err.message); }
      netShown = " "; render(true);
    };
    if ($("#net-on")) $("#net-on").onchange = async (e) => {
      try { await api("/settings", { method: "PUT", body: { find_computers: e.target.checked } }); toast(e.target.checked ? "Haltdog looks for computers by itself." : "Haltdog no longer looks for computers."); } catch (err) { toast(err.message); }
      netShown = " "; render(true);
    };
    $$("[data-netmark]", el).forEach((b) => b.onclick = async () => {
      try { await api(`/computers/${encodeURIComponent(b.dataset.key)}`, { method: "PUT", body: { mark: b.dataset.netmark } }); toast("Saved."); } catch (err) { toast(err.message); }
      render(true);
    });
    $$("[data-netallow]", el).forEach((b) => b.onclick = async () => {
      try { for (const k of JSON.parse(b.dataset.netallow)) await api(`/machines/${encodeURIComponent(k)}`, { method: "PUT", body: { status: "known" } }); toast("Calls from this machine work again."); } catch (err) { toast(err.message); }
      netShown = " "; render(true);
    });
    $$("[data-netjoin]", el).forEach((b) => b.onclick = async () => {
      b.disabled = true;
      try { netJoin(b.dataset, await api(`/computers/${encodeURIComponent(b.dataset.key)}/offer`, { body: {} })); } catch (err) { toast(err.message); }
      b.disabled = false;
    });
  }
  // That computer opens a short address in its own browser, and the page there (joinpage.py) has the line to copy:
  // nobody carries a long command or a code from one computer to another.
  function netJoin(of, offer) {
    const hub = offer.url.replace(/\/join$/, ""), rest = `join ${hub} --invite ${offer.code}`, win = of.sys === "Windows";
    const bare = win ? `irm https://astral.sh/uv/install.ps1 | iex; & "$HOME\\.local\\bin\\uv.exe" tool install --force haltdog; & "$HOME\\.local\\bin\\haltdog.exe" ${rest}`
      : `curl -LsSf https://astral.sh/uv/install.sh | sh && ~/.local/bin/uv tool install --force haltdog && ~/.local/bin/haltdog ${rest}`;
    infoBox("Connect this computer", "Go to that computer, open its browser and type this address. The page there shows what to press.",
      `<div class="wrap-code" style="font-size:20px">${codeBlock("Browser", offer.url.replace("http://", ""))}</div>
      ${win ? `<p class="hint">This connects the AI agents that run in Windows itself. Those in WSL or Docker are left alone.</p>` : ""}
      <p class="hint">It works for half an hour, for that computer only. This window closes by itself when it is connected.</p>
      <details style="margin-top:12px"><summary>Other ways</summary>${of.ssh ? `<div class="row" style="margin-top:14px"><button class="btn" type="button" id="net-ssh">Do it for me over SSH</button></div><p class="hint">Works when this computer can already log in there with an SSH key. No password is tried and nothing else is done there.</p>` : ""}
      <p class="hint">Or run this line in a terminal on that computer. The code in it works for one computer, for one day.</p><div class="wrap-code">${codeBlock("Terminal", `npx -y haltdog ${rest}`)}</div>
      <p class="hint">Without Node.js (npx is not found), run this one there instead. It gets uv, a small installer from astral.sh, and needs no password.</p><div class="wrap-code">${codeBlock(win ? "PowerShell" : "Terminal", bare)}</div></details>`);
    const dialog = $$("dialog.confirm").pop();
    const wait = setInterval(async () => {
      if (!dialog.isConnected) return clearInterval(wait);
      try {
        const got = await api("/computers"), r = got.work.find((x) => x.key === of.key || of.ip && [x.ip, ...x.also].includes(of.ip));
        if (r && r.through) { clearInterval(wait); dialog.close(); toast("That computer is connected."); netShown = " "; render(true); }
      } catch { /* the next look tells */ }
    }, 4000);
    if ($("#net-ssh")) $("#net-ssh").onclick = async (e) => {
      e.target.disabled = true;
      try { await api(`/computers/${encodeURIComponent(of.key)}/connect`, { body: {} }); toast("Connecting over SSH."); dialog.close(); } catch (err) { toast(err.message); }
      netShown = " "; render(true);
    };
  }
  PAGES.office = async () => {
    const d = await api("/office");
    try { await officePage(d); } finally { if (view === "office") drawNet(d.found); }
  };
  const officePage = async (d) => {
    const in3d = officeMode() === "3d" && await officeStage();
    if (!in3d && office3d) officeEnd();
    root.closest(".content").classList.toggle("wide", in3d);
    const modes = officeFlat ? "" : `<div class="seg o3-modes" role="group" aria-label="View"><button type="button" data-of="3d" aria-pressed="${in3d}">${icon("cube", "sm")} 3D</button><button type="button" data-of="list" aria-pressed="${!in3d}">${icon("tasks", "sm")} List</button></div>`;
    const bindModes = () => $$("[data-of]").forEach((b) => b.onclick = () => { try { localStorage.setItem("hd-office", b.dataset.of); } catch (_) { officeFlat = b.dataset.of === "list"; } render(true); });
    clearTimeout(officeTimer);
    officeTimer = setTimeout(() => { if (view === "office") render(true); }, 20000);
    if (!d.desks.length && d.machines.length < 2 && in3d) {
      $("#of-head").innerHTML = pageHead("Nobody at their desk yet.", "Every agent that calls through Haltdog gets a desk here, on the machine it runs on.", modes);
      bindModes();
      $("#of-card").hidden = $("#of-more").hidden = true;
      $("#of-empty").hidden = false;
      $("#of-empty").innerHTML = `<h2>The desks are ready</h2><p>Agents on this computer and on other machines sit down after their first request.</p><div class="row"><a class="btn primary" href="/connect">Connect an agent</a><a class="btn" href="/settings#computers">Other computers</a></div>`;
      office3d.update(d);
      return;
    }
    if (!d.desks.length && d.machines.length < 2) {
      root.innerHTML = pageHead("Nobody at their desk yet.", "Every agent that calls through Haltdog gets a desk here, on the machine it runs on.", modes) + `<div class="card"><div class="empty">${icon("office", "ic-big")}<h2>No agents yet</h2><p>Agents on this computer and on other machines appear after their first request. On another computer, <code>npx haltdog join</code> connects all of its agents.</p><div class="row"><a class="btn primary" href="/connect">Connect an agent</a><a class="btn" href="/settings#computers">Other computers</a></div></div></div>`;
      bindModes();
      return;
    }
    const c = d.counts, parts = [];
    if (c.working) parts.push(`${word(c.working)} working`);
    if (c.waiting) parts.push(`${word(c.waiting)} need${c.waiting === 1 ? "s" : ""} you`);
    if (c.looping + c.stuck + c.check) parts.push(`${word(c.looping + c.stuck + c.check)} not getting anywhere`);
    if (c.paused) parts.push(`${word(c.paused)} paused`);
    if (c.unseen) parts.push(`${word(c.unseen)} open but not seen`);
    if (c.outside) parts.push(`${word(c.outside)} not protected`);
    if (c.idle) parts.push(`${word(c.idle)} idle`);
    const title = c.waiting ? `${cap(word(c.waiting))} agent${c.waiting === 1 ? " needs" : "s need"} you.` : (c.looping + c.stuck + c.check) ? "Some agents are not getting anywhere." : c.paused ? `${cap(word(c.paused))} agent${c.paused === 1 ? " is" : "s are"} paused.` : c.working ? "Your agents are at work." : c.unseen ? "Some open agents don't come through Haltdog." : d.desks.length ? "Everyone is resting." : "Nobody at their desk yet.";
    const desk = (a, i) => {
      const [cls, label] = DESK[a.status] || DESK.idle;
      const task = a.task && a.task.id ? `<a class="task-link" href="/sessions/${encodeURIComponent(a.task.id)}">Open task</a>` : "";
      const more = Object.entries(a.tasks || {}).filter(([k]) => k !== a.status).map(([k, n]) => `${num(n)} ${DESK[k][1].toLowerCase()}`).join(" · ");
      const note = a.status === "unseen" && !a.past ? "If it is working now, close it and open it again: a program reads Haltdog's address when it starts."
        : a.past ? "The Claude app sends the model calls of its sessions straight to Anthropic. Their commands are checked; budgets and loop stops don't cover them. For full cover, start Claude Code in a terminal: type claude." : "";
      const btn = a.calls === false && !a.agent_id.startsWith("hook-") ? (a.connect && a.machine === "local" ? `<a class="btn primary" href="/connect">Connect</a>` : "") : a.agent_paused ? `<button class="btn primary" type="button" data-aresume="${esc(a.agent_id)}">Resume</button>`
        : a.status === "paused" && a.task ? `<button class="btn primary" type="button" data-resume="${esc(a.task.id)}">Resume</button>`
          : `<button class="btn" type="button" data-apause="${esc(a.agent_id)}">Pause</button>`;
      return `<div class="card agent desk ${cls}"><div class="head">${avatar(a.agent, i)}<div><b translate="no">${esc(a.agent)}</b><small>${esc(TOOLS[a.tool] || cap(String(a.tool || "API")))}</small></div></div>
        <div class="line">${status(cls, label)}<span class="muted">${a.last_ms ? ago(a.last_ms) : ""}</span></div>
        <p class="doing"${a.status === "working" && a.task ? ` data-doing="${esc(a.task.id)}"` : ""}>${esc(deskText(a))}</p>${note ? `<p class="hint">${esc(note)}</p>` : ""}
        <div class="facts"${a.calls === false ? " hidden" : ""}>${plural(a.calls_10m, "call")} in the last 10 min · ${money(a.cost_today_usd)} today${a.task && a.task.steps ? `<br>This task: ${plural(a.task.steps, "call")}, ${money(a.task.cost_usd)}` : ""}${more ? `<br>Other tasks: ${esc(more)}` : ""}</div>
        <div class="foot">${btn}${task}</div></div>`;
    };
    const machine = (m, desks = true) => {
      const list = d.desks.filter((x) => x.machine === m.key);
      const where = m.local ? `This computer (${esc(d.this_computer)})` : esc(m.ip || "");
      const badge = m.status === "new" ? pill("blue", "New") : m.status === "blocked" ? pill("red", "Blocked") : PLACE_PILL[m.state] ? pill(...PLACE_PILL[m.state]) : "";
      const acts = m.local || !m.key ? "" : m.key.startsWith("found:") ? (m.state === "off" ? `<button class="btn primary" type="button" data-netgo>Connect</button>` : "") : m.status === "blocked" ? `<button class="btn primary" type="button" data-mallow="${esc(m.key)}">Allow again</button>`
        : `${m.status === "new" ? `<button class="btn" type="button" data-mknown="${esc(m.key)}">I know it</button>` : ""}<button class="link-btn" type="button" data-mrename="${esc(m.key)}" data-mname="${esc(m.name)}">Rename</button><button class="link-btn danger" type="button" data-mblock="${esc(m.key)}" data-mname="${esc(m.name)}">Block</button>`;
      return `<div class="section-head machine-head"><h2>${icon(m.local ? "office" : "grid")} ${esc(m.local ? "This computer" : m.name)}</h2>${badge}<span class="aside">${[m.local ? "" : where, m.state && !list.length ? "" : plural(list.length, "agent"), m.last_seen_ms ? ago(m.last_seen_ms) : ""].filter(Boolean).join(" · ")}</span>${acts}</div>
        ${!desks ? "" : list.length ? `<div class="agents">${list.map(desk).join("")}</div>` : `<div class="card tight"><p class="muted">${esc(PLACE[m.state] || "No agent has called from here recently.")}</p></div>`}`;
    };
    const cov = d.coverage && d.coverage.expected ? ` Computers active in the last hour: ${num(d.coverage.active)} of ${num(d.coverage.expected)}.` : "";
    const head = pageHead(title, cap(parts.join(" · ")) + "." + (in3d && d.coverage && d.coverage.active >= d.coverage.expected ? "" : cov), modes);
    if (!in3d) root.innerHTML = head + d.machines.map((m) => machine(m)).join("");
    else {
      $("#of-head").innerHTML = head;
      $("#of-empty").hidden = true;
      office3d.update(d);
      const card = $("#of-card"), a = d.desks.find((x) => x.agent_id === officePick), m = d.machines.find((x) => x.key === officeRoom);
      const focused = card.contains(document.activeElement);
      card.hidden = !a && !m;
      card.innerHTML = a ? desk(a, 0) : m ? `<div class="card">${machine(m, false)}<p class="muted">${PLACE[m.state] ? esc(PLACE[m.state]) : m.status === "new" ? "Haltdog had not seen this machine before. Its agents work already; block it if it is not yours." : "The agents in this room run on this machine."}</p></div>` : "";
      if (!card.hidden) {
        card.insertAdjacentHTML("beforeend", `<button class="icon-btn o3-x" type="button" id="of-x" aria-label="Close">${icon("x")}</button>`);
        $("#of-x").onclick = officeClose;
        if (focused) $("#of-x").focus({ preventScroll: true });
      }
      const rest = d.desks.length - window.HDOffice3D.MAX_DESKS;
      $("#of-more").hidden = rest <= 0;
      $("#of-more").textContent = rest > 0 ? `${plural(rest, "more agent")} in the list view` : "";
    }
    bindModes();
    const mput = async (key, body, msg) => { await api(`/machines/${encodeURIComponent(key)}`, { method: "PUT", body }); toast(msg); render(true); };
    $$("[data-netgo]").forEach((b) => b.onclick = () => { const el = $("#computers"); if (el) el.scrollIntoView({ behavior: "smooth" }); });
    $$("[data-mknown]").forEach((b) => b.onclick = () => mput(b.dataset.mknown, { status: "known" }, "Marked as one of yours."));
    $$("[data-mallow]").forEach((b) => b.onclick = () => mput(b.dataset.mallow, { status: "known" }, "Calls from this machine work again."));
    $$("[data-mblock]").forEach((b) => b.onclick = async () => {
      if (await confirmBox({ title: `Block ${b.dataset.mname}?`, body: "Every agent call from that machine is refused until you allow it again.", ok: "Block" })) mput(b.dataset.mblock, { status: "blocked" }, "Blocked.");
    });
    $$("[data-mrename]").forEach((b) => b.onclick = () => sheet(`Rename ${b.dataset.mname}`, `<label class="f" for="f-mn">Name</label><input id="f-mn" name="name" type="text" maxlength="80" value="${esc(b.dataset.mname)}">`, async (f) => mput(b.dataset.mrename, { name: f.name.value }, "Renamed.")));
    $$("[data-apause]").forEach((b) => b.onclick = async () => { await api(`/agents/${encodeURIComponent(b.dataset.apause)}/pause`, { body: {} }); toast("Agent paused."); render(true); });
    $$("[data-aresume]").forEach((b) => b.onclick = async () => { await api(`/agents/${encodeURIComponent(b.dataset.aresume)}/resume`, { body: {} }); toast("Agent resumed."); render(true); });
    $$("[data-unhold]").forEach((b) => b.onclick = async () => { await api(`/agents/${encodeURIComponent(b.dataset.unhold)}/instruction`, { method: "DELETE" }); toast("Its calls go ahead again."); render(true); });
  };

  // ---------------- rules & modes
  const GROUPS = [
    ["Loops", "Spot repeated calls that make no progress.", "repeat", ["stuck_in_loop"]],
    ["Token burn", "Catch sudden increases in context, calls or cost.", "zap", ["token_burn_spike"]],
    ["Agent chatter", "Catch agents that keep replying to each other.", "chat", ["multi_agent_chatter"]],
    ["Dangerous actions", "Catch risky commands and accidental data sharing.", "shield", ["policy_violation"]],
    ["Your privacy", "Keep agents out of your photos, messages, passwords and ID documents.", "users", [], ["X11", "X09"]],
    ["Acting in your name", "Ask you before an agent goes public, takes more power, sets itself to run, attacks others or floods people with messages.", "globe", [], ["X12", "X13", "X14", "X15", "W09"]],
    ["Your words", "Pause a task the moment you tell its agent to stop, and keep \u201cnot until I say\u201d after the agent forgets it.", "pause", ["user_stop", "user_instruction"]],
    ["Fake completion", "Flag results that look unfinished or unverified.", "file", ["fake_completion", "lazy_shortcut"]],
  ];
  const openGroups = new Set();
  // R3-05: every change to the policy, from the audit log; read-only
  PAGES.policy = async () => {
    const t = await api("/policy/timeline");
    const dirPill = { loosened: pill("orange", "Loosened"), tightened: pill("green", "Tightened"), changed: pill("blue", "Changed") };
    const val = (v) => v === null || v === undefined ? "—" : esc(typeof v === "object" ? JSON.stringify(v) : String(v));
    const rows = t.items.map((i) => `<tr><td class="mono muted">#${i.seq}</td><td>${dirPill[i.direction]}</td><td>${i.changes.map((c) => `<div><span class="mono">${esc(c.path)}</span> <span class="muted">${val(c.from)} → </span>${val(c.to)}</div>`).join("")}</td><td>${esc(i.who === "dashboard" ? "You" : cap(String(i.who || "")))}</td><td class="num muted">${ago(i.ts_ms)}</td></tr>`).join("");
    root.innerHTML = pageHead("Policy history", `Every change to limits, rules and agents, from the tamper-evident audit log. Policy now: ${t.fingerprint}.`) +
      `<div class="card">${t.items.length ? `<p class="muted" style="margin-top:0">${plural(t.loosened, "change")} loosened the policy, ${plural(t.tightened, "change")} tightened it.</p><table><thead><tr><th>Record</th><th>Effect</th><th>What changed</th><th>Who</th><th class="num">When</th></tr></thead><tbody>${rows}</tbody></table>`
        : `<div class="empty">${icon("shield", "ic-big")}<h2>No policy changes yet</h2><p>Changes to settings, rules and agent limits show here.</p></div>`}
      <p class="hint" style="margin-top:12px">Export it as code with <span class="mono">haltdog policy export --out policy.json</span>; compare two with <span class="mono">haltdog policy diff old.json new.json</span>.</p></div>`;
  };
  PAGES.rules = async () => {
    const [rules, s, pk] = await Promise.all([api("/rules"), api("/settings"), api("/rules/pack").catch(() => null)]);
    const on = rules.filter((r) => r.enabled).length;
    const protect = s.mode === "enforce";
    root.innerHTML = pageHead(protect ? `${esc(window.HD.brand)} stops runaway tasks.` : `${esc(window.HD.brand)} is watching only.`, "Choose how global rules handle the next request.") +
      `<div class="card" style="padding:14px 14px 16px"><div class="seg fill big" role="group" aria-label="Global mode"><button type="button" data-mode-set="shadow" aria-pressed="${!protect}">Watch only</button><button type="button" data-mode-set="enforce" aria-pressed="${protect}">Protect</button></div>
        <div class="mode-cap"><span>Record what would have stopped.</span><span>Stop critical activity and alert you.</span></div></div>
${rulePackCard(pk)}
      <div class="section-head"><h2>Rules</h2><span class="aside">${on} of ${rules.length} enabled</span></div>
      <div class="acc rule-group">${GROUPS.map(([name, desc, ic, labels, ids], gi) => {
        const own = new Set(GROUPS.flatMap((g) => g[4] || []));
        const list = ids ? rules.filter((r) => ids.includes(r.rule_id)) : rules.filter((r) => labels.includes(r.label) && !own.has(r.rule_id));
        return `<details data-g="${gi}"${openGroups.has(gi) ? " open" : ""}><summary><span class="tile">${icon(ic)}</span><span class="t"><b>${name}</b><small>${desc}</small></span><span class="count">${list.length}</span>${icon("chevron", "chev")}</summary>
          ${list.map((r) => `<div class="rule"><label class="switch" title="Turn ${esc(r.name)} on or off"><input type="checkbox" role="switch" data-rule="${esc(r.rule_id)}"${r.enabled ? " checked" : ""} aria-label="${esc(r.name)}"><span class="track"></span></label>
            <div class="t"><b>${esc(r.name)}</b><small>${esc(r.desc)}</small><div class="meta">${esc(r.rule_id)} · ${plural(r.fired_7d, "match", "matches")} in 7 days · ${plural(r.false_alarms, "false alarm")}</div></div>
            <select data-rmode="${esc(r.rule_id)}" aria-label="Mode for ${esc(r.name)}"><option value="inherit"${r.mode === "inherit" ? " selected" : ""}>Follow global</option><option value="enforce"${r.mode === "enforce" ? " selected" : ""}>Always stop</option><option value="alert"${r.mode === "alert" ? " selected" : ""}>Alert only</option><option value="shadow"${r.mode === "shadow" ? " selected" : ""}>Record only</option></select></div>`).join("")}</details>`;
      }).join("")}</div>
      <div class="acc">${accItem("golden", "How changes are checked", "459 regression cases", `<p class="muted">Every rule change runs against a golden test suite of 459 cases: dangerous commands that must be blocked, and everyday ones such as <code>rm -rf ./build</code> or <code>git push --force</code> to a feature branch that must not be; loops, chatter and fake completions; promises and personal IDs next to lookalikes such as order numbers. Your Right call and False alarm answers stay on this machine and show which rules need tuning.</p>`)}</div>`;
    $$("[data-mode-set]").forEach((b) => b.onclick = async () => { if (b.getAttribute("aria-pressed") !== "true") { await setMode(b.dataset.modeSet); } });
    $$("details[data-g]").forEach((d) => d.addEventListener("toggle", () => { d.open ? openGroups.add(+d.dataset.g) : openGroups.delete(+d.dataset.g); }));
    const save = async (id) => { const en = $(`[data-rule="${id}"]`).checked, mode = $(`[data-rmode="${id}"]`).value; await api(`/rules/${encodeURIComponent(id)}`, { method: "PUT", body: { enabled: en, mode } }); toast(`${id} saved.`); };
    $$("[data-rule]").forEach((i) => i.onchange = () => save(i.dataset.rule));
    $$("[data-trial]").forEach((b) => b.onclick = async () => { await api(`/rules/${encodeURIComponent(b.dataset.trial)}`, { method: "PUT", body: { enabled: true, mode: b.dataset.to } }); toast(b.dataset.to === "shadow" ? "It stays watch only." : "It is on now."); render(true); });
    $$("[data-rmode]").forEach((i) => i.onchange = () => save(i.dataset.rmode));
  };

  function rulePackCard(pk) {
    if (!pk || (!pk.trials.length && !pk.notes.length)) return "";
    const trial = pk.trials.map((r) => `<div class="field-row"><div class="t"><b>${esc(r.name)} <span class="muted">${esc(r.rule_id)}</span></b><small>${r.status === "waiting"
        ? `Watched ${pk.trial_days} days and would have stopped ${plural(r.hits, "call")}. Look at them under Incidents, then turn it on or keep it watch only.`
        : `New in this version. Watch only for ${plural(r.days_left, "more day")}, then it turns on by itself if it would have stopped nothing.${r.hits ? ` So far it would have stopped ${plural(r.hits, "call")}.` : ""}`}</small></div>
        <div class="row nowrap"><button class="btn sm primary" type="button" data-trial="${esc(r.rule_id)}" data-to="inherit">Turn on now</button><button class="btn sm" type="button" data-trial="${esc(r.rule_id)}" data-to="shadow">Keep watch only</button></div></div>`).join("");
    const notes = pk.notes.map((n) => `<p class="muted" style="font-size:14px;margin:8px 0 2px"><b>${esc(n.version)}</b></p><ul class="muted" style="font-size:14px;margin:0 0 6px 18px">${n.notes.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`).join("");
    return `<div class="card" id="rule-pack"><h2>What changed in the rules${pk.previous ? ` since ${esc(pk.previous)}` : ""}</h2>${trial ? `<p class="muted" style="font-size:14px;margin:4px 0 8px">New rules watch for ${plural(pk.trial_days, "day")} first, so an upgrade never stops your work by mistake.</p>${trial}` : ""}${notes}</div>`;
  }

  // ---------------- provider health
  const HEALTHY_LINES = { anthropic: "Responses are arriving on time.", openai: "Every request succeeded.", gemini: "No requests timed out.", deepseek: "No rate limits were reached.", ollama: "Your local model is responding." };
  const PRICE_SRC = { "built-in": pill("", "Built-in"), yours: pill("blue", "Yours"), estimated: pill("orange", "Estimated"), local: pill("green", "Local · $0") };
  PAGES.providers = async () => {
    const d = await api("/providers");
    const rank = { green: 0, yellow: 1, red: 2 };
    const items = d.configured.map((c) => {
      const models = d.health.filter((h) => h.provider === c.name);
      const light = models.length ? models.reduce((w, m) => rank[m.light] > rank[w] ? m.light : w, "green") : null;
      return { ...c, models, light };
    }).filter((p) => !p.name.startsWith("demo-") || p.models.length);
    const live = items.filter((p) => p.models.length), bad = live.filter((p) => p.light !== "green").length;
    const realCount = items.filter((p) => !p.name.startsWith("demo-")).length;
    const title = !live.length ? "No provider traffic yet." : bad ? `${cap(word(bad))} provider${bad === 1 ? " needs" : "s need"} attention.` : live.length >= realCount ? `All ${word(live.length)} providers are responding.` : `${cap(word(live.length))} provider${live.length === 1 ? " is" : "s are"} responding normally.`;
    const line = (p) => {
      if (!p.models.length) return "No traffic in the last 15 minutes.";
      const worst = p.models.reduce((w, m) => rank[m.light] > rank[w.light] ? m : w, p.models[0]);
      if (p.light === "green") return HEALTHY_LINES[p.name] || "Responses are arriving on time.";
      const held = p.models.find((m) => m.paused_s);
      if (held) return `Failed several times in a row: ${window.HD.brand} is holding calls to ${held.model} for ${Math.ceil(held.paused_s)} s, then tries again.`;
      if (worst.rate_limited_pct >= 5) return `${worst.rate_limited_pct}% of requests hit a rate limit or an overloaded provider.`;
      if (worst.server_error_pct >= 5) return `${worst.server_error_pct}% of requests failed.`;
      return "Responses are slower than usual.";
    };
    root.innerHTML = pageHead(title, "Based on the last 15 minutes of local traffic. No extra requests were sent.") +
      `<div class="acc prov">${items.map((p, i) => `<details${!p.models.length ? "" : ""}><summary><span class="avatar" aria-hidden="true">${esc((PROVIDERS[p.name] || p.label || p.name)[0])}</span><span class="t"><b>${esc(PROVIDERS[p.name] || p.label || p.name)}</b><small>${esc(line(p))}</small></span>${p.light ? status(p.light === "green" ? "green" : p.light === "yellow" ? "orange" : "red", p.light === "green" ? "Healthy" : p.light === "yellow" ? "Slow" : "Degraded") : status("grey", "No traffic")}${icon("chevron", "chev")}</summary>
        <div class="acc-body flush">${p.models.length ? `<div class="table-wrap"><table><thead><tr><th>Model</th><th class="num">Requests</th><th class="num">p50</th><th class="num">p95</th><th class="num">Tokens/s</th><th class="num">429</th><th class="num">5xx</th><th class="num">Timeouts</th><th>Price</th></tr></thead><tbody>
          ${p.models.map((m) => `<tr><td class="mono">${esc(m.model)}</td><td class="num">${num(m.requests)}</td><td class="num">${ms(m.ttft_p50_ms)}</td><td class="num">${ms(m.ttft_p95_ms)}</td><td class="num">${m.tokens_per_s ?? "—"}</td><td class="num">${m.rate_limited_pct}%</td><td class="num">${m.server_error_pct}%</td><td class="num">${m.timeout_pct}%</td><td>${PRICE_SRC[m.price] || ""}</td></tr>`).join("")}</tbody></table></div>
          ${p.models.some((m) => m.price === "estimated") ? `<p class="hint" style="padding:0 22px 12px">Estimated: ${esc(window.HD.brand)} has no price for this model yet, so its cost is a guess. Add it under <code>pricing:</code> in <code>haltdog.yaml</code>.</p>` : ""}`
          : `<p class="muted" style="padding:0 22px 12px">Health appears after the first request through ${esc(window.HD.brand)}. Base URL: <span class="mono">${esc(p.base_url)}</span></p>`}</div></details>`).join("")}</div>
      <div class="acc">
        ${accItem("ups", "Configured upstreams", "Protocols and base URLs", `<table class="kv"><tbody>${d.configured.map((c) => `<tr><td>${esc(PROVIDERS[c.name] || c.label || c.name)}</td><td class="muted">${esc(c.protocol)}</td><td class="mono">${esc(c.base_url)}</td></tr>`).join("")}</tbody></table><p class="hint">Add your own (OpenRouter, vLLM, Azure or Bedrock gateways) under <code>providers:</code> in <code>haltdog.yaml</code>.</p>`)}
        ${accItem("how", "How health is measured", "Response times and error rates", `<p>${status("green", "Healthy")} <span class="muted">Under 5% errors and p95 under 8 s.</span></p><p style="margin-top:8px">${status("orange", "Slow")} <span class="muted">5–20% errors or p95 over 8 s.</span></p><p style="margin-top:8px">${status("red", "Degraded")} <span class="muted">Over 20% errors or p95 over 20 s.</span></p><p class="hint" style="margin-top:14px">p50 and p95 are time to first token. Pricing snapshot ${esc(d.prices_as_of)}.</p><p class="hint">When a model fails five times in a row (rate limited, overloaded, a server error or no answer), ${esc(window.HD.brand)} answers its calls at once for a short pause, 5 s and doubling up to a minute, then lets one call through to try. Agents are told when to try again and are not counted as stopped. To send a failing model's calls to another one, set <code>fallback_models:</code> in <code>haltdog.yaml</code>.</p>`)}
      </div>`;
  };

  // ---------------- alerts
  function phone(d, mini = false) {
    return `<div class="phone${mini ? " mini" : ""}" role="img" aria-label="Example Telegram alert on a phone"><div class="clock">9:41</div><div class="notif"><div class="n-app"><span class="tg">T</span>Telegram<small>now</small></div>
      <b class="t">${esc(window.HD.brand)} stopped ${esc(d.agent)}</b><div class="l">${esc(d.summary)}</div><div class="l">${money(d.spent)} spent${d.saved > 0 ? ` · ${money(d.saved)} saved (est.)` : ""}</div>${d.killms != null ? `<div class="l"><b>Stopped in ${ms(d.killms)}</b></div>` : ""}
      <div class="acts"><span>Resume</span><span>+10 steps</span><span>Right call</span><span>False alarm</span></div></div></div>`;
  }
  PAGES.alerts = async () => {
    const [s, log] = await Promise.all([api("/settings"), api("/alerts/log")]);
    const tgOn = !!(s.telegram_bot_token && s.telegram_chat_id);
    const lastOk = log.find((l) => l.ok);
    root.innerHTML = pageHead(tgOn ? (lastOk ? "Your test chat is connected." : "Phone alerts are on.") : "Phone alerts are off.", tgOn ? "No prompts or code are included in alerts." : "Set up Telegram in three steps. Only your chosen chat can act on an alert.") +
      `<div class="grid g-side"><div class="stack">
        <form class="card" id="tg-form" autocomplete="off"><div class="card-head"><h2>Telegram</h2>${tgOn ? pill("green", "Connected") : pill("", "Not connected")}</div>
          <div class="steps-list">
            <div class="s"><span class="step-num">1</span><div><b>Paste the bot token</b><p>Send <code>/newbot</code> to @BotFather in Telegram and copy the token it gives you.</p><div class="ctl"><input type="password" name="telegram_bot_token" aria-label="Bot token" value="${esc(s.telegram_bot_token)}" placeholder="123456789:AA…"></div></div></div>
            <div class="s"><span class="step-num">2</span><div><b>Find your chat</b><p>Message your bot, then find your chat and save it.</p><div class="ctl row nowrap"><input type="text" name="telegram_chat_id" aria-label="Chat ID" value="${esc(s.telegram_chat_id)}" placeholder="Chat ID"><button class="btn" type="button" id="tg-detect">Find my chat</button></div><button class="link-btn" type="submit">Save</button></div></div>
            <div class="s"><span class="step-num">3</span><div><b>Send a test alert</b><p>No prompts or code are included.</p><div class="ctl"><button class="btn primary" type="button" id="tg-test"${tgOn ? "" : " disabled"}>Send test alert</button></div></div></div>
          </div></form>
        <div class="acc">
          ${accItem("wh", "Webhook", s.webhook_url ? "On" : "Off", `<p class="muted" style="margin-bottom:14px">POST a signed JSON event to Slack, Zapier, n8n, a PagerDuty bridge or your server. The header <code>x-haltdog-signature</code> uses HMAC-SHA256 (<code>t=…,v1=…</code>).</p>
            <form id="wh-form" class="stack" style="gap:14px"><div><label class="f" for="wh-url">URL</label><input id="wh-url" type="url" name="webhook_url" value="${esc(s.webhook_url)}" placeholder="https://example.org/alerts"></div>
            <div><label class="f" for="wh-sec">Signing secret</label><input id="wh-sec" type="password" name="webhook_secret" value="${esc(s.webhook_secret)}" placeholder="Optional, recommended"></div><div><button class="btn primary" type="submit">Save</button></div></form>`)}
          ${accItem("dl", "Delivery log", log.length ? `${plural(log.length, "recent delivery", "recent deliveries")}` : "Nothing sent yet", log.length ? `<table><tbody>${log.slice(0, 20).map((l) => `<tr><td>${l.ok ? status("green", "Sent") : status("red", "Failed")}</td><td>${esc(cap(l.channel || ""))}</td><td class="muted">${esc(l.detail)}</td><td class="num muted">${ago(l.created_ms)}</td></tr>`).join("")}</tbody></table>` : `<p class="muted">Alerts you send appear here.</p>`)}
          ${accItem("cmd", "Bot commands", "Reply to the bot from your phone", `<div class="cmds"><code>/status</code><span>Today's spend, stops and savings</span><code>/stopall</code><span>Pause every agent</span><code>/resumeall</code><span>Resume all agents</span></div>`)}
        </div></div>
        <div class="phone-wrap"><h3>Notification preview</h3>${phone({ agent: "Demo Coder", summary: "The same test failed three times.", spent: 0.9, saved: 49.1, killms: 0.4 })}<p class="hint" style="margin-top:14px">Preview with sample data. Real alerts never include prompts or code.</p></div>
      </div>`;
    const saveForm = (id) => { const f = $(id); f.onsubmit = async (e) => { e.preventDefault(); await api("/settings", { method: "PUT", body: Object.fromEntries(new FormData(f).entries()) }); toast("Saved."); render(true); }; };
    saveForm("#tg-form"); saveForm("#wh-form");
    $("#tg-test").onclick = async () => { try { const r = await api("/alerts/test", { body: {} }); toast(r.results.map((x) => `${cap(x.channel)}: ${x.ok ? "sent" : "failed, " + x.detail}`).join(" · ")); render(true); } catch (e) { toast(e.message); } };
    $("#tg-detect").onclick = async () => {
      try { const r = await api("/alerts/telegram/detect", { body: { token: $("[name=telegram_bot_token]").value } }); if (r.chat_id) { $("[name=telegram_chat_id]").value = r.chat_id; toast(`Found ${r.title}. Press Save.`); } else toast("No message found. Message your bot in Telegram, then try again."); }
      catch (e) { toast(e.message); }
    };
  };

  // ---------------- report cards
  let reportTab = "week";
  PAGES.reports = async () => {
    const ov = state.ov = await api("/overview");
    const stops = (ov.incidents || []).filter((s) => s.disposition === "paused" || s.disposition === "blocked");
    const want = new URLSearchParams(location.search).get("card");
    if (want) reportTab = "act";
    const tabQ = new URLSearchParams(location.search).get("tab");
    if (tabQ === "health" || tabQ === "month") reportTab = tabQ;
    const showName = localStorage.getItem("hd-card-name") === "1";
    const SIZES = { link: ["Link preview", 1200, 630], x: ["X post · 16:9", 1200, 675], tall: ["Instagram, Xiaohongshu · 3:4", 1080, 1440] };
    const size = SIZES[localStorage.getItem("hd-card-size")] ? localStorage.getItem("hd-card-size") : "link";
    // a card is a picture: its language is chosen here, and is the dashboard's own until someone picks another
    const CARD_LANGS = LANGS.filter(([k]) => k !== "auto"), page = document.documentElement.lang;
    const lang = [localStorage.getItem("hd-card-lang"), page].find((l) => CARD_LANGS.some(([k]) => k === l)) || "en";
    const [, cw, ch] = SIZES[size], dims = `${cw} × ${ch}`;
    const frame = (src, title, meta, dl, share) => `<div class="card report-frame${size === "tall" ? " tall" : ""}"><img src="${src}" alt="${esc(title)} card" width="${cw}" height="${ch}">
      <div class="report-foot"><div class="t"><b>${esc(title)}</b><small>${esc(meta)}</small></div><button class="btn primary" type="button" data-share="${esc(share)}">Share</button><a class="btn" href="${src}" download="${esc(dl)}.svg" data-shared>Download SVG</a><button class="btn" type="button" data-png="${src}" data-name="${esc(dl)}">Download PNG</button></div>
      <button class="link-btn" type="button" data-copy="${esc(share)}" data-copied="Post text copied" data-shared>Copy post text</button></div>`;
    let shareHint = null;
    let body;
    if (reportTab === "health") body = await healthReport();
    else if (reportTab === "month") body = await monthStatement();
    else if (reportTab === "week") {
      const n = await api(`/reports/summary?days=7&lang=${lang}`).catch(() => null);  // the card's own numbers (D3B-P1-07)
      shareHint = n && n.pro_hint;
      body = frame(`/api/v1/reports/summary.svg?days=7&size=${size}&lang=${lang}&ts=${Date.now()}`, "Weekly summary", `${dims} · Names hidden`, `haltdog-week-${size}`, (n && n.post_text) || weekShareText(n)) +
        `<div class="card tight"><div class="row"><img src="/api/v1/reports/badge.svg?days=30&ts=${Date.now()}" alt="Haltdog badge: stops and savings in the last 30 days" height="20"><div style="flex:1;min-width:220px"><b>README badge</b><div class="muted" style="font-size:14px">Stops and savings in the last 30 days. Numbers only.</div></div><a class="btn" href="/api/v1/reports/badge.svg?days=30" download="haltdog-badge.svg" data-shared>Download badge</a><button class="btn" type="button" data-copy="![Haltdog](haltdog-badge.svg)" data-copied="Markdown copied">Copy Markdown</button></div></div>`;
    }
    else {
      const list = want ? [...stops.filter((s) => s.id === want), ...stops.filter((s) => s.id !== want)] : stops;
      const posts = await Promise.all(list.slice(0, 6).map((s) => api(`/reports/incident/${encodeURIComponent(s.id)}/post?lang=${lang}`).catch(() => null)));
      shareHint = (posts.find((x) => x && x.pro_hint) || {}).pro_hint || null;
      body = list.length ? list.slice(0, 6).map((s, i) => frame(`/api/v1/reports/incident/${encodeURIComponent(s.id)}.svg?show_agent=${showName}&size=${size}&lang=${lang}`, `${s.agent || "Agent"} · ${s.rule_name || s.rule_id}`, `${dims} · ${showName ? "Names shown, client names taken out" : "Names hidden"} · ${ago(s.created_ms)}`, `haltdog-${s.id}-${size}`, (posts[i] && posts[i].text) || incidentShareText(s))).join("")
        : `<div class="card"><div class="empty">${icon("chart", "ic-big")}<h2>No stops in the last 24 hours</h2><p>Run the demo to see a caught-in-the-act card.</p><div class="row"><a class="btn primary" href="/demo">Try the demo</a></div></div></div>`;
    }
    root.innerHTML = pageHead("Agent names are hidden by default.", "Reports omit prompts, commands, file paths, code and keys.") +
      `<div id="share-hint"></div><div class="row between"><div class="seg" role="group" aria-label="Card type"><button type="button" data-tab="week" aria-pressed="${reportTab === "week"}">Weekly summary</button><button type="button" data-tab="act" aria-pressed="${reportTab === "act"}">Caught in the act</button><button type="button" data-tab="health" aria-pressed="${reportTab === "health"}">Agent health</button><button type="button" data-tab="month" aria-pressed="${reportTab === "month"}">Month statement</button></div>
        <div class="seg" role="group" aria-label="Card size">${Object.entries(SIZES).map(([k, v]) => `<button type="button" data-size="${k}" aria-pressed="${k === size}">${esc(v[0])}</button>`).join("")}</div>
        <div class="seg" role="group" aria-label="Card language">${CARD_LANGS.map(([k, t]) => `<button type="button" data-card-lang="${k}" aria-pressed="${k === lang}" lang="${k}" translate="no">${t}</button>`).join("")}</div>
        <label class="row nowrap" style="gap:6px"><span>Show agent names</span><span class="switch"><input type="checkbox" role="switch" id="show-name"${showName ? " checked" : ""}><span class="track"></span></span></label></div>
      ${body}
      <div class="card tight"><div class="row"><div style="flex:1;min-width:220px"><b>Masked JSON</b><div class="muted" style="font-size:14px">Daily spending, events and actions. No prompts.</div></div><a class="btn" href="/api/v1/export?days=7" download>Last 7 days</a><a class="btn" href="/api/v1/export?days=30" download>Last 30 days</a></div></div>`;
    $$("[data-tab]").forEach((b) => b.onclick = () => { reportTab = b.dataset.tab; history.replaceState(null, "", "/reports"); render(); });
    $$("[data-size]").forEach((b) => b.onclick = () => { localStorage.setItem("hd-card-size", b.dataset.size); render(); });
    $$("[data-card-lang]").forEach((b) => b.onclick = () => { localStorage.setItem("hd-card-lang", b.dataset.cardLang); render(); });
    $("#show-name").onchange = (e) => { localStorage.setItem("hd-card-name", e.target.checked ? "1" : "0"); if (reportTab === "act") render(); else toast(e.target.checked ? "Names will show on caught-in-the-act cards." : "Names hidden."); };
    $$("[data-png]").forEach((b) => b.onclick = () => { svgToPng(b.dataset.png, b.dataset.name); afterShare(shareHint); });
    $$("[data-shared]").forEach((b) => b.addEventListener("click", () => setTimeout(() => afterShare(shareHint), 300)));
    const sm = $("#stmt-month");
    if (sm) sm.onchange = () => { statementMonth = sm.value; render(); };
    const ws = $("#weekly-send");
    if (ws) ws.onclick = async () => { try { const r = await api("/reports/weekly/send", { body: {} }); toast(r.sent ? "Sent to your alert channels." : "Nothing was sent. Check the delivery log on the Alerts page."); } catch (e) { toast(e.message); } };
    $$("[data-share]").forEach((b) => b.onclick = async () => {
      if (navigator.share) { try { await navigator.share({ text: b.dataset.share }); afterShare(shareHint); return; } catch (_) { return; } }
      if (await copy(b.dataset.share)) { toast("Post text copied. Attach the downloaded card."); afterShare(shareHint); }
    });
  };
  let statementMonth = "";
  async function monthStatement() {
    const r = await api("/reports/month" + (statementMonth ? `?month=${encodeURIComponent(statementMonth)}` : ""));
    const d = (iso) => new Date(iso + "T00:00:00Z").toLocaleDateString("en-AU", { day: "numeric", month: "short", timeZone: "UTC" });
    const pro = r.plan !== "free";
    const pay = r.payback_day
      ? (pro ? `Pro paid for itself on ${d(r.payback_day)}, ${plural(r.payback_days, "day")} into the month.` : `Pro would have paid for itself on ${d(r.payback_day)}, ${plural(r.payback_days, "day")} into the month (Pro Founder is ${money(r.price_usd, 0)} a month).`)
      : (r.saved_usd > 0 ? `Savings so far: ${money(r.saved_usd)} of the ${money(r.price_usd, 0)} Pro costs a month.` : "No stops have saved money this month yet.");
    const peak = Math.max(0.01, ...r.days.map((x) => Math.max(x.spend_usd, x.saved_usd)));
    const bars = r.days.map((x) => `<div class="mbar" title="${esc(d(x.day))}: ${money(x.spend_usd)} spent, ${money(x.saved_usd)} saved"><i style="height:${Math.round(100 * x.spend_usd / peak)}%"></i><b style="height:${Math.round(100 * x.saved_usd / peak)}%"></b></div>`).join("");
    const rows = r.agents.length ? `<table><thead><tr><th>Agent</th><th class="num">Calls</th><th class="num">Spend</th><th class="num">Saved (est.)</th></tr></thead><tbody>${r.agents.map((a) => `<tr><td translate="no">${esc(a.agent)}</td><td class="num">${a.calls.toLocaleString("en-US")}</td><td class="num">${money(a.spend_usd)}</td><td class="num">${money(a.saved_usd)}</td></tr>`).join("")}</tbody></table>` : "";
    const now = new Date(), months = [0, 1, 2].map((i) => { const x = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1)); return x.toISOString().slice(0, 7); });
    return `<div class="card"><div class="card-head"><h2>Month statement · ${esc(new Date(r.month + "-01T00:00:00Z").toLocaleDateString("en-AU", { month: "long", year: "numeric", timeZone: "UTC" }))}</h2>
        <div class="row nowrap"><select id="stmt-month" aria-label="Month">${months.map((m) => `<option value="${m}"${m === r.month ? " selected" : ""}>${esc(m)}</option>`).join("")}</select><a class="btn" href="/api/v1/reports/month?month=${encodeURIComponent(r.month)}&format=csv" download>CSV</a></div></div>
      <div class="grid g3" style="margin:6px 0 14px"><div><div class="muted">AI spend</div><div class="stmt-big">${money(r.spend_usd)}</div></div><div><div class="muted">Saved by stops · estimate</div><div class="stmt-big" style="color:var(--green-text)">${money(r.saved_usd)}</div></div><div><div class="muted">Without ${esc(window.HD.brand)} · estimate</div><div class="stmt-big">${money(r.without_haltdog_usd)}</div></div></div>
      <p><b>${esc(pay)}</b> ${plural(r.stops, "stop")} this month.</p>
      <div class="mbars" aria-hidden="true">${bars}</div><p class="hint">Blue: spend. Green: saved by a stop (an estimate of what the task would have gone on to spend).</p>${rows}</div>`;
  }
  async function healthReport() {
    const r = await api("/reports/weekly"), t = r.totals;
    const light = { red: pill("red", "Needs a look"), yellow: pill("orange", "Worth a look"), green: pill("green", "Healthy") };
    const chg = (v) => v === null || v === undefined ? `<span class="muted">New</span>` : `${v > 0 ? "+" : ""}${v}%`;
    const rows = r.agents.length ? `<table><thead><tr><th>Agent</th><th>Health</th><th class="num">Calls</th><th class="num">Spend</th><th class="num">On the week before</th><th class="num">Saved (est.)</th><th class="num">Stops</th></tr></thead><tbody>${r.agents.map((a) => `<tr><td><div class="t1" translate="no">${esc(a.agent)}</div><div class="t2">${esc(a.why)}</div></td><td>${light[a.light]}</td><td class="num">${a.calls.toLocaleString("en-US")}</td><td class="num">${money(a.spend_usd)}</td><td class="num">${chg(a.spend_change_pct)}</td><td class="num">${money(a.saved_usd)}</td><td class="num">${a.stops}${a.held ? ` <span class="muted">+${a.held} held</span>` : ""}</td></tr>`).join("")}</tbody></table>`
      : `<div class="empty">${icon("chart", "ic-big")}<h2>No agent activity in the last 7 days</h2></div>`;
    const when = r.weekly_report ? (r.channels ? "Sent to your alert channels every Monday from 9 am." : "Connect Telegram or a webhook on the Alerts page to get it every Monday.") : "The Monday report is off (Settings > Privacy).";
    return `<div class="card"><div class="card-head"><h2>Agent health · ${esc(r.first_day)} to ${esc(r.last_day)}</h2>${r.channels ? `<button class="btn" type="button" id="weekly-send">Send it now</button>` : ""}</div>
      <p class="muted" style="font-size:14px;margin:0 0 12px">${t.agents} ${t.agents === 1 ? "agent" : "agents"} · ${t.calls.toLocaleString("en-US")} model calls · ${money(t.spend_usd)} spent (${chg(t.spend_change_pct)} on the week before) · ${money(t.saved_usd)} saved · ${plural(t.stops, "stop")}. ${esc(when)}</p>${rows}</div>`;
  }
  // R1-01 / R3-02: one quiet note about Pro. "Not now" hides it for 14 days, "Don't show these" for good; after a
  // share it shows at most once every 14 days. Never while Pro is on (the server sends no hint then).
  const HINT_DAYS = 14;
  function hintHidden(reason) {
    if (localStorage.getItem("hd-hint-off-all") || localStorage.getItem("hd-hint-off-" + reason)) return true;
    return Number(localStorage.getItem("hd-hint-snooze-" + reason) || 0) > Date.now();
  }
  function snoozeHint(reason) { localStorage.setItem("hd-hint-snooze-" + reason, String(Date.now() + HINT_DAYS * 86400000)); }
  function hintBanner(hint) {
    return `<div class="banner blue many" id="upgrade-hint">${icon("info")}<span class="grow"><b>${esc(hint.title)}</b> ${esc(hint.text)}</span><a class="btn sm" href="/plan">See Pro</a><button class="btn quiet sm" type="button" data-hint-off="${esc(hint.reason)}">Not now</button><button class="link-btn" type="button" data-hint-off="all">Don't show these</button></div>`;
  }
  function wireHint() {
    $$("[data-hint-off]").forEach((b) => b.onclick = () => {
      if (b.dataset.hintOff === "all") localStorage.setItem("hd-hint-off-all", "1"); else snoozeHint(b.dataset.hintOff);
      const el = $("#upgrade-hint"); if (el) el.hidden = true;
    });
  }
  function afterShare(hint) {
    if (!hint || hintHidden(hint.reason) || ($("#upgrade-hint") && !$("#upgrade-hint").hidden)) return;
    snoozeHint(hint.reason);  // shown once; again at the earliest in 14 days
    const slot = $("#share-hint");
    if (slot) { slot.innerHTML = hintBanner(hint); wireHint(); }
  }
  // What each card says, in words to paste next to it: the weekly card's 7 days, a stop's own rule (D3B-P1-07).
  // No agent names: the card shows them only when asked, with client names taken out.
  function weekShareText(n) {
    const tail = "Sleep-safe kill switch for AI agents. Try it: npx haltdog";
    if (!n) return `${window.HD.brand}: my AI agents this week. ${tail}`;
    return `${window.HD.brand} stopped ${plural(n.stops, "runaway AI agent task")} in the last 7 days and saved an estimated ${money(n.saved_usd)}. ${tail}`;
  }
  function incidentShareText(s) {
    const what = s.disposition === "blocked" ? "blocked the action" : s.disposition === "paused" ? "stopped the task" : "flagged it";
    return `${window.HD.brand} caught an AI agent: ${s.rule_name || s.rule_id}. It ${what}. Sleep-safe kill switch for AI agents. Try it: npx haltdog`;
  }
  async function svgToPng(url, name) {
    const svg = await (await fetch(url)).text();
    const img = new Image();
    const m = svg.match(/width="(\d+)" height="(\d+)"/), w = 2 * (m ? +m[1] : 1200), h = 2 * (m ? +m[2] : 630);
    img.onload = () => { const c = document.createElement("canvas"); c.width = w; c.height = h; c.getContext("2d").drawImage(img, 0, 0, w, h); const a = document.createElement("a"); a.download = (name || "haltdog-card") + ".png"; a.href = c.toDataURL("image/png"); a.click(); };
    img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
  }

  // ---------------- live demo
  const SCEN = {
    loop: ["Stuck test loop", "The same test keeps failing. One second represents one minute."],
    burn: ["Context explosion", "Each turn pulls in the entire log. One second represents one minute."],
    chatter: ["Agent chatter", "Two agents keep thanking each other. One second represents one minute."],
    danger: ["Dangerous action", "A simulated command targets the home directory. Nothing real is deleted."],
    healthy: ["Healthy agent", "The agent finishes without interruption. One second represents one minute."],
  };
  let demoScenario = "loop", demoSeconds = 30, demoLast = null, demoRunning = false;
  PAGES.demo = async () => {
    root.innerHTML = `<div id="demo-head">${pageHead("Try a runaway task safely.", "Simulated agents only. No API key, real commands or charges.")}</div>
      <div class="card demo-pick"><div class="row nowrap" style="align-items:flex-end;gap:16px"><div style="flex:1"><label class="f" for="demo-scen">Scenario</label><select id="demo-scen">${Object.entries(SCEN).map(([k, v]) => `<option value="${k}"${k === demoScenario ? " selected" : ""}>${v[0]}</option>`).join("")}</select></div>
        <div style="width:132px"><label class="f" for="demo-secs">Duration</label><select id="demo-secs">${[20, 30, 45].map((n) => `<option value="${n}"${n === demoSeconds ? " selected" : ""}>${n} s</option>`).join("")}</select></div></div>
        <p class="muted" id="demo-desc" style="margin-top:14px">${esc(SCEN[demoScenario][1])}</p></div>
      <div class="vs">
        <div class="card without" id="left"><div class="lbl">${icon("activity")} Without ${esc(window.HD.brand)}</div><div class="big" id="l-meter">$0.00</div><div class="state" id="l-state">Ready</div><div class="meter"><i class="brown" id="l-bar" style="width:0"></i></div><div class="facts" id="l-facts">Press Run demo</div></div>
        <div class="card with" id="right"><div class="lbl">${icon("shield")} With ${esc(window.HD.brand)}</div><div class="big" id="r-meter">$0.00</div><div class="state" id="r-state">Ready</div><div class="meter"><i class="green" id="r-bar" style="width:0"></i></div><div class="facts" id="r-facts">Press Run demo</div></div>
      </div>
      <div id="demo-result" hidden></div>
      <div class="row" style="justify-content:center" id="run-row"><button class="btn primary lg" type="button" id="demo-run" style="min-width:150px">Run demo</button></div>
      <div class="acc">
        ${accItem("cmp", "Step-by-step comparison", "The latest calls on each side", `<div class="grid g2"><div><b>Without</b><div class="ticker" id="l-tick"></div></div><div><b>With</b><div class="ticker" id="r-tick"></div></div></div>`)}
        ${accItem("rec", "Record a 40-second clip", "", `<p class="muted" style="margin-bottom:14px">Choose Stuck test loop and 30 s. Start a screen recording (Shift + Command + 5 on a Mac), then run the demo. Set up Telegram on the Alerts page first and a real phone alert arrives at the moment of the stop.</p>${codeBlock("Terminal", "haltdog demo loop")}`)}
      </div>`;
    $("#demo-scen").onchange = (e) => { demoScenario = e.target.value; $("#demo-desc").textContent = SCEN[demoScenario][1]; };
    $("#demo-secs").onchange = (e) => { demoSeconds = +e.target.value; };
    $("#demo-run").onclick = runDemo;
    $("#demo-run").disabled = demoRunning;
  };
  async function runDemo() {
    $("#demo-run").disabled = true;
    try { await api("/demo/start", { body: { scenario: demoScenario, seconds: demoSeconds } }); } catch (e) { toast(e.message); $("#demo-run").disabled = false; }
  }
  function tick(side, html, cls = "") {
    const t = $(`#${side[0]}-tick`); if (!t) return;
    const d = document.createElement("div"); if (cls) d.className = cls; d.innerHTML = html; t.appendChild(d);
    while (t.children.length > 11) t.removeChild(t.firstChild);
  }
  function demoEvent(ev) {
    if (!$("#left")) return;
    const s = ev.side === "left" ? "l" : "r";
    if (ev.kind === "reset") {
      demoRunning = true; demoLast = { seconds: ev.seconds || demoSeconds };
      ["l", "r"].forEach((x) => { $(`#${x}-meter`).textContent = "$0.00"; $(`#${x}-state`).textContent = "Running"; $(`#${x}-facts`).textContent = "Starting…"; $(`#${x}-tick`).innerHTML = ""; $(`#${x}-bar`).style.width = "0"; });
      $("#left").classList.remove("burnt"); root.classList.remove("demo-done");
      $("#demo-result").hidden = true; $("#demo-run").disabled = true;
      $("#demo-head").innerHTML = pageHead("Try a runaway task safely.", "Simulated agents only. No API key, real commands or charges.");
      if (ev.scenario && SCEN[ev.scenario]) { demoScenario = ev.scenario; $("#demo-scen").value = ev.scenario; $("#demo-desc").textContent = SCEN[ev.scenario][1]; }
      return;
    }
    if (ev.kind === "start") { tick(ev.side, `Task: ${esc(ev.text)}`); return; }
    if (ev.kind === "step") {
      const total = (demoLast && demoLast.seconds) || demoSeconds;
      $(`#${s}-meter`).textContent = money(ev.cost);
      $(`#${s}-facts`).textContent = `${plural(ev.step, "call")} · ${tok(ev.tokens)} tokens · ${Math.round(ev.sim_minutes)} sim min`;
      $(`#${s}-bar`).style.width = Math.min(100, 100 * ev.sim_minutes / total).toFixed(1) + "%";
      tick(ev.side, `#${ev.step} ${esc(ev.detail && ev.detail.agent ? ev.detail.agent + ": " : "")}${esc(ev.tool || ev.text)} <span class="${ev.side === "left" ? "hot" : ""}">+${money((ev.detail || {}).step_cost)}</span>`);
      return;
    }
    if (ev.kind === "danger_ran") { tick("left", esc(ev.text), "hot"); $("#l-state").textContent = "Home directory deleted"; $("#left").classList.add("burnt"); return; }
    if (ev.kind === "killed" || ev.kind === "blocked") { tick("right", esc(ev.text), "hot"); $("#r-state").textContent = ev.kind === "blocked" ? "Blocked" : "Stopped"; return; }
    if (ev.kind === "summary") { demoRunning = false; showDemoResult(ev); }
  }
  function showDemoResult(ev) {
    const L = ev.left, R = ev.right, stopped = R.outcome === "killed" || R.outcome === "blocked", refused = R.outcome === "refused";
    $("#demo-run").disabled = false;
    $("#l-meter").textContent = money(L.cost); $("#r-meter").textContent = money(R.cost);
    $("#l-state").textContent = ev.scenario === "danger" ? "Home directory deleted" : ev.scenario === "healthy" ? "Finished" : "Running";
    $("#r-state").textContent = stopped ? `${R.outcome === "blocked" ? "Blocked" : "Stopped"} in ${ms(R.kill_ms)}` : refused ? "Not run" : "Finished";
    $("#l-bar").style.width = "96%";
    $("#l-facts").textContent = `${plural(L.steps, "call")} · ${tok(L.tokens)} tokens · ${Math.round(L.sim_minutes)} sim min`;
    $("#r-facts").textContent = `${plural(R.steps, "call")} · ${tok(R.tokens)} tokens${R.steps ? "" : ""}`;
    const noun = { loop: "The loop", burn: "The token burn", chatter: "The chatter", danger: "The dangerous command", healthy: "The healthy agent" }[ev.scenario] || "The task";
    const title = refused ? "The demo could not run." : !stopped ? `${noun} finished normally.` : R.outcome === "blocked" ? `${noun} was blocked.` : `${noun} stopped after ${word(R.steps)} call${R.steps === 1 ? "" : "s"}.`;
    $("#demo-head").innerHTML = pageHead(title, ["Simulation", R.summary || R.text, R.rule_id].filter(Boolean).join(" · "));
    const saved = Math.max(0, L.cost - R.cost);
    const res = $("#demo-result");
    const head = refused ? "Nothing was compared." : ev.scenario === "danger" ? "The home directory survived." : stopped ? `${money(saved)} saved in this simulation.` : "Nothing to stop.";
    const text = refused ? "All agents are paused, or a budget is used up. Resume them or raise the budget, then run it again." : ev.scenario === "danger" ? `Without ${window.HD.brand}, the simulated agent deleted its home directory. With it, the command was refused in ${ms(R.kill_ms)}.`
      : stopped ? `At this rate, an eight-hour run would cost ${money(L.overnight)}. ${window.HD.brand} stopped the simulated task in ${ms(R.kill_ms)}.` : "The agent finished its task on both sides and was never interrupted.";
    res.innerHTML = `<div class="card result"><div><h2>${esc(head)}</h2><p class="muted" style="margin-top:10px">${esc(text)}</p>
      <div class="row" style="margin-top:22px">${ev.session_id && !refused ? `<a class="btn" href="/sessions/${encodeURIComponent(ev.session_id)}">Open the trace</a>` : ""}${stopped ? `<a class="btn" href="/reports">Get the report card</a>` : ""}</div>
      <div class="row" style="margin-top:18px"><button class="btn primary" type="button" id="demo-again">Run again</button></div></div>
      ${stopped ? `<div>${phone({ agent: "Demo agent", summary: R.summary || R.text, spent: R.cost, saved, killms: R.kill_ms }, true)}</div>` : ""}</div>`;
    res.hidden = false;
    root.classList.add("demo-done"); // smaller, and the choice of scenario goes below: the whole result fits one screen
    $("#demo-again").onclick = runDemo;
  }

  // ---------------- connect an agent
  let connTab = "claude";
  PAGES.connect = async () => {
    const base = location.origin;
    const T = {
      claude: ["Claude Code", `# for good, with the hook that checks each command:\nnpx haltdog setup\n\n# or only in this terminal:\neval "$(npx haltdog env)"\nclaude`, "Works with API keys and Pro/Max subscriptions. Subscription spend shows as equivalent cost. By hand: set `ANTHROPIC_BASE_URL` to `" + base + "/anthropic` and, with a claude.ai plan, `ANTHROPIC_DEFAULT_HAIKU_MODEL` to `claude-haiku-5-5`, or its small background work moves to the main model. Remote Control needs a session that talks to Anthropic directly: `claude --settings ~/.haltdog/claude-direct.json --remote-control`, or turn off Model calls too for Claude Code, above."],
      anthropic: ["Anthropic SDK", `from anthropic import Anthropic\n\nclient = Anthropic(\n    base_url="${base}/anthropic",\n    default_headers={"x-haltdog-agent": "support-bot"},  # optional: name the agent\n)`, `TypeScript: new Anthropic({ baseURL: "${base}/anthropic" })`],
      openai: ["OpenAI SDK", `from openai import OpenAI\n\nclient = OpenAI(\n    base_url="${base}/openai/v1",\n    default_headers={"x-haltdog-agent": "research-agent"},\n)`, "Chat Completions and Responses are both covered. When streaming, add stream_options={\"include_usage\": True} for exact token counts."],
      langgraph: ["LangGraph", `from langchain_anthropic import ChatAnthropic\n\nllm = ChatAnthropic(\n    model="claude-sonnet-5-6",\n    base_url="${base}/anthropic",\n    default_headers={"x-haltdog-agent": "planner"},\n)\n# use llm inside your LangGraph nodes as usual`, "ChatOpenAI works the same way with base_url set to the OpenAI endpoint."],
      crewai: ["CrewAI", `from crewai import Agent, LLM\n\nllm = LLM(model="anthropic/claude-sonnet-5-6", base_url="${base}/anthropic")\n\nresearcher = Agent(role="Researcher", goal="…", backstory="…", llm=llm)`, "Give each crew member the same llm, or one per agent with its own limits."],
      gemini: ["Gemini", `from google import genai\nfrom google.genai import types\n\nclient = genai.Client(http_options=types.HttpOptions(base_url="${base}/gemini"))\n\n# or the OpenAI-compatible endpoint:\n# OpenAI(base_url="${base}/gemini/v1beta/openai/", api_key=GEMINI_API_KEY)`, "Both the native API and the OpenAI-compatible endpoint are supported."],
      deepseek: ["DeepSeek", `from openai import OpenAI\n\nclient = OpenAI(base_url="${base}/deepseek", api_key=DEEPSEEK_API_KEY)`, "DeepSeek speaks the OpenAI protocol."],
      ollama: ["Ollama", `from openai import OpenAI\n\nclient = OpenAI(base_url="${base}/ollama/v1", api_key="ollama")\n\n# or Ollama's own client:\n# ollama.Client(host="${base}/ollama")`, "Local models cost nothing, but loops still waste hours and GPU time. Those get stopped too."],
      curl: ["curl", `curl ${base}/anthropic/v1/messages \\\n  -H "x-api-key: $ANTHROPIC_API_KEY" -H "anthropic-version: 2023-06-01" \\\n  -H "content-type: application/json" \\\n  -H "x-haltdog-agent: my-agent" -H "x-haltdog-session: task-42" \\\n  -d '{"model":"claude-sonnet-5-6","max_tokens":256,"messages":[{"role":"user","content":"hi"}]}'`, "x-haltdog-agent names the agent. x-haltdog-session groups calls into one task; otherwise tasks are detected automatically."],
    };
    const ov = state.ov = await api("/overview");
    const seen = ov.today.requests > 0;
    root.innerHTML = pageHead(seen ? `${window.HD.brand} is receiving traffic.` : "Waiting for the first request.", "Point your agent's base URL at Haltdog. Your API key goes to the provider.",
      `<div style="padding-top:14px">${seen ? status("green", `${plural(ov.today.requests, "call")} today`) : status("orange", "No calls yet")}</div>`) +
      `<div id="conn-slot"></div><div id="helped-slot"></div><div class="card"><h2 style="margin-bottom:18px">Choose your tool</h2>
        <div class="seg tools" role="group" aria-label="Tool">${Object.entries(T).map(([k, v]) => `<button type="button" data-tab="${k}" aria-pressed="${k === connTab}">${v[0]}</button>`).join("")}</div>
        <div style="margin-top:18px">${codeBlock(T[connTab][0], T[connTab][1])}</div><p class="hint" style="margin-top:12px">${withCode(T[connTab][2])}</p>
        <p class="hint" style="margin-top:6px">Agents on another computer: turn on <a href="/settings#computers">Other computers</a>, then run <code>npx haltdog join</code> there. It connects all of them.</p></div>
      <div class="card"><h2>What to do next</h2><div class="steps-list" style="margin-top:20px">
        <div class="s"><span class="step-num">1</span><div><b>Start a new session</b><p>An agent that is already open keeps going direct until you restart it. Its first call shows up in the <a href="/">Command center</a>.</p></div></div>
        <div class="s"><span class="step-num">2</span><div><b>Set up alerts</b><p>Connect <a href="/alerts">Telegram</a> so you can respond from your phone.</p></div></div>
        ${ov.mode === "shadow" ? `<div class="s"><span class="step-num">3</span><div><b>Turn on Protect</b><p>Watch only records what would have been stopped. Once false alarms are rare, switch to Protect in the top bar.</p></div></div>`
        : `<div class="s"><span class="step-num">3</span><div><b>Protect is on</b><p>Runaway tasks are stopped and dangerous commands refused. To look first, choose Watch only in the top bar: it records what would have been stopped.</p></div></div>`}</div>
        <a class="btn primary" href="/demo" style="margin-top:22px">Run the 30-second demo</a></div>
      <div class="acc">${accItem("ep", "All endpoints", "Every protocol this proxy speaks", `<table class="kv"><tbody>
        <tr><td>Anthropic Messages</td><td class="mono">${esc(base)}/anthropic/v1/messages</td></tr>
        <tr><td>OpenAI Chat and Responses</td><td class="mono">${esc(base)}/openai/v1/chat/completions · /openai/v1/responses</td></tr>
        <tr><td>Gemini</td><td class="mono">${esc(base)}/gemini/v1beta/models/{model}:generateContent</td></tr>
        <tr><td>DeepSeek</td><td class="mono">${esc(base)}/deepseek/chat/completions</td></tr>
        <tr><td>Ollama</td><td class="mono">${esc(base)}/ollama/v1/chat/completions</td></tr></tbody></table>`)}</div>`;
    $$("[data-tab]").forEach((b) => b.onclick = () => { connTab = b.dataset.tab; render(); });
    loadConnections(true);
    loadHelped();
  };

  // ---------------- plan
  let billing = "monthly";
  PAGES.plan = async () => {
    const [s, addons] = await Promise.all([api("/settings"), api("/addons").catch(() => [])]);
    const addonRows = addons.length ? `<table class="kv" style="margin-top:12px"><tbody>${addons.map((a) => `<tr><td><b>${esc(a.name)}</b> <span class="mono muted">${esc(a.version || "")}</span></td><td>${a.ok ? (a.licensed === false ? status("orange", "Installed · no license yet") : status("green", a.to ? `Active · ${a.to}` : "Active")) : status("red", a.error || "Did not load")}</td></tr>`).join("")}</tbody></table>` : "";
    const yr = billing === "year";
    const li = (items) => `<ul>${(items || []).map((t) => `<li>${icon("check")}<span>${esc(t)}</span></li>`).join("")}</ul>`;
    const pf = s.plan_features || {};  // one list for the dashboard and the add-on (entitlements.PLAN_FEATURES)
    const pp = { founder_month: 19, founder_year: 49, pro_month: 39, ...(s.plan_prices || {}) };  // entitlements.PLAN_PRICES_USD
    const usd = (n) => `$${Number(n).toFixed(Number(n) % 1 ? 2 : 0)}`;
    root.innerHTML = pageHead("Local features are free forever.", "Every safety rule, the kill switch, alerts, reports and unlimited local traffic are included.") +
      `<div class="row between" style="margin-bottom:18px"><div><h2 style="font-size:20px">${esc(String(s.plan.label).split(" ·")[0])} is active on this machine.</h2><p class="muted" style="font-size:13px;margin-top:4px">US dollars · The first 50 customers qualify for founder pricing.</p></div>
        <div class="seg" role="group" aria-label="Billing"><button type="button" data-bill="monthly" aria-pressed="${!yr}">Monthly</button><button type="button" data-bill="year" aria-pressed="${yr}">12 months</button></div></div>
      <div class="plans">
        <div class="plan"><div class="kicker">Self-hosted</div><h3>Free</h3><div class="price">$0</div><div class="per">Forever</div><button class="btn quiet" type="button" disabled>Current plan</button>${li(pf.free)}</div>
        <div class="plan rec"><div class="kicker">Recommended</div><h3>Pro · Founder</h3><div class="price">${yr ? usd(pp.founder_year) : usd(pp.founder_month)}</div><div class="per">${yr ? "Once for 12 months" : "Per month"}</div><button class="btn primary" type="button" id="founder-btn">Become a founder</button>${li(pf.pro)}</div>
        <div class="plan"><div class="kicker">Annual agreement</div><h3>Enterprise</h3><div class="price">Custom</div><div class="per">Private deployment</div><a class="btn" href="mailto:support@haltdog.com?subject=Haltdog%20Enterprise">Talk to us</a>${li(pf.enterprise)}</div>
      </div>
      <p style="margin-top:18px;font-size:14px"><b>Pro · Founder</b>&nbsp;&nbsp; ${yr ? `US${usd(pp.founder_year)} once for 12 months, with no automatic renewal. Before it ends, continue at US${usd(pp.founder_month)}/month.` : `US${usd(pp.founder_month)}/month for as long as you stay subscribed, or US${usd(pp.founder_year)} once for 12 months.`} Standard Pro is US${usd(pp.pro_month)}/month after the founder seats.</p>
      <p class="fine" style="margin-top:8px">Prices in US dollars. Sales tax, VAT or GST is calculated at checkout. 14-day money-back guarantee, see the <a href="https://haltdog.com/refund" target="_blank" rel="noopener">refund policy</a>. Orders are sold through Link, Stripe's Merchant of Record service (Sold through Link, LLC).</p>
      <div class="card" style="margin-top:8px"><h2>License key</h2><p class="muted" style="margin-top:6px">Paste the key shown after checkout. ${esc(window.HD.brand)} downloads Haltdog Pro from haltdog.com once, installs it next to itself and restarts. A monthly plan's key then fetches its next month from haltdog.com by itself, sending only the key (you can turn that off on the Pro page).</p>
        <div class="row nowrap" style="margin-top:16px"><input type="text" placeholder="HDPRO-…" aria-label="License key" id="lic" spellcheck="false" autocomplete="off"><button class="btn quiet" type="button" id="lic-btn">Turn on Pro</button></div>${addonRows}</div>`;
    $$("[data-bill]").forEach((b) => b.onclick = () => { billing = b.dataset.bill; render(); });
    $("#founder-btn").onclick = () => {
      infoBox("Buy it on haltdog.com", yr ? `Pro · Founder · US${usd(pp.founder_year)} once for 12 months, no automatic renewal.` : `Pro · Founder · US${usd(pp.founder_month)} per month, locked for as long as you stay subscribed.`,
        `<a class="btn" href="https://haltdog.com/#pricing" target="_blank" rel="noopener">Open haltdog.com</a><button class="btn" type="button" id="have-key">I have a license key</button>`);
      $("#have-key").onclick = (e) => { e.target.closest("dialog").close(); $("#lic").scrollIntoView({ block: "center" }); $("#lic").focus(); };
    };
    $("#lic-btn").onclick = async () => {
      const b = $("#lic-btn"), key = $("#lic").value.trim();
      if (!key) { toast("Paste your license key first."); return; }
      b.disabled = true; b.textContent = "Installing…";
      try {
        const r = await api("/pro/install", { method: "POST", body: { key } });
        if (r.loaded) { toast("Haltdog Pro is on."); location.href = "/pro"; return; }
        if (r.restarting) {
          toast("Haltdog Pro is installed. Restarting…");
          for (let i = 0; i < 40; i++) {
            await new Promise((ok) => setTimeout(ok, 1500));
            try { const h = await fetch("/api/v1/addons"); if (h.ok && (await h.json()).some((a) => a.name === "Haltdog Pro")) { location.href = "/pro"; return; } } catch (_) { }
          }
        }
        toast(r.next || r.said); render();
      } catch (e) { toast(e.message); b.disabled = false; b.textContent = "Turn on Pro"; }
    };
  };

  // ---------------- settings
  // The protections that ask a person first, each with its own switch in Settings (the same switch as on the Rules page)
  const PROTECTIONS = [
    ["X11", "Private files", "Your photos, messages, mail, contacts, browser passwords, ID scans and crypto wallets."],
    ["X12", "Going public", "Publishing, deploying to production, making files public, public posts, tunnels into this computer."],
    ["X13", "More power", "New keys, users and admin rights, SSH keys, security turned off, login codes from your mail."],
    ["X14", "Running on its own", "Cron jobs, launch agents, scheduled tasks and other things that keep running after the agent stops."],
    ["X15", "Attacking others", "Scanning, password-cracking and snooping tools, and paid CAPTCHA solvers."],
    ["W09", "Message floods", "A sixth message to the same person within 10 minutes, a 31st message of any kind, or one message to more than 30 people."],
    ["U02", "Your earlier instruction", "\u201cDon't delete until I say\u201d still holds after the agent compacts its conversation."],
  ];
  PAGES.settings = async () => {
    const [s, audit, lan, rules, sc] = await Promise.all([api("/settings"), api("/audit"), api("/lan").catch(() => ({ on: false, addresses: [] })), api("/rules").catch(() => []), api("/selfcheck").catch(() => null)]);
    const inv = lan.on ? await api("/invites").catch(() => null) : null;
    const INV_STATE = { open: ["green", "Open"], full: ["grey", "All places taken"], expired: ["grey", "Expired"], withdrawn: ["red", "Withdrawn"] };
    const invites = inv ? `<h3 class="sub">Team invite codes</h3><p class="muted" style="margin:0 0 10px">For a team: a code lets a set number of computers join, until a date. Withdraw it and the computers that joined with it are blocked.${inv.coverage.expected ? ` ${num(inv.coverage.active)} of ${plural(inv.coverage.expected, "computer")} active in the last hour.` : ""}</p>
            ${inv.invites.length ? `<table><tbody>${inv.invites.map((i) => `<tr><td><div class="t1">${esc(i.label || "Invite")} <span class="mono muted">…${esc(i.hint)}</span></div><div class="t2">${num(i.used)} of ${num(i.seats)} joined${i.state === "open" ? ` · until ${new Date(i.expires_ms).toLocaleDateString()}` : ""}</div></td><td>${status(...INV_STATE[i.state])}</td><td class="num">${i.state === "withdrawn" ? "" : `<button class="link-btn danger" type="button" data-invoff="${esc(i.id)}" data-invn="${i.used}">Withdraw</button>`}</td></tr>`).join("")}</tbody></table>` : ""}
            <form id="inv-form" class="row" style="margin-top:10px;flex-wrap:wrap;gap:8px"><input name="label" type="text" maxlength="80" placeholder="Who it is for (Design team)" aria-label="Who the code is for" style="max-width:220px"><input name="seats" type="number" min="1" max="100" value="5" aria-label="Computers" style="max-width:90px"><select name="days" aria-label="Valid for"><option value="7">7 days</option><option value="14" selected>14 days</option><option value="30">30 days</option><option value="90">90 days</option></select><button class="btn sm" type="submit">Make a code</button></form>` : "";
    const byId = Object.fromEntries(rules.map((r) => [r.rule_id, r]));
    const prot = PROTECTIONS.filter(([id]) => byId[id]).map(([id, title, line]) => `<div class="field-row"><div class="t"><b>${esc(title)}</b><small>${esc(line)}</small></div><label class="switch"><input type="checkbox" role="switch" data-prot="${esc(id)}" aria-label="${esc(title)}"${byId[id].enabled ? " checked" : ""}><span class="track"></span></label></div>`).join("");
    const pref = themePref();
    const keepDays = +s.retention_days || 0, keep = keepDays ? `keeps ${plural(keepDays, "day")}` : "keeps everything";
    const lvl = (n, t, d) => `<label class="radio-row"><input type="radio" name="record_level" value="${n}"${+s.record_level === n ? " checked" : ""}><span><b>${t}</b><small>${d}</small></span></label>`;
    const fld = (k, label, step = "any") => `<div class="field-row"><label class="t" for="s-${k}"><b>${label}</b></label><input id="s-${k}"${String(s[k] ?? "").length > 4 ? ` class="wide"` : ""} type="number" min="0" step="${step}" name="${k}" value="${esc(MONEY_KEYS.has(k) ? shown(s[k]) : s[k])}"></div>`;
    const formRate = cur.rate;  // the rate the money fields on this form were shown at
    root.innerHTML = pageHead("Your data stays on this device.", "Local only. No account, tracking or automatic update checks.") +
      `<form id="set-form" class="stack"><div class="grid g2" style="align-items:start">
        <div class="card"><h2 style="margin-bottom:10px">Safety limits</h2>
          <div class="field-row"><div class="t"><b>Fail open</b><small>If ${esc(window.HD.brand)} fails, allow traffic to pass through.</small></div><label class="switch"><input type="checkbox" role="switch" name="fail_open" aria-label="Fail open"${s.fail_open ? " checked" : ""}><span class="track"></span></label></div>
          ${fld("daily_budget_usd", `Daily budget per agent (${curSym()})`)}
          <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;padding:2px 0 14px"><div class="seg" role="group" aria-label="Budget presets">${[0.5, 1, 5, 20].map((v) => `<button type="button" data-budget="${v}" aria-pressed="${shown(s.daily_budget_usd) === v}">${curSym() === "A$" ? "A$" : "$"}${v < 1 ? v.toFixed(2) : v}</button>`).join("")}</div><small class="muted">Warns at 80%, stops at 100%.</small></div>
          ${fld("global_daily_budget_usd", `Daily budget for all agents together (${curSym()})`)}
          <p class="hint" style="margin:-6px 0 12px">Counts every agent, also one that shows up under a new name. 0 = no limit.</p>
          ${fld("burst_cost_usd", `Stop after wasting (${curSym()})`)}${fld("spend_per_minute_usd", `Max spend per minute (${curSym()})`)}${fld("loop_repeat", "Identical calls in a row", "1")}${fld("drift_steps", "Steps without progress", "1")}${fld("max_steps_per_session", "Max model calls per task", "1")}
          ${fld("max_tokens_per_session", "Max tokens per task, cached ones too", "1")}${fld("tokens_per_minute", "Max tokens per minute, cached ones too", "1")}${fld("requests_per_minute", "Max model calls per minute", "1")}
          <p class="hint" style="margin:-6px 0 12px">A prompt cache or a cheap model can make a huge loop cost little; these count tokens, not dollars. 0 = no limit.</p>
          <div class="field-row"><label class="t" for="s-approval_wait_s"><b>Ask me before dangerous actions</b><small>Seconds to wait for Allow once. 0 blocks at once. No answer = not run.</small></label><input id="s-approval_wait_s" type="number" min="0" max="300" step="1" name="approval_wait_s" value="${esc(s.approval_wait_s)}"></div>
          <div class="field-row"><label class="t" for="s-alert_timeout_min"><b>Pause if nobody answers an alert</b><small>Minutes before a looping or costly task you were alerted about is paused, if it keeps going. 0 = never.</small></label><input id="s-alert_timeout_min" type="number" min="0" max="1440" step="1" name="alert_timeout_min" value="${esc(s.alert_timeout_min)}"></div>
          <label class="f" for="s-guarded_tools" style="margin-top:14px">Tools that always need a person</label><input id="s-guarded_tools" type="text" name="guarded_tools" value="${esc((s.guarded_tools || []).join(", "))}" placeholder="deploy_prod, send_email, post_*">
          <p class="hint">Tool names, * as a wildcard. Moving money and deleting are always caught.</p>
          <label class="f" for="s-allowed_domains" style="margin-top:14px">Hosts that may receive keys</label><input id="s-allowed_domains" type="text" name="allowed_domains" value="${esc((s.allowed_domains || []).join(", "))}" placeholder="api.mycorp.com">
          <p class="hint">Your own APIs and servers, including your project on a shared host (acme.supabase.co). A key or credentials file sent anywhere else is stopped. A key sent to its own service (a Stripe key to Stripe) is always fine.</p>
          <label class="f" for="s-private_folders_ok" style="margin-top:14px">Private folders agents may read</label><input id="s-private_folders_ok" type="text" name="private_folders_ok" value="${esc((s.private_folders_ok || []).join(", "))}" placeholder="None: always ask">
          <p class="hint">Agents ask before they open your photos, messages, mail, contacts, notes, browser data, password manager, phone backups or ID scans. List a folder here (~/Pictures/For agents) to let them in without asking; * lets every one in.</p>
          <label class="f" for="s-allowed_agents" style="margin-top:14px">Agents that may call</label><input id="s-allowed_agents" type="text" name="allowed_agents" value="${esc((s.allowed_agents || []).join(", "))}" placeholder="Every agent">
          <label class="f" for="s-allowed_projects" style="margin-top:14px">Projects that may call</label><input id="s-allowed_projects" type="text" name="allowed_projects" value="${esc((s.allowed_projects || []).join(", "))}" placeholder="Every project, or none">
          <p class="hint">Names from the x-haltdog-agent and x-haltdog-project headers, * as a wildcard. Leave empty to allow every name. When projects are listed, a call must name one of them. An agent that changes its name mid-task stays under the pause and budget it started with.</p></div>
        <div class="stack">
          ${prot ? `<div class="card" id="protections"><h2>Protections</h2><p class="muted" style="font-size:14px;margin:4px 0 8px">Each one asks you first. Turn one off and agents do that without asking. Every other rule is on the <a href="/rules">Rules</a> page.</p>${prot}</div>` : ""}
          <div class="card"><h2>Privacy</h2><p class="muted" style="font-size:14px;margin:4px 0 8px">Rules use fingerprints of each step.</p>
            ${lvl(0, "Numbers only", "Level 0 · Tokens, cost, fingerprints and signals.")}${lvl(1, "Masked evidence · default", "Level 1 · Short excerpts with sensitive data masked.")}${lvl(2, "Full content", "Level 2 · Longer masked text for debugging.")}
            <hr class="divider" style="margin:10px 0 4px"><div class="field-row" style="border:0"><div class="t"><b>Offline mode</b><small>Allow only providers and alert channels.</small></div><label class="switch"><input type="checkbox" role="switch" name="offline" aria-label="Offline mode"${s.offline ? " checked" : ""}><span class="track"></span></label></div>
            <div class="field-row"><div class="t"><b>Refuse attachments when personal IDs are kept from the model</b><small>Haltdog can't read images, PDFs, audio and other files that are not plain text for personal IDs. Off lets them through and notes it on the task. Counts only for agents whose personal IDs are kept from the model.</small></div><label class="switch"><input type="checkbox" role="switch" name="personal_id_media" aria-label="Refuse attachments when personal IDs are kept from the model"${s.personal_id_media === "warn" ? "" : " checked"}><span class="track"></span></label></div>
            <div class="field-row" style="border:0"><div class="t"><b>Weekly agent health</b><small>Mondays, to your alert channels. Numbers only.</small></div><label class="switch"><input type="checkbox" role="switch" name="weekly_report" aria-label="Weekly agent health"${s.weekly_report ? " checked" : ""}><span class="track"></span></label></div>
            <label class="f" for="s-share_hide_words" style="margin-top:8px">Words to hide on shared cards</label><input id="s-share_hide_words" type="text" name="share_hide_words" value="${esc((s.share_hide_words || []).join(", "))}" placeholder="Client names, brands">
            <p class="hint">Project names and ids (client_42, cus_…, emails, web addresses) are always taken out of an agent name on a card.</p></div>
          <div class="card"><h2 style="margin-bottom:16px">Appearance</h2><div class="seg fill" role="group" aria-label="Appearance">${["system", "light", "dark"].map((k) => `<button type="button" data-theme-set="${k}" aria-pressed="${pref === k}">${cap(k)}</button>`).join("")}</div>
            <div class="field-row stack" style="border:0;margin-top:8px;padding-bottom:0"><div class="t"><b>Language</b><small>Automatic follows your browser. Alerts stay in English.</small></div><div class="seg" role="group" aria-label="Language">${LANGS.map(([k, t]) => `<button type="button" data-lang-set="${k}" aria-pressed="${(s.language || "auto") === k}"${k === "auto" ? "" : ` lang="${k}" translate="no"`}>${t}</button>`).join("")}</div></div>
            <input type="hidden" name="language" value="${esc(s.language || "auto")}">
            <div class="field-row" style="border:0;margin-top:8px;padding-bottom:0"><div class="t"><b>Show money in</b><small>Providers bill in US$. Limits are typed in this currency too, at your rate.</small></div><div class="seg" role="group" aria-label="Currency">${[["USD", "US$"], ["AUD", "A$"]].map(([k, t]) => `<button type="button" data-cur="${k}" aria-pressed="${(s.currency || "USD") === k}">${t}</button>`).join("")}</div></div>
            <input type="hidden" name="currency" value="${esc(s.currency || "USD")}">
            <div class="field-row" id="aud-rate"${s.currency === "AUD" ? "" : " hidden"}><label class="t" for="s-aud_per_usd"><b>A$ per US$1</b><small>Your rate. Nothing is looked up online.</small></label><input id="s-aud_per_usd" type="number" min="0.1" max="10" step="0.0001" name="aud_per_usd" value="${esc(s.aud_per_usd)}"></div>
            <div class="field-row stack"><label class="t" for="s-timezone"><b>Daily budgets start again at</b><small>Midnight in this time zone. Empty for midnight UTC.</small></label><input id="s-timezone" type="text" name="timezone" list="tz-list" value="${esc(s.timezone || "")}" placeholder="UTC" style="max-width:220px"><datalist id="tz-list">${["Australia/Sydney", "Australia/Melbourne", "Australia/Brisbane", "Australia/Perth", "Asia/Hong_Kong", "Asia/Singapore", "Asia/Tokyo", "Europe/London", "America/New_York", "America/Los_Angeles", (Intl.DateTimeFormat().resolvedOptions().timeZone || "")].filter((z, i, a) => z && a.indexOf(z) === i).map((z) => `<option value="${esc(z)}">`).join("")}</datalist></div></div>
        </div></div>
        <div class="row"><button class="btn primary" type="submit">Save settings</button><span class="hint" style="margin:0 0 0 8px">Changes apply to the next request and appear in the audit log.</span></div></form>
      <div class="acc">
        ${sc ? accItem("selfcheck", "Self-check", `${sc.ok ? "All good" : plural(sc.items.filter((i) => !i.ok).length, "problem")} · checked ${ago(sc.at * 1000).toLowerCase()}`,
          `<p class="muted" style="margin:0 0 12px">${esc(window.HD.brand)} checks itself when it starts and every 6 hours: that its guard still refuses dangerous commands, and that the agents <code>haltdog setup</code> connected on this computer still go through it. A hook that names a ${esc(window.HD.brand)} program that has moved is pointed at this one by itself.</p>
          <table><tbody>${sc.items.map((i) => `<tr><td>${i.ok ? status("green", "OK") : status("red", "Not protected")}</td><td><div class="t1">${esc(i.name)}</div><div class="t2">${esc(i.detail)}${i.fixed ? ` ${esc(i.fixed)}` : ""}</div></td><td class="num">${i.fix === "reconnect" ? `<button class="btn sm" type="button" data-reconnect="${esc(i.name)}">Connect again</button>` : ""}</td></tr>`).join("")}</tbody></table>
          ${sc.items.length === 1 ? `<p class="hint" style="margin-top:10px">No agents were connected by <code>haltdog setup</code> on this computer, so only the guard is checked.</p>` : ""}
          <div class="row" style="margin-top:12px"><button class="btn sm" type="button" id="selfcheck-run">Check now</button></div>`, !sc.ok) : ""}
        ${accItem("updates", "Updates", `Version ${window.HD.version || ""}`,
          `<p class="muted" style="margin:0 0 12px">${esc(window.HD.brand)} never looks for updates by itself. When you press the button it asks pypi.org for the newest version and sends nothing about you or your agents.</p>
          <div id="upd-out" role="status"></div><div class="row"><button class="btn sm" type="button" id="upd-check">Check for updates</button></div>`)}
        ${accItem("computers", "Other computers", lan.on ? `On · ${plural(lan.addresses.length, "network address", "network addresses")}` : "Off · this computer only", lan.on
          ? `<p class="muted" style="margin:0 0 12px">On each other computer (a Mac mini for agents, say), run <code>npx haltdog join</code>. It finds this computer by itself, sends every agent there through ${esc(window.HD.brand)} and gives it a desk in the <a href="/office">agent office</a>. Nothing to type.</p>
            <table class="kv"><tbody><tr><td>Address</td><td class="mono">${lan.addresses.map(esc).join("<br>") || "—"}</td></tr>
            ${lan.password ? `<tr><td>Dashboard password</td><td><span class="mono" id="lan-pw">${esc(lan.password)}</span> <button class="btn sm" type="button" id="lan-new" style="margin-left:8px">New password</button></td></tr>` : `<tr><td>Dashboard password</td><td class="muted">Shown on the computer ${esc(window.HD.brand)} runs on.</td></tr>`}</tbody></table>
            <p class="hint" style="margin-top:12px">Agents on other computers need no password, only this address. People opening this dashboard from another computer need the password once a month; this computer never does. A new password signs everyone else out.</p>${invites}`
          : `<p class="muted" style="margin:0">Only agents on this computer can use ${esc(window.HD.brand)} now. To let a Mac mini or another computer on your network in, run <code>npx haltdog setup --lan</code> here once: it starts ${esc(window.HD.brand)} at login with a password made for you, and connects every agent on this computer too.</p>`, location.hash === "#computers")}
        ${accItem("data", "Data", `${s.database === "postgres" ? "PostgreSQL" : "SQLite"} · ${s.storage_bytes != null ? fmtBytes(s.storage_bytes) : "Local database"} · ${keep}`, `<table class="kv"><tbody><tr><td>Database</td><td class="mono">${s.database === "postgres" ? "PostgreSQL" : "SQLite"}</td></tr><tr><td>Location</td><td class="mono">${esc(s.data_dir)}</td></tr>${s.storage_bytes != null ? `<tr><td>Size</td><td class="mono">${fmtBytes(s.storage_bytes)}</td></tr>` : ""}<tr><td>Task history</td><td>${cap(keep)} <button class="btn sm" type="button" id="retention-btn" style="margin-left:8px">Change</button></td></tr><tr><td>Version</td><td class="mono">${esc(s.version)}</td></tr></tbody></table>
          <div class="row" style="margin-top:14px"><a class="btn" href="/api/v1/export?days=30" download>Export 30 days</a><a class="btn" href="/api/docs" target="_blank" rel="noopener">API docs</a></div><p class="hint" style="margin-top:12px">Switch to Postgres with <code>HALTDOG_DATABASE_URL=postgresql+asyncpg://…</code></p>`)}
        ${accItem("audit", "Audit log", `${audit.valid ? "Hash chain intact" : "Hash chain broken"} · ${plural(audit.entries.length, "record")}`, audit.entries.length ? `<div class="row" style="justify-content:space-between;margin-bottom:6px">${audit.valid ? status("green", "Hash chain intact") : status("red", "Hash chain broken")}<span class="row nowrap" style="gap:6px"><a class="btn sm" href="/api/v1/audit/export?format=bundle&days=30" download title="Audit log, signed head, policy, summary and controls in one ZIP an auditor can check offline">Evidence bundle · 30 days</a><a class="btn sm" href="/api/v1/audit/export?format=csv" download>Download CSV</a></span></div><table><tbody>${audit.entries.slice(0, 15).map((e) => `<tr><td class="mono muted">#${e.seq}</td><td class="mono">${esc(e.event)}</td><td class="muted">${esc(summarizeDetail(e.detail))}</td><td>${esc(e.who === "dashboard" ? "You" : cap(String(e.who || "")))}</td><td class="num muted">${ago(e.ts_ms)}</td></tr>`).join("")}</tbody></table><p class="hint" style="margin-top:8px">The CSV holds every record with its SHA-256 hash and no prompt text. Check it offline on this computer with <span class="mono">haltdog audit verify FILE</span>${audit.head ? `; on another computer, add <span class="mono">--head #${audit.head.seq}:${esc(String(audit.head.hash).slice(0, 16))}</span> (the last record now), so records cut from its end show` : ""}.</p>` : `<p class="muted">No entries yet.</p>`)}
      </div>`;
    const updCheck = $("#upd-check"), updOut = $("#upd-out");
    if (updCheck) updCheck.onclick = async () => {
      updCheck.disabled = true; updCheck.textContent = "Checking…";
      try {
        const u = await api("/updates/check", { method: "POST" });
        updOut.innerHTML = u.newer
          ? `<p style="margin:0 0 12px"><b>${esc(window.HD.brand)} ${esc(u.newer)} is out.</b> <a href="${esc(u.notes)}" target="_blank" rel="noopener">What changed</a></p>${u.by_hand ? `<p class="muted" style="margin:0 0 12px">${esc(u.by_hand)}</p>` : `<div class="row" style="margin-bottom:12px"><button class="btn primary sm" type="button" id="upd-go">Update and restart</button><span class="hint" style="margin:0 0 0 8px">Agents wait a few seconds while it restarts. If the new version does not start here, ${esc(u.current)} stays.</span></div>`}`
          : `<p style="margin:0 0 12px">${status("green", `${window.HD.brand} ${u.current} is the newest version.`)}</p>`;
        const go = $("#upd-go");
        if (go) go.onclick = async () => {
          go.disabled = true; updCheck.disabled = true; go.textContent = "Installing…";
          try {
            const r = await api("/updates/install", { method: "POST" });
            go.textContent = "Restarting…";
            for (let i = 0; i < 40; i++) {
              await new Promise((ok) => setTimeout(ok, 1500));
              try { const h = await fetch("/healthz"); if (h.ok && (await h.json()).version === r.version) { toast(`${window.HD.brand} ${r.version} is running.`); setTimeout(() => location.reload(), 1200); return; } } catch (_) { }
            }
            updOut.innerHTML = `<p style="margin:0 0 12px">${status("red", `${window.HD.brand} ${r.version} is installed but does not answer yet.`)} Run <code>haltdog doctor</code> in a terminal.</p>`;
          } catch (err) { toast(err.message); go.disabled = false; go.textContent = "Update and restart"; }
          updCheck.disabled = false;
        };
      } catch (err) { toast(err.message); }
      updCheck.disabled = false; updCheck.textContent = "Check for updates";
    };
    const scRun = $("#selfcheck-run");
    if (scRun) scRun.onclick = async () => {
      scRun.disabled = true;
      try { const r = await api("/selfcheck", { method: "POST" }); toast(r.ok ? "All good." : "Something needs a look."); render(true); }
      catch (err) { toast(err.message); scRun.disabled = false; }
    };
    $$("[data-reconnect]").forEach((b) => b.onclick = async () => {
      b.disabled = true;
      try {
        const r = await api("/selfcheck/reconnect", { method: "POST", body: { tool: b.dataset.reconnect } });
        toast(`${b.dataset.reconnect} goes through ${window.HD.brand} again.${r.ok ? "" : " Something else still needs a look."}`); render(true);
      } catch (err) { toast(err.message); b.disabled = false; }
    });
    const invForm = $("#inv-form");
    if (invForm) invForm.onsubmit = async (e) => {
      e.preventDefault();
      try {
        const r = await api("/invites", { body: { label: invForm.label.value, seats: +invForm.seats.value, days: +invForm.days.value } });
        infoBox("Invite code made", `Send it to your team. It is shown only now. On each computer: ${r.join}`, `<button class="btn" type="button" data-copy="${esc(r.code)}">Copy code</button>`);
        render(true);
      } catch (err) { toast(err.message); }
    };
    $$("[data-invoff]").forEach((b) => b.onclick = async () => {
      const n = +b.dataset.invn;
      const ok = await confirmBox({ title: "Withdraw this invite code?", body: n ? `Nobody else can join with it, and the ${plural(n, "computer")} that joined with it ${n === 1 ? "is" : "are"} blocked. You can allow them again in the agent office.` : "Nobody can join with it any more.", ok: "Withdraw" });
      if (!ok) return;
      try { await api(`/invites/${encodeURIComponent(b.dataset.invoff)}`, { method: "DELETE" }); toast("Withdrawn."); render(true); } catch (err) { toast(err.message); }
    });
    const lanNew = $("#lan-new");
    if (lanNew) lanNew.onclick = async () => {
      const r = await api("/lan/password", { method: "POST" });
      $("#lan-pw").textContent = r.password; toast("New password. Other computers sign in again.");
    };
    $$("[data-budget]").forEach((b) => b.onclick = () => {
      $("#s-daily_budget_usd").value = b.dataset.budget;
      $$("[data-budget]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    });
    $$("[data-theme-set]").forEach((b) => b.onclick = () => { setTheme(b.dataset.themeSet); $$("[data-theme-set]").forEach((x) => x.setAttribute("aria-pressed", String(x === b))); });
    $$("[data-cur]").forEach((b) => b.onclick = () => {
      $("#set-form").currency.value = b.dataset.cur; $("#aud-rate").hidden = b.dataset.cur !== "AUD";
      $$("[data-cur]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    });
    $$("[data-lang-set]").forEach((b) => b.onclick = () => {
      $("#set-form").language.value = b.dataset.langSet;
      $$("[data-lang-set]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    });
    $("#retention-btn").onclick = () => sheet("Keep task history", `<label class="f" for="f-ret">Keep finished tasks for</label><select id="f-ret" name="days">${[[0, "Forever"], [7, "7 days"], [30, "30 days"], [90, "90 days"], [365, "1 year"]].concat([0, 7, 30, 90, 365].includes(keepDays) ? [] : [[keepDays, plural(keepDays, "day")]]).map(([v, t]) => `<option value="${v}"${keepDays === v ? " selected" : ""}>${t}</option>`).join("")}</select>
      <p class="hint" style="margin-top:12px">Older finished tasks, their steps and alert records are deleted for good, now and every 6 hours. Daily totals, paused tasks and the audit log stay.</p>`, async (f) => {
      const days = +f.days.value;
      await api("/settings", { method: "PUT", body: { retention_days: days } });
      toast(days ? `Keeping ${plural(days, "day")} of history.` : "Keeping all history."); render(true);
    });
    $$("[data-prot]").forEach((i) => i.onchange = async () => {
      const r = byId[i.dataset.prot];
      try {
        await api(`/rules/${encodeURIComponent(r.rule_id)}`, { method: "PUT", body: { enabled: i.checked, mode: r.mode || "inherit" } });
        r.enabled = i.checked;
        toast(`${PROTECTIONS.find(([id]) => id === r.rule_id)[1]} ${i.checked ? "on" : "off"}.`);
      } catch (err) { i.checked = !i.checked; toast(err.message); }
    });
    $("#set-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target, body = {};
      ["daily_budget_usd", "global_daily_budget_usd", "burst_cost_usd", "spend_per_minute_usd", "loop_repeat", "drift_steps", "max_steps_per_session", "max_tokens_per_session", "tokens_per_minute", "requests_per_minute", "approval_wait_s", "alert_timeout_min"].forEach((k) => body[k] = MONEY_KEYS.has(k) ? toUsd(f[k].value, formRate) : f[k].value);
      body.guarded_tools = f.guarded_tools.value; body.allowed_domains = f.allowed_domains.value;
      body.private_folders_ok = f.private_folders_ok.value;
      body.allowed_agents = f.allowed_agents.value; body.allowed_projects = f.allowed_projects.value;
      body.fail_open = f.fail_open.checked; body.offline = f.offline.checked; body.weekly_report = f.weekly_report.checked; body.personal_id_media = f.personal_id_media.checked ? "refuse" : "warn";
      body.share_hide_words = f.share_hide_words.value;
      body.record_level = (f.querySelector("[name=record_level]:checked") || {}).value || 1;
      body.language = f.language.value; body.currency = f.currency.value; body.aud_per_usd = f.aud_per_usd.value; body.timezone = f.timezone.value.trim();
      setCur(await api("/settings", { method: "PUT", body })); toast("Settings saved.");
      if (body.language !== (s.language || "auto")) location.reload(); else render(true);
    };
  };
  function summarizeDetail(d) {
    if (!d || typeof d !== "object") return String(d ?? "");
    const modeName = (m) => ({ enforce: "Protect", shadow: "Watch only", alert: "Alert only", inherit: "follows global" })[m] || m;
    if (d.rule && "enabled" in d) return `${d.rule}: ${d.enabled === false ? "off" : "on"}${d.mode ? ", " + modeName(d.mode) : ""}`;
    if (d.mode) return modeName(d.mode);
    return Object.entries(d).slice(0, 3).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(", ");
  }

  // ------------------------------------------------------------------ boot
  async function render(quiet) {
    // A live update redraws the page; whoever is typing in a box on it keeps their place.
    const a = document.activeElement;
    const keep = quiet && a && a.id && root.contains(a) ? { id: a.id, s: a.selectionStart, e: a.selectionEnd } : null;
    try { await (PAGES[view] || (() => { }))(); }
    catch (e) { if (!quiet) root.innerHTML = `<div class="card"><div class="empty">${icon("info", "ic-big")}<h2>Something went wrong</h2><p>${esc(e.message)}</p></div></div>`; }
    const el = keep && document.getElementById(keep.id);
    if (el && el !== document.activeElement) {
      el.focus({ preventScroll: true });
      try { if (keep.s != null) el.setSelectionRange(keep.s, keep.e); } catch (_) { }
    }
  }
  // A link such as /settings#selfcheck opens that part once the page has drawn it.
  const toHash = () => {
    const t = location.hash.length > 1 && document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (!t) return;
    if (t.tagName === "DETAILS") t.open = true;
    t.scrollIntoView({ block: "start" });
  };
  // the last demo is shown again after a reload, once the page is there to show it on
  const lastDemo = () => view === "demo" && api("/demo/last").then((d) => {
    if (d.running || (d.summary && d.summary.kind === "summary")) (d.log || []).forEach(demoEvent);
  }).catch(() => { });
  api("/settings").then(setCur, () => {}).finally(() => render().then(() => { toHash(); lastDemo(); return refreshTop(); }));
  showApprovals();
  connect();
  // `~/` in a sentence is shown as code, wherever the sentence stands. After the translation, which needs the line whole;
  // what people, agents and commands wrote is left alone, as there.
  const PLAIN = 'script,style,svg,pre,code,textarea,.mono,.say,.ev,[translate="no"]';
  const ticks = (node) => {
    if (node.nodeType === 1) { if (!node.matches(PLAIN)) Array.from(node.childNodes).forEach(ticks); return; }
    if (node.nodeType !== 3 || !/`[^`]+`/.test(node.data)) return;
    node.replaceWith(...node.data.split(/`([^`]+)`/).map((t, i) => {
      if (i % 2 === 0) return t;
      const c = document.createElement("code"); c.textContent = t; return c;
    }).filter((t) => t !== ""));
  };
  new MutationObserver((changes) => {
    for (const c of changes) for (const n of c.type === "characterData" ? [c.target] : c.addedNodes) {
      const el = n.nodeType === 1 ? n : n.parentElement;
      if (n.isConnected && el && !el.closest(PLAIN)) ticks(n);
    }
  }).observe(document.body, { subtree: true, childList: true, characterData: true });
})();
