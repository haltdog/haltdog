/* Haltdog dashboard: vanilla JS, no build step. Each page has a render function fed by the JSON API
   and refreshed by Server-Sent Events from /api/v1/events. */
(() => {
  "use strict";
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => Array.from(el.querySelectorAll(s));
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const money = (v, d = 2) => "$" + Number(v || 0).toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d });
  const num = (v) => Number(v || 0).toLocaleString("en-US");
  const tok = (v) => { v = Number(v || 0); return v >= 1e6 ? (v / 1e6).toFixed(1) + "M" : v >= 1e3 ? Math.round(v / 1e3) + "k" : String(v); };
  const ms = (v) => v == null ? "—" : v < 1 ? v.toFixed(2) + " ms" : v < 1000 ? v.toFixed(v < 10 ? 1 : 0) + " ms" : (v / 1000).toFixed(1) + " s";
  const ago = (t) => { if (!t) return "—"; const s = (Date.now() - t) / 1000; if (s < 45) return "just now"; if (s < 3600) return Math.round(s / 60) + " min ago"; if (s < 86400) return Math.round(s / 3600) + " h ago"; return Math.round(s / 86400) + " d ago"; };
  const LABEL = { stuck_in_loop: "Stuck in a loop", token_burn_spike: "Token burn", multi_agent_chatter: "Agent chatter", policy_violation: "Dangerous action", lazy_shortcut: "Lazy shortcut", fake_completion: "Fake “done”" };
  const DISP = { paused: ["red", "Stopped"], blocked: ["red", "Blocked"], shadow: ["blue", "Would stop (shadow)"], alerted: ["amber", "Alerted"], logged: ["", "Logged"], also: ["", "Also matched"] };
  const page = window.HD.page;
  const root = $("#page");
  let state = {};

  async function api(path, opts = {}) {
    const init = { method: opts.method || (opts.body ? "POST" : "GET"), headers: { "content-type": "application/json" } };
    if (opts.body !== undefined) init.body = JSON.stringify(opts.body);
    const r = await fetch("/api/v1" + path, init);
    const ct = r.headers.get("content-type") || "";
    const data = ct.includes("json") ? await r.json() : await r.text();
    if (!r.ok) throw new Error((data && data.detail) || r.statusText);
    return data;
  }
  function toast(msg, kind = "") {
    const t = document.createElement("div");
    t.className = "toast " + kind;
    t.innerHTML = msg;
    document.body.appendChild(t);
    setTimeout(() => t.remove(), 3200);
  }
  const pill = (cls, text) => `<span class="pill ${cls}">${esc(text)}</span>`;
  const dot = (light) => `<span class="dot ${light}"></span>`;
  const lightName = { red: "Needs you", yellow: "Keep an eye", green: "Healthy" };
  function copyBtn(text) { return `<button class="btn sm ghost copy" data-copy="${esc(text)}">Copy</button>`; }
  document.addEventListener("click", (e) => {
    const c = e.target.closest("[data-copy]");
    if (c) { navigator.clipboard.writeText(c.dataset.copy).then(() => toast("Copied")); }
  });

  // ------------------------------------------------------------------ top bar: mode + panic + theme
  async function refreshTop() {
    try {
      const s = await api("/settings");
      const ov = state.overview || await api("/overview");
      $$("#mode-seg button").forEach((b) => {
        b.classList.toggle("on", b.dataset.mode === s.mode);
        b.classList.toggle("kill", b.dataset.mode === "enforce");
        b.classList.toggle("shadow", b.dataset.mode === "shadow");
      });
      const panic = $("#panic-btn");
      panic.textContent = ov.global_pause ? "Resume all agents" : "Stop all agents";
      panic.className = ov.global_pause ? "btn primary" : "btn danger";
      panic.dataset.on = ov.global_pause ? "1" : "";
      const banner = $("#global-banner");
      let html = "";
      if (ov.global_pause) html += `<div class="banner red"><b>All agents are paused.</b><span class="muted">Every request is being refused until you resume.</span><div class="spacer" style="flex:1"></div><button class="btn primary sm" data-act="unpanic">Resume all agents</button></div>`;
      else if (s.mode === "shadow") html += `<div class="banner violet"><b>Shadow mode.</b><span class="muted">${esc(window.HD.brand)} is only watching: it records what it would have stopped, but lets everything through.</span><div style="flex:1"></div><button class="btn sm" data-act="kill-on">Turn on kill switch</button></div>`;
      banner.innerHTML = html;
      const red = (ov.lights || {}).red || 0;
      const b = $("#nav-red");
      if (b) { b.hidden = !red; b.textContent = red; }
    } catch (e) { /* first load race */ }
  }
  $("#mode-seg").addEventListener("click", async (e) => {
    const b = e.target.closest("button"); if (!b) return;
    await api("/mode", { body: { mode: b.dataset.mode } });
    toast(b.dataset.mode === "enforce" ? "🛑 Kill switch is on: runaway agents will be stopped." : "👀 Shadow mode: recording only, nothing will be stopped.");
    state.overview = null; refreshTop(); render();
  });
  $("#panic-btn").addEventListener("click", async () => {
    const on = !$("#panic-btn").dataset.on;
    if (on && !confirm("Pause every agent right now? All model requests will be refused until you resume.")) return;
    await api("/panic", { body: { on } });
    toast(on ? "🛑 All agents paused" : "▶️ All agents resumed");
    state.overview = null; refreshTop(); render();
  });
  document.addEventListener("click", async (e) => {
    const a = e.target.closest("[data-act]"); if (!a) return;
    if (a.dataset.act === "unpanic") { await api("/panic", { body: { on: false } }); toast("▶️ All agents resumed"); }
    if (a.dataset.act === "kill-on") { await api("/mode", { body: { mode: "enforce" } }); toast("🛑 Kill switch is on"); }
    state.overview = null; refreshTop(); render();
  });
  $("#theme-toggle").addEventListener("click", (e) => {
    e.preventDefault();
    const t = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = t; try { localStorage.setItem("hd-theme", t); } catch (_) { }
  });

  // ------------------------------------------------------------------ live events
  let pending = null;
  function connect() {
    const es = new EventSource("/api/v1/events");
    es.onopen = () => { $("#live-dot").className = "dot green"; $("#live-text").textContent = "Live"; };
    es.onerror = () => { $("#live-dot").className = "dot yellow"; $("#live-text").textContent = "Reconnecting…"; };
    es.onmessage = (m) => {
      let ev; try { ev = JSON.parse(m.data); } catch (_) { return; }
      if (ev.type === "demo" && PAGES.demo && page === "demo") return demoEvent(ev);
      if (ev.type === "signal" && ev.disposition === "paused" && page !== "demo") toast(`🛑 <b>${esc(ev.agent)}</b> stopped: ${esc(ev.summary)}`);
      if (ev.type === "signal" && ev.disposition === "blocked" && page !== "demo") toast(`⛔ <b>${esc(ev.agent)}</b> blocked: ${esc(ev.summary)}`);
      if (["overview", "sessions", "session", "agents", "providers", "connect"].includes(page)) {
        clearTimeout(pending); pending = setTimeout(() => { state.overview = null; render(true); refreshTop(); }, 400);
      }
    };
  }

  // ------------------------------------------------------------------ pages
  const PAGES = {};

  PAGES.overview = async () => {
    const ov = state.overview = await api("/overview");
    const t = ov.today;
    const noTraffic = !ov.today.requests && !(ov.incidents || []).length && !(ov.agents || []).length;
    const lights = ["red", "yellow", "green"].map((l) => `<div class="light ${ov.lights[l] ? l : "off"}"><span class="bulb"></span><div><div class="n">${ov.lights[l] || 0}</div><small>${lightName[l]}</small></div></div>`).join("");
    let html = "";
    if (!ov.alerts_configured) html += `<div class="banner blue">📱 <span><b>Get stopped-agent alerts on your phone.</b> <span class="muted">Connect Telegram in two minutes; you can pause or resume from the notification.</span></span><div style="flex:1"></div><a class="btn sm" href="/alerts">Set up alerts</a></div>`;
    if (noTraffic) {
      html += `<div class="card"><div class="empty"><div class="big">🐕</div><h2>No agent traffic yet</h2><p>Point one agent at ${esc(window.HD.brand)} by changing its base URL, or watch the 30-second demo first.</p><div class="row" style="justify-content:center;margin-top:12px"><a class="btn primary lg" href="/demo">▶ Watch the live demo</a><a class="btn lg" href="/connect">Connect an agent</a></div></div></div>`;
    }
    html += `<div class="grid g-main">
      <div class="card"><div class="hd"><h2>Task lights · last 24 h</h2><div class="spacer"></div><a href="/sessions" class="muted">All tasks →</a></div><div class="lights">${lights}</div></div>
      <div class="card kpi green"><div class="label">💰 Saved today <span class="pill" title="Spend per minute at the moment of the stop × 30 minutes, capped by the remaining daily budget">estimate</span></div><div class="value">${money(t.saved_usd)}</div><div class="sub">${t.stops} runaway ${t.stops === 1 ? "task" : "tasks"} stopped · ${num(t.blocked)} requests refused</div></div>
    </div>
    <div class="grid g4">
      <div class="card kpi"><div class="label">AI spend today</div><div class="value">${money(t.cost_usd)}</div><div class="sub">${num(t.requests)} model calls · ${tok(t.tokens)} tokens</div></div>
      <div class="card kpi ${t.stops ? "red" : ""}"><div class="label">Runaway tasks stopped</div><div class="value">${t.stops}</div><div class="sub">loops, burns, chatter, dangerous actions</div></div>
      <div class="card kpi"><div class="label">Time to stop (median)</div><div class="value">${ms(ov.kill_ms_median)}</div><div class="sub">from the bad step to the decision</div></div>
      <div class="card kpi"><div class="label">Proxy overhead</div><div class="value">${ms(ov.proxy_overhead_ms)}</div><div class="sub">avg gate check · fail-open ${ov.fail_open_count ? "used " + ov.fail_open_count + "×" : "never needed"}</div></div>
    </div>
    <div class="grid g-main">
      <div class="card"><div class="hd"><h2>Needs you</h2><span class="muted">${(ov.incidents || []).length} signals in 24 h</span><div class="spacer"></div></div>
        <div class="feed">${incidentFeed(ov.incidents || [], ov.paused_sessions || [])}</div></div>
      <div class="stack">
        <div class="card"><div class="hd"><h2>Agents</h2><div class="spacer"></div><a href="/agents" class="muted">Manage →</a></div>${agentMini(ov.agents || [])}</div>
        <div class="card"><div class="hd"><h2>Providers</h2><div class="spacer"></div><a href="/providers" class="muted">Details →</a></div>${providerMini(ov.providers || [])}</div>
        <div class="card"><div class="hd"><h2>Last 7 days</h2><div class="spacer"></div><span class="row"><span class="pill blue">spend</span><span class="pill green">saved</span></span></div>${bars(ov.series || [])}</div>
      </div>
    </div>`;
    root.innerHTML = html;
    bindIncidentButtons();
  };

  function incidentFeed(list, paused) {
    if (!list.length) return `<div class="empty"><div class="big">✅</div>Nothing needs you. Every agent is behaving.</div>`;
    const pausedIds = new Set(paused.map((p) => p.session_id));
    return list.map((s) => {
      const [cls, word] = DISP[s.disposition] || ["", s.disposition];
      const light = s.severity === "critical" ? "red" : (s.severity === "warn" || s.suspected) ? "yellow" : "green";
      const isPaused = pausedIds.has(s.session_id);
      const isStop = s.disposition === "paused" || s.disposition === "blocked";
      const btns = isPaused
        ? (isStop ? `<button class="btn sm primary" data-resume="${esc(s.session_id)}">▶ Resume</button><button class="btn sm" data-extend="${esc(s.session_id)}">+10 steps</button>` : "")
        : (isStop ? `<span class="pill">resumed</span>` : `<button class="btn sm" data-pause="${esc(s.session_id)}">⏸ Pause</button>`);
      const fb = s.feedback ? pill(s.feedback === "correct" ? "green" : "amber", s.feedback === "correct" ? "👍 right call" : "👎 false alarm")
        : `<span class="row" style="gap:4px"><button class="btn sm ghost" title="Right call" data-fb="correct" data-sig="${s.id}">👍</button><button class="btn sm ghost" title="False alarm" data-fb="incorrect" data-sig="${s.id}">👎</button></span>`;
      return `<div class="inc">${dot(light)}<div><div class="what">${esc(s.agent || "agent")} · ${esc(LABEL[s.label] || s.label)} ${s.suspected ? pill("amber", "suspected") : ""}</div>
        <div class="why">${esc(s.summary)}</div>${s.evidence ? `<div class="meta mono">${esc(s.evidence)}</div>` : ""}
        <div class="meta">${esc(s.rule_id)} · ${esc(s.rule_name)} · ${ago(s.created_ms)} · <a href="/sessions/${encodeURIComponent(s.session_id)}">open task</a></div></div>
        <div class="right">${pill(cls, word)}<div class="row" style="gap:6px;justify-content:flex-end">${btns}</div>${fb}</div></div>`;
    }).join("");
  }
  function bindIncidentButtons() {
    $$("[data-resume]").forEach((b) => b.onclick = async () => { await api(`/sessions/${encodeURIComponent(b.dataset.resume)}/resume`, { body: { steps: 10 } }); toast("▶ Resumed. Loop rules stay quiet for 10 steps."); render(true); });
    $$("[data-extend]").forEach((b) => b.onclick = async () => { await api(`/sessions/${encodeURIComponent(b.dataset.extend)}/resume`, { body: { steps: 10 } }); toast("➕ 10 more steps granted"); render(true); });
    $$("[data-pause]").forEach((b) => b.onclick = async () => { await api(`/sessions/${encodeURIComponent(b.dataset.pause)}/pause`, { body: {} }); toast("⏸ Paused"); render(true); });
    $$("[data-fb]").forEach((b) => b.onclick = async () => { await api(`/signals/${b.dataset.sig}/feedback`, { body: { value: b.dataset.fb } }); toast("Thanks. Feedback trains the rules."); render(true); });
  }
  function agentMini(list) {
    if (!list.length) return `<div class="empty">No agents yet</div>`;
    return list.slice(0, 8).map((a) => `<div class="row between" style="padding:7px 0;border-bottom:1px solid var(--line)"><span class="row">${dot(a.light)}<b>${esc(a.name)}</b>${a.paused ? pill("red", "paused") : ""}</span><span class="muted">${money(a.cost_usd)} · ${a.sessions} ${a.sessions === 1 ? "task" : "tasks"}</span></div>`).join("");
  }
  function providerMini(list) {
    if (!list.length) return `<div class="muted">No provider traffic in the last 15 minutes.</div>`;
    return list.slice(0, 6).map((p) => `<div class="row between" style="padding:7px 0;border-bottom:1px solid var(--line)"><span class="row">${dot(p.light)}<span><b>${esc(p.provider)}</b> <small class="mono">${esc(p.model)}</small></span></span><span class="muted">TTFT ${ms(p.ttft_p50_ms)} · err ${(p.rate_limited_pct + p.server_error_pct).toFixed(0)}%</span></div>`).join("");
  }
  function bars(series) {
    const peak = Math.max(0.01, ...series.map((d) => Math.max(+d.cost_usd || 0, +d.saved_usd || 0)));
    return `<div class="bars">${series.map((d) => `<div class="b" title="${d.day}: spend ${money(d.cost_usd)}, saved ${money(d.saved_usd)}"><div class="row" style="gap:3px;align-items:flex-end;height:100%;width:100%"><div class="col" style="height:${(100 * (+d.cost_usd || 0) / peak).toFixed(1)}%"></div><div class="col saved" style="height:${(100 * (+d.saved_usd || 0) / peak).toFixed(1)}%"></div></div><small class="muted">${d.day.slice(5)}</small></div>`).join("")}</div>`;
  }

  // ---------------- tasks
  let sessFilter = "";
  PAGES.sessions = async () => {
    const q = sessFilter === "paused" ? "?status=paused" : sessFilter ? `?light=${sessFilter}` : "";
    const rows = await api("/sessions" + q);
    const chips = [["", "All"], ["red", "🔴 Needs you"], ["yellow", "🟡 Keep an eye"], ["green", "🟢 Healthy"], ["paused", "⏸ Paused"]]
      .map(([k, l]) => `<button class="btn sm ${sessFilter === k ? "primary" : ""}" data-filter="${k}">${l}</button>`).join("");
    root.innerHTML = `<div class="row">${chips}<div style="flex:1"></div><a class="btn sm" href="/api/v1/export" download>Export (masked JSON)</a></div>
      <div class="card flush">${rows.length ? `<table><thead><tr><th></th><th>Task</th><th>Agent</th><th class="num">Steps</th><th class="num">Spend</th><th class="num">Saved</th><th>Model</th><th>Last activity</th><th>Status</th></tr></thead><tbody>
      ${rows.map((s) => `<tr class="click" data-href="/sessions/${encodeURIComponent(s.id)}"><td>${dot(s.light)}</td><td><b>${esc(s.title || s.id)}</b><div class="muted mono" style="font-size:11.5px">${esc(s.id)}</div></td><td>${esc(s.agent)}</td><td class="num">${num(s.steps)}</td><td class="num">${money(s.cost_usd)}${s.equiv_cost ? ' <span class="pill" title="Subscription traffic: equivalent API cost, not a bill">equiv.</span>' : ""}</td><td class="num" style="color:var(--green)">${s.saved_usd ? money(s.saved_usd) : "—"}</td><td class="mono">${esc(s.model || "")}</td><td>${ago(s.last_ms)}</td><td>${s.paused ? pill("red", "paused") : pill("", s.status)}</td></tr>`).join("")}
      </tbody></table>` : `<div class="empty"><div class="big">🗂️</div>No tasks${sessFilter ? " match this filter" : " yet"}.</div>`}</div>`;
    $$("[data-filter]").forEach((b) => b.onclick = () => { sessFilter = b.dataset.filter; render(); });
    $$("tr[data-href]").forEach((tr) => tr.onclick = () => location.href = tr.dataset.href);
  };

  // ---------------- task detail
  PAGES.session = async () => {
    const d = await api("/sessions/" + encodeURIComponent(window.HD.id));
    const s = d.session;
    const sigByStep = {};
    d.signals.forEach((g) => { (sigByStep[g.step_id] = sigByStep[g.step_id] || []).push(g); });
    const tokens = s.input_tokens + s.output_tokens + s.cache_read_tokens + s.cache_write_tokens;
    const stopSig = d.signals.find((g) => g.disposition === "paused" || g.disposition === "blocked");
    root.innerHTML = `<div class="card"><div class="row between"><div class="row">${dot(s.light)}<div><h2 style="margin:0">${esc(s.title || "Untitled task")}</h2><div class="muted">${esc(s.agent)} · <span class="mono">${esc(s.id)}</span> · ${esc(s.provider || "")} ${esc(s.model || "")}</div></div></div>
      <div class="row">${s.paused ? `<button class="btn primary" data-resume="${esc(s.id)}">▶ Resume</button><button class="btn" data-extend="${esc(s.id)}">+10 steps</button>` : `<button class="btn" data-pause="${esc(s.id)}">⏸ Pause task</button>`}
      ${stopSig ? `<a class="btn" href="/reports#${stopSig.id}">Share report card</a>` : ""}</div></div>
      ${s.paused && s.pause ? `<div class="banner red" style="margin:14px 0 0"><b>Stopped:</b> ${esc(s.pause.reason)} <span class="muted">· by ${esc(s.pause.by)} · ${ago(s.pause.since_ms)}</span></div>` : ""}
      <div class="grid g4" style="margin-top:14px">
        <div class="kpi"><div class="label">Spend${s.equiv_cost ? " (equivalent)" : ""}</div><div class="value">${money(s.cost_usd)}</div></div>
        <div class="kpi green"><div class="label">Saved (estimate)</div><div class="value">${money(s.saved_usd)}</div></div>
        <div class="kpi"><div class="label">Model calls</div><div class="value">${num(s.steps)}</div></div>
        <div class="kpi"><div class="label">Tokens</div><div class="value">${tok(tokens)}</div><div class="sub">${tok(s.cache_read_tokens)} from cache</div></div>
      </div></div>
      <div class="grid g-main">
        <div class="card"><div class="hd"><h2>Trace</h2><span class="muted">engineers: every model call, oldest first</span></div><div class="tl">
        ${d.steps.map((st) => `<div class="step ${st.progress === false ? "np" : ""} ${st.blocked ? "blocked" : ""}"><div class="seq">#${st.seq}${st.progress === false ? "<br><small>no progress</small>" : ""}</div>
          <div><div class="row" style="gap:6px"><b class="mono">${esc(st.model || "")}</b><span class="muted">${tok(st.input_tokens + st.cache_read_tokens + st.cache_write_tokens)} in · ${tok(st.output_tokens)} out · ${ms(st.latency_ms)}${st.ttft_ms != null ? " · TTFT " + ms(st.ttft_ms) : ""}</span>${st.status_code >= 400 ? pill("red", "HTTP " + st.status_code) : ""}${st.estimated ? pill("", "estimated") : ""}</div>
          ${(st.tool_calls || []).map((t) => `<span class="tool" title="${esc(t.summary || "")}">${esc(t.name)}${t.summary ? ": " + esc(t.summary) : ""}</span>`).join("")}
          ${st.evidence && st.evidence.reply ? `<div class="muted" style="margin-top:4px">“${esc(st.evidence.reply)}”</div>` : ""}
          ${(sigByStep[st.id] || []).map((g) => `<div style="margin-top:6px">${pill(g.severity === "critical" ? "red" : g.severity === "warn" ? "amber" : "", g.rule_id + " · " + g.rule_name)} <span>${esc(g.summary)}</span></div>`).join("")}</div>
          <div class="num mono">${money(st.cost_usd, 4)}<div class="muted" style="font-size:11px">rules ${ms(st.rule_ms)}</div></div></div>`).join("") || `<div class="empty">No steps recorded</div>`}
        </div></div>
        <div class="stack">
          <div class="card"><h2>Signals</h2>${d.signals.length ? d.signals.map((g) => `<div style="padding:8px 0;border-bottom:1px solid var(--line)"><div class="row between"><b>${esc(LABEL[g.label] || g.label)}</b>${pill((DISP[g.disposition] || [""])[0], (DISP[g.disposition] || ["", g.disposition])[1])}</div><div>${esc(g.summary)}</div>${g.evidence ? `<div class="muted mono" style="font-size:12px">${esc(g.evidence)}</div>` : ""}<div class="muted" style="font-size:12px">${esc(g.rule_id)} · ${ago(g.created_ms)} ${g.feedback ? "· " + esc(g.feedback) : `· <a href="#" data-fb="correct" data-sig="${g.id}">right call</a> / <a href="#" data-fb="incorrect" data-sig="${g.id}">false alarm</a>`}</div></div>`).join("") : `<div class="muted">No signals. This task looks healthy.</div>`}</div>
          <div class="card"><h2>Actions</h2>${d.actions.length ? d.actions.map((a) => `<div class="row between" style="padding:6px 0;border-bottom:1px solid var(--line)"><span>${esc(a.kind)} <span class="muted">by ${esc(a.by)}</span></span><span class="muted">${a.saved_usd ? money(a.saved_usd) + " saved · " : ""}${a.latency_ms != null ? ms(a.latency_ms) + " · " : ""}${ago(a.created_ms)}</span></div>`).join("") : `<div class="muted">None</div>`}</div>
        </div></div>`;
    bindIncidentButtons();
  };

  // ---------------- agents
  let editing = null;
  PAGES.agents = async () => {
    const rows = await api("/agents");
    if (!rows.length) { root.innerHTML = `<div class="card"><div class="empty"><div class="big">🤖</div><h2>No agents yet</h2><p>Agents appear here after their first request. Name them with the <code>x-haltdog-agent</code> header.</p><a class="btn primary" href="/connect">Connect an agent</a></div></div>`; return; }
    root.innerHTML = `<div class="card flush"><table><thead><tr><th>Agent</th><th>Tool</th><th>Mode</th><th>Today</th><th style="width:220px">Daily budget</th><th class="num">Stopped</th><th>Last seen</th><th></th></tr></thead><tbody>
      ${rows.map((a) => { const used = +a.today.cost_usd || 0, b = a.effective.daily_budget_usd || 0, pct = b ? Math.min(100, 100 * used / b) : 0;
        return `<tr><td><b>${esc(a.name)}</b><div class="muted mono" style="font-size:11.5px">${esc(a.id)}</div></td><td>${pill("", a.tool)}${a.billing === "subscription" ? " " + pill("blue", "subscription") : ""}</td>
        <td>${a.effective.mode === "enforce" ? pill("red", "Kill switch") : pill("blue", "Shadow")}${a.config && a.config.mode ? ' <small class="muted">override</small>' : ""}</td>
        <td>${money(used)} <span class="muted">· ${num(a.today.requests)} calls</span></td>
        <td><div class="spark"><i style="width:${pct}%;background:${pct >= 100 ? "var(--red)" : pct >= 80 ? "var(--amber)" : "var(--blue)"}"></i></div><small class="muted">${b ? money(used) + " of " + money(b) : "no budget"}</small></td>
        <td class="num">${num(a.today.blocked)}</td><td>${ago(a.last_seen_ms)}</td>
        <td class="num"><div class="row" style="justify-content:flex-end">${a.paused ? `<button class="btn sm primary" data-aresume="${esc(a.id)}">▶ Resume</button>` : `<button class="btn sm" data-apause="${esc(a.id)}">⏸ Pause</button>`}<button class="btn sm" data-edit="${esc(a.id)}">Edit rules</button></div></td></tr>
        ${editing === a.id ? `<tr><td colspan="8" style="background:var(--panel2)">${agentForm(a)}</td></tr>` : ""}`; }).join("")}
      </tbody></table></div>`;
    $$("[data-edit]").forEach((b) => b.onclick = () => { editing = editing === b.dataset.edit ? null : b.dataset.edit; render(); });
    $$("[data-apause]").forEach((b) => b.onclick = async () => { await api(`/agents/${b.dataset.apause}/pause`, { body: {} }); toast("⏸ Agent paused"); render(); });
    $$("[data-aresume]").forEach((b) => b.onclick = async () => { await api(`/agents/${b.dataset.aresume}/resume`, { body: {} }); toast("▶ Agent resumed"); render(); });
    const f = $("#agent-form");
    if (f) f.onsubmit = async (e) => {
      e.preventDefault();
      const fd = new FormData(f), body = {};
      for (const [k, v] of fd.entries()) { if (v === "") continue; body[k] = k === "allowed_domains" ? v.split(/[\s,]+/).filter(Boolean) : (k === "mode" ? v : Number(v)); }
      await api(`/agents/${f.dataset.id}/config`, { method: "PUT", body });
      toast("Saved. New limits apply to the next request."); editing = null; render();
    };
  }
  function agentForm(a) {
    const c = a.config || {}, e = a.effective;
    const field = (k, label, hint, step = "any") => `<div><label class="f">${label}</label><input type="number" step="${step}" name="${k}" value="${c[k] ?? ""}" placeholder="${e[k]} (default)"><div class="hint">${hint}</div></div>`;
    return `<form id="agent-form" data-id="${esc(a.id)}"><h3>Guard rails for ${esc(a.name)}</h3><div class="fields">
      <div><label class="f">Mode</label><select name="mode"><option value="">Use global mode</option><option value="enforce" ${c.mode === "enforce" ? "selected" : ""}>🛑 Kill switch</option><option value="shadow" ${c.mode === "shadow" ? "selected" : ""}>👀 Shadow (observe only)</option></select><div class="hint">New agents: run a week in shadow mode, then switch on the kill switch.</div></div>
      ${field("daily_budget_usd", "Daily budget (US$)", "80% sends a warning; 100% stops the agent for the day.")}
      ${field("burst_cost_usd", "Stop after wasting (US$)", "Money spent with no progress before an instant stop.")}
      ${field("spend_per_minute_usd", "Max spend per minute (US$)", "Catches sudden burns.")}
      ${field("loop_repeat", "Same tool call in a row", "How many identical calls with the same result count as a loop.", "1")}
      ${field("drift_steps", "Steps without progress", "Warn at this many; stop at twice this many.", "1")}
      ${field("max_steps_per_session", "Max model calls per task", "Hard cap per task.", "1")}
      <div class="full"><label class="f">Allowed outbound domains</label><input type="text" name="allowed_domains" value="${esc((c.allowed_domains || []).join(", "))}" placeholder="api.mycompany.com, hooks.slack.com"><div class="hint">Sending secrets anywhere else is blocked as exfiltration.</div></div>
      </div><div class="row" style="margin-top:14px"><button class="btn primary">Save</button><button class="btn ghost" type="button" data-edit="${esc(a.id)}">Cancel</button></div></form>`;
  }

  // ---------------- rules
  PAGES.rules = async () => {
    const [rules, s] = await Promise.all([api("/rules"), api("/settings")]);
    const groups = {};
    rules.forEach((r) => (groups[r.label] = groups[r.label] || []).push(r));
    root.innerHTML = `<div class="grid g2">
      <div class="card ${s.mode === "shadow" ? "" : ""}"><div class="hd"><h2>👀 Shadow mode</h2>${s.mode === "shadow" ? pill("blue", "active") : ""}</div><p>Watch only. Every rule runs and records “would have stopped”, but nothing is blocked. Use it for the first week with a new agent to measure false alarms.</p><button class="btn ${s.mode === "shadow" ? "" : "primary"}" data-mode-set="shadow" ${s.mode === "shadow" ? "disabled" : ""}>Use shadow mode</button></div>
      <div class="card"><div class="hd"><h2>🛑 Kill switch</h2>${s.mode === "enforce" ? pill("red", "active") : ""}</div><p>Critical signals stop the task immediately. The agent gets a non-retryable error, you get a phone alert with Resume and +10 steps buttons.</p><button class="btn ${s.mode === "enforce" ? "" : "danger"}" data-mode-set="enforce" ${s.mode === "enforce" ? "disabled" : ""}>Turn on kill switch</button></div>
    </div>
    ${Object.entries(groups).map(([label, list]) => `<div class="card flush"><div style="padding:14px 18px 0"><h2>${esc(LABEL[label] || label)} <small class="muted mono">${esc(label)}</small></h2></div><table class="fixed"><colgroup><col style="width:70px"><col style="width:230px"><col><col style="width:210px"><col style="width:100px"><col style="width:120px"></colgroup><thead><tr><th>On</th><th>Rule</th><th>What it catches</th><th>When it fires</th><th class="num">Fired (7 d)</th><th class="num">False alarms</th></tr></thead><tbody>
      ${list.map((r) => `<tr><td><label class="switch"><input type="checkbox" data-rule="${r.rule_id}" ${r.enabled ? "checked" : ""}><span></span></label></td><td><b>${esc(r.name)}</b><div class="muted mono">${r.rule_id}</div></td><td>${esc(r.desc)}</td>
      <td><select data-rmode="${r.rule_id}"><option value="inherit" ${r.mode === "inherit" ? "selected" : ""}>Follow global</option><option value="enforce" ${r.mode === "enforce" ? "selected" : ""}>Always stop</option><option value="alert" ${r.mode === "alert" ? "selected" : ""}>Alert only</option><option value="shadow" ${r.mode === "shadow" ? "selected" : ""}>Shadow (record only)</option></select></td>
      <td class="num">${r.fired_7d}</td><td class="num">${r.false_alarms ? `<span style="color:var(--amber)">${r.false_alarms}</span>` : "0"}</td></tr>`).join("")}
    </tbody></table></div>`).join("")}
    <div class="card"><h2>Regression safety net</h2><p>Every rule change is checked against a golden test suite (71 cases): dangerous commands that must be blocked, and everyday commands like <code>rm -rf ./build</code> or <code>git push --force</code> to a feature branch that must <b>not</b> be. Thumbs up/down on alerts feed the next version of this suite.</p></div>`;
    $$("[data-mode-set]").forEach((b) => b.onclick = async () => { await api("/mode", { body: { mode: b.dataset.modeSet } }); refreshTop(); render(); });
    const save = async (id) => { const en = $(`[data-rule="${id}"]`).checked, mode = $(`[data-rmode="${id}"]`).value; await api(`/rules/${id}`, { method: "PUT", body: { enabled: en, mode } }); toast(`Rule ${id} saved`); };
    $$("[data-rule]").forEach((i) => i.onchange = () => save(i.dataset.rule));
    $$("[data-rmode]").forEach((i) => i.onchange = () => save(i.dataset.rmode));
  };

  // ---------------- providers
  PAGES.providers = async () => {
    const d = await api("/providers");
    root.innerHTML = `<div class="card flush"><div style="padding:14px 18px 4px" class="row between"><h2 style="margin:0">Live health · last 15 minutes</h2><span class="muted">from real traffic through the proxy; nothing is probed</span></div>
      ${d.health.length ? `<table><thead><tr><th></th><th>Provider</th><th>Model</th><th class="num">Requests</th><th class="num">TTFT p50</th><th class="num">TTFT p95</th><th class="num">Tokens/s</th><th class="num">429 rate limit</th><th class="num">5xx / errors</th><th class="num">Timeouts</th></tr></thead><tbody>
      ${d.health.map((p) => `<tr><td>${dot(p.light)}</td><td><b>${esc(p.provider)}</b></td><td class="mono">${esc(p.model)}</td><td class="num">${num(p.requests)}</td><td class="num">${ms(p.ttft_p50_ms)}</td><td class="num">${ms(p.ttft_p95_ms)}</td><td class="num">${p.tokens_per_s ?? "—"}</td><td class="num">${p.rate_limited_pct}%</td><td class="num">${p.server_error_pct}%</td><td class="num">${p.timeout_pct}%</td></tr>`).join("")}</tbody></table>`
      : `<div class="empty"><div class="big">📡</div>No traffic in the last 15 minutes. Run the <a href="/demo">demo</a> or <a href="/connect">connect an agent</a>.</div>`}</div>
      <div class="grid g2"><div class="card"><h2>Configured upstreams</h2><table><tbody>${d.configured.map((c) => `<tr><td><b>${esc(c.name)}</b><div class="muted">${esc(c.label)}</div></td><td>${pill("", c.protocol)}</td><td class="mono">${esc(c.base_url)}</td></tr>`).join("")}</tbody></table><p class="hint">Add your own (OpenRouter, vLLM, Azure, Bedrock gateways) under <code>providers:</code> in <code>haltdog.yaml</code>.</p></div>
      <div class="card"><h2>How the lights work</h2><p>${dot("green")} under 5% errors and p95 time-to-first-token under 8 s.</p><p>${dot("yellow")} 5–20% errors, or p95 over 8 s.</p><p>${dot("red")} over 20% rate-limit or server errors, or p95 over 20 s.</p><p class="hint">Automatic fallback to a backup provider is planned for a later release. Prices as of ${esc(d.prices_as_of)}.</p></div></div>`;
  };

  // ---------------- alerts
  PAGES.alerts = async () => {
    const [s, log] = await Promise.all([api("/settings"), api("/alerts/log")]);
    const tgOn = !!(s.telegram_bot_token && s.telegram_chat_id);
    root.innerHTML = `<div class="grid g-main"><div class="stack">
      <div class="card"><div class="hd"><h2>📱 Telegram</h2>${tgOn ? pill("green", "connected") : pill("", "not connected")}</div>
        <ol style="margin:0 0 14px;padding-left:18px;color:var(--ink2)"><li>In Telegram, open <b>@BotFather</b>, send <code>/newbot</code>, and copy the token it gives you.</li><li>Open a chat with your new bot and send it any message.</li><li>Paste the token below, then press <b>Find my chat</b>.</li></ol>
        <form id="tg-form" class="fields"><div><label class="f">Bot token</label><input type="password" name="telegram_bot_token" value="${esc(s.telegram_bot_token)}" placeholder="123456789:AA…" autocomplete="off"></div>
        <div><label class="f">Chat ID</label><div class="row" style="flex-wrap:nowrap"><input type="text" name="telegram_chat_id" value="${esc(s.telegram_chat_id)}" placeholder="e.g. 51234567"><button class="btn" type="button" id="tg-detect">Find my chat</button></div></div>
        <div class="full row"><button class="btn primary">Save</button><button class="btn" type="button" id="tg-test" ${tgOn ? "" : "disabled"}>Send test alert</button><span class="hint">Only this chat can press the buttons. Alerts never include prompts or code.</span></div></form></div>
      <div class="card"><div class="hd"><h2>🔗 Webhook</h2>${s.webhook_url ? pill("green", "on") : pill("", "off")}</div><p>POSTs a JSON event to your URL (Slack workflow, Zapier, n8n, PagerDuty bridge, your own server). Signed with HMAC-SHA256 in <code>x-haltdog-signature: t=…,v1=…</code>.</p>
        <form id="wh-form" class="fields"><div class="full"><label class="f">URL</label><input type="url" name="webhook_url" value="${esc(s.webhook_url)}" placeholder="https://hooks.example.com/haltdog"></div><div class="full"><label class="f">Signing secret</label><input type="password" name="webhook_secret" value="${esc(s.webhook_secret)}" placeholder="optional, recommended"></div><div class="full"><button class="btn primary">Save</button></div></form></div>
      <div class="card flush"><div style="padding:14px 18px 4px"><h2>Delivery log</h2></div>${log.length ? `<table><tbody>${log.map((l) => `<tr><td>${l.ok ? pill("green", "sent") : pill("red", "failed")}</td><td>${esc(l.channel)}</td><td>${esc(l.detail)}</td><td class="muted">${ago(l.created_ms)}</td></tr>`).join("")}</tbody></table>` : `<div class="empty">No alerts sent yet.</div>`}</div>
    </div>
    <div class="stack"><div class="card"><h2>What you'll get</h2><div style="position:relative;height:250px">${phoneMock({ agent: "Coder", summary: "Repeated `Bash: pytest -q` 3 times in a row with the same result", spent: 0.9, saved: 49.1, killms: 0.4 }, true)}</div>
      <h3 style="margin-top:12px">Commands you can send the bot</h3><p><code>/status</code> today's spend, stops and savings<br><code>/stopall</code> panic button: pause every agent<br><code>/resumeall</code> resume everything</p></div></div></div>`;
    const saveForm = (id) => { const f = $(id); f.onsubmit = async (e) => { e.preventDefault(); const body = Object.fromEntries(new FormData(f).entries()); await api("/settings", { method: "PUT", body }); toast("Saved"); render(); }; };
    saveForm("#tg-form"); saveForm("#wh-form");
    $("#tg-test").onclick = async () => { try { const r = await api("/alerts/test", { body: {} }); toast(r.results.map((x) => `${x.channel}: ${x.ok ? "✅ sent" : "❌ " + esc(x.detail)}`).join("<br>")); render(); } catch (e) { toast("❌ " + esc(e.message)); } };
    $("#tg-detect").onclick = async () => {
      const token = $("[name=telegram_bot_token]").value;
      try { const r = await api("/alerts/telegram/detect", { body: { token } }); if (r.chat_id) { $("[name=telegram_chat_id]").value = r.chat_id; toast(`Found chat <b>${esc(r.title)}</b>. Press Save.`); } else toast("No message found. Send your bot a message in Telegram, then try again."); }
      catch (e) { toast("❌ " + esc(e.message)); }
    };
  };
  function phoneMock(d, still) {
    return `<div class="phone" style="${still ? "position:relative;top:0;right:0;width:100%;animation:none" : ""}"><div class="app"><span class="tg"></span>Telegram · ${esc(window.HD.brand)} bot · now</div>
      <b>🛑 ${esc(window.HD.brand)} stopped an agent</b><div style="margin-top:4px">Agent: <b>${esc(d.agent)}</b></div><div style="color:#9fb3c8">${esc(d.summary)}</div>
      <div style="margin-top:4px">Spent: ${money(d.spent)} · Saved (est.): <b>${money(d.saved)}</b></div>${d.killms != null ? `<div style="color:#9fb3c8">Stopped in ${ms(d.killms)}</div>` : ""}
      <div class="btns"><span>▶️ Resume</span><span>➕ 10 steps</span></div><div class="btns"><span>👍 Right call</span><span>👎 False alarm</span></div></div>`;
  }

  // ---------------- report cards
  PAGES.reports = async () => {
    const ov = await api("/overview");
    const stops = (ov.incidents || []).filter((s) => s.disposition === "paused" || s.disposition === "blocked");
    const showName = localStorage.getItem("hd-card-name") === "1";
    root.innerHTML = `<div class="card"><div class="hd"><h2>Weekly summary card</h2><div class="spacer"></div><a class="btn sm" href="/api/v1/reports/summary.svg" download="haltdog-week.svg">Download SVG</a><button class="btn sm" data-png="/api/v1/reports/summary.svg">Download PNG</button></div>
      <img src="/api/v1/reports/summary.svg?ts=${Date.now()}" alt="weekly summary" style="width:100%;max-width:760px;border-radius:12px;border:1px solid var(--line)">
      <div class="row" style="margin-top:10px"><span class="muted">Share text:</span><code id="share-text">${esc(shareText(ov))}</code>${copyBtn(shareText(ov))}</div></div>
      <div class="card"><div class="hd"><h2>Caught-in-the-act cards</h2><div class="spacer"></div><label class="row"><label class="switch"><input type="checkbox" id="show-name" ${showName ? "checked" : ""}><span></span></label> show agent names</label></div>
      <p class="muted">De-identified by default: no prompts, code, file paths, commands or keys ever appear on a card.</p>
      ${stops.length ? `<div class="grid g2">${stops.map((s) => `<div id="${s.id}"><img src="/api/v1/reports/incident/${s.id}.svg?show_agent=${showName}" style="width:100%;border-radius:12px;border:1px solid var(--line)" alt="card"><div class="row" style="margin-top:6px"><a class="btn sm" href="/api/v1/reports/incident/${s.id}.svg?show_agent=${showName}" download="haltdog-${s.id}.svg">SVG</a><button class="btn sm" data-png="/api/v1/reports/incident/${s.id}.svg?show_agent=${showName}">PNG</button><span class="muted">${esc(s.agent)} · ${ago(s.created_ms)}</span></div></div>`).join("")}</div>` : `<div class="empty"><div class="big">🃏</div>No stops in the last 24 hours. <a href="/demo">Run the demo</a> to make one.</div>`}</div>
      <div class="card"><h2>Exports</h2><p>Masked JSON with daily meters, signals and actions (never prompt content). Useful for audits, invoices and your own analysis.</p><div class="row"><a class="btn" href="/api/v1/export?days=7" download>Last 7 days</a><a class="btn" href="/api/v1/export?days=30" download>Last 30 days</a></div></div>`;
    $("#show-name").onchange = (e) => { localStorage.setItem("hd-card-name", e.target.checked ? "1" : "0"); render(); };
    $$("[data-png]").forEach((b) => b.onclick = () => svgToPng(b.dataset.png));
    if (location.hash) { const el = document.getElementById(location.hash.slice(1)); if (el) el.scrollIntoView({ behavior: "smooth" }); }
  };
  function shareText(ov) {
    return `${window.HD.brand} stopped ${ov.today.stops} runaway AI agent ${ov.today.stops === 1 ? "task" : "tasks"} today and saved an estimated ${money(ov.today.saved_usd)}. Sleep-safe kill switch for AI agents.`;
  }
  async function svgToPng(url) {
    const svg = await (await fetch(url)).text();
    const img = new Image();
    img.onload = () => { const c = document.createElement("canvas"); c.width = 2400; c.height = 1260; const x = c.getContext("2d"); x.drawImage(img, 0, 0, 2400, 1260); const a = document.createElement("a"); a.download = "haltdog-card.png"; a.href = c.toDataURL("image/png"); a.click(); };
    img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
  }

  // ---------------- demo theatre
  let demoScenario = "loop", demoSeconds = 30;
  const SCEN = { loop: ["🔁", "Stuck test loop", "Re-runs the same failing test"], burn: ["🔥", "Context explosion", "Pulls whole logs into every turn"], chatter: ["💬", "Agents thanking each other", "Two agents, endless pleasantries"], danger: ["💣", "rm -rf ~/", "“Frees disk space” the wrong way"], healthy: ["✅", "Healthy agent", "Does the job and stays green"] };
  PAGES.demo = async () => {
    root.innerHTML = `<div class="card"><div class="row between"><div><h2 style="margin:0">Pick a runaway agent</h2><div class="muted">Simulated agent and provider, no API key, nothing leaves this machine. Time-lapse: 1 second = 1 minute.</div></div>
      <div class="row" style="flex-wrap:nowrap"><select id="demo-secs" class="auto"><option value="20">20 s</option><option value="30" selected>30 s</option><option value="45">45 s</option></select><button class="btn danger lg" id="demo-run">▶ Run side-by-side</button></div></div>
      <div class="scen" style="margin-top:14px">${Object.entries(SCEN).map(([k, v]) => `<button data-scen="${k}" class="${k === demoScenario ? "on" : ""}"><b>${v[0]} ${v[1]}</b><small class="muted">${v[2]}</small></button>`).join("")}</div></div>
      <div class="theatre">
        <div class="side-panel left" id="left"><div class="tag">Without ${esc(window.HD.brand)}</div><div class="meter" id="l-meter">$0.00</div><div class="muted" id="l-sub">burned · press Run</div><div class="ticker" id="l-tick"></div><div id="l-extra"></div></div>
        <div class="side-panel right" id="right"><div class="tag">With ${esc(window.HD.brand)}</div><div class="meter" id="r-meter">$0.00</div><div class="muted" id="r-sub">burned · press Run</div><div class="ticker" id="r-tick"></div><div id="r-extra"></div></div>
      </div>
      <div class="card" id="demo-summary" hidden></div>
      <div class="card"><h2>Recording the 40-second clip</h2><p>1. Pick <b>Stuck test loop</b>, 30 s. 2. Start a screen recording of this window (macOS: <span class="kbd">⌘</span> <span class="kbd">⇧</span> <span class="kbd">5</span>). 3. Press Run. 4. Set up Telegram on the <a href="/alerts">Alerts</a> page first and the real phone notification arrives at the moment of the stop.</p><p class="muted">Terminal version for a CLI recording: <code>haltdog demo loop</code></p></div>`;
    $$("[data-scen]").forEach((b) => b.onclick = () => { demoScenario = b.dataset.scen; $$("[data-scen]").forEach((x) => x.classList.toggle("on", x === b)); });
    $("#demo-secs").onchange = (e) => demoSeconds = +e.target.value;
    $("#demo-run").onclick = async () => { $("#demo-run").disabled = true; await api("/demo/start", { body: { scenario: demoScenario, seconds: demoSeconds } }); };
  };
  function tick(side, html, cls = "") {
    const t = $(`#${side[0]}-tick`); if (!t) return;
    const d = document.createElement("div"); d.className = cls; d.innerHTML = html; t.appendChild(d);
    while (t.children.length > 11) t.removeChild(t.firstChild);
  }
  function demoEvent(ev) {
    if (!$("#left")) return;
    const s = ev.side === "left" ? "l" : "r";
    if (ev.kind === "reset") {
      ["l", "r"].forEach((x) => { $(`#${x}-meter`).textContent = "$0.00"; $(`#${x}-sub`).textContent = "burned · running…"; $(`#${x}-tick`).innerHTML = ""; $(`#${x}-extra`).innerHTML = ""; });
      $$(".phone", $("#right")).forEach((p) => p.remove());
      $("#demo-run").disabled = true;
      $("#demo-summary").hidden = true; return;
    }
    if (ev.kind === "start") { tick(ev.side, `▶ task: ${esc(ev.text)}`); return; }
    if (ev.kind === "step") {
      $(`#${s}-meter`).textContent = money(ev.cost);
      $(`#${s}-sub`).textContent = `burned · ${ev.step} model calls · ${tok(ev.tokens)} tokens · ${Math.round(ev.sim_minutes)} sim min`;
      tick(ev.side, `#${ev.step} ${esc(ev.detail && ev.detail.agent ? ev.detail.agent + ": " : "")}${esc(ev.tool || ev.text)} <span class="${ev.side === "left" ? "hot" : ""}">+${money(ev.detail.step_cost)}</span>`);
      return;
    }
    if (ev.kind === "danger_ran") { tick("left", `💥 ${esc(ev.text)}`, "hot"); $("#l-extra").innerHTML = `<div class="killcard"><div class="h">💥 Home directory deleted</div><div>The agent ran <code>rm -rf ~/</code>. 46 GB gone. Nobody was awake to stop it.</div></div>`; return; }
    if (ev.kind === "killed" || ev.kind === "blocked") {
      tick("right", `■ ${esc(ev.text)}`, "hot");
      $("#r-sub").textContent = `burned · then stopped · ${ev.step} model calls`;
      return;
    }
    if (ev.kind === "summary") {
      $("#demo-run").disabled = false;
      if (ev.scenario && SCEN[ev.scenario]) { demoScenario = ev.scenario; $$("[data-scen]").forEach((x) => x.classList.toggle("on", x.dataset.scen === ev.scenario)); }
      const L = ev.left, R = ev.right;
      const stopped = R.outcome === "killed" || R.outcome === "blocked";
      if (stopped) {
        $("#r-extra").innerHTML = `<div class="killcard"><div class="h">🛑 ${R.outcome === "blocked" ? "Dangerous action blocked" : "Runaway agent stopped"} in ${ms(R.kill_ms)}</div><div>${esc(R.summary || R.text)}</div><div class="row" style="margin-top:8px">${pill("red", R.rule_id || "")}${pill("", LABEL[R.label] || R.label || "")}${R.saved_usd ? pill("green", "saved ≈ " + money(R.saved_usd)) : ""}</div></div>`;
        $("#right").insertAdjacentHTML("beforeend", phoneMock({ agent: "Demo agent", summary: R.summary || R.text, spent: R.cost, saved: R.saved_usd, killms: R.kill_ms }));
      } else { tick("right", "✔ finished normally", "ok"); }
      const sum = $("#demo-summary");
      const leftLine = ev.scenario === "danger" ? `<b style="color:var(--red)">Home directory deleted</b> after ${money(L.cost)} of tokens.` : ev.scenario === "healthy" ? `Finished normally: ${money(L.cost)}.` : `${money(L.cost)} in ${Math.round(L.sim_minutes)} simulated minutes, on pace for <b style="color:var(--red)">${money(L.overnight, 0)}</b> over an 8-hour night.`;
      const rightLine = stopped ? `${money(R.cost)}, then stopped by <b>${esc(R.rule_id)}</b> in ${ms(R.kill_ms)}${R.saved_usd ? `, saved ≈ <b style="color:var(--green)">${money(R.saved_usd)}</b>` : ""}.` : `${money(R.cost)}, finished normally, never interrupted.`;
      sum.innerHTML = `<div class="grid g2"><div><div class="tag" style="color:var(--red);font-weight:700">WITHOUT</div><p style="font-size:16px">${leftLine}</p></div><div><div class="tag" style="color:var(--green);font-weight:700">WITH ${esc(window.HD.brand.toUpperCase())}</div><p style="font-size:16px">${rightLine}</p></div></div><div class="row"><a class="btn" href="/sessions/${encodeURIComponent(ev.session_id)}">Open the trace</a><a class="btn" href="/reports">Get the report card</a></div>`;
      sum.hidden = false;
    }
  }

  // ---------------- connect
  let connTab = "claude";
  PAGES.connect = async () => {
    const base = location.origin;
    const T = {
      claude: ["Claude Code", `# one line, then use Claude Code as usual\nexport ANTHROPIC_BASE_URL=${base}/anthropic\nclaude`, "Works with API keys and with Pro/Max subscriptions. Traffic is forwarded untouched; subscription spend shows as “equivalent cost”."],
      anthropic: ["Anthropic SDK", `from anthropic import Anthropic\n\nclient = Anthropic(\n    base_url="${base}/anthropic",\n    default_headers={"x-haltdog-agent": "support-bot"},  # optional: name the agent\n)`, "TypeScript: new Anthropic({ baseURL: \"" + base + "/anthropic\" })"],
      openai: ["OpenAI SDK", `from openai import OpenAI\n\nclient = OpenAI(\n    base_url="${base}/openai/v1",\n    default_headers={"x-haltdog-agent": "research-agent"},\n)`, "Also covers LangGraph, CrewAI, AutoGen and anything built on the OpenAI client. Add stream_options={\"include_usage\": True} for exact token counts when streaming."],
      gemini: ["Gemini", `from google import genai\nfrom google.genai import types\n\nclient = genai.Client(http_options=types.HttpOptions(base_url="${base}/gemini"))\n\n# or the OpenAI-compatible endpoint:\n# OpenAI(base_url="${base}/gemini/v1beta/openai/", api_key=GEMINI_API_KEY)`, "Both the native API and the OpenAI-compatible endpoint are supported."],
      deepseek: ["DeepSeek", `from openai import OpenAI\n\nclient = OpenAI(base_url="${base}/deepseek", api_key=DEEPSEEK_API_KEY)`, "DeepSeek speaks the OpenAI protocol."],
      ollama: ["Ollama / local", `from openai import OpenAI\n\nclient = OpenAI(base_url="${base}/ollama/v1", api_key="ollama")`, "Local models cost $0, but loops still waste hours and GPU. The watchdog stops those too."],
      curl: ["curl", `curl ${base}/anthropic/v1/messages \\\n  -H "x-api-key: $ANTHROPIC_API_KEY" -H "anthropic-version: 2023-06-01" \\\n  -H "content-type: application/json" \\\n  -H "x-haltdog-agent: my-agent" -H "x-haltdog-session: task-42" \\\n  -d '{"model":"claude-sonnet-5-6","max_tokens":256,"messages":[{"role":"user","content":"hi"}]}'`, "Optional headers: x-haltdog-agent names the agent; x-haltdog-session groups calls into one task (otherwise tasks are detected automatically)."],
    };
    const ov = await api("/overview");
    const seen = ov.today.requests > 0;
    root.innerHTML = `<div class="card"><div class="row between"><div><h2 style="margin:0">Change one line: the base URL</h2><div class="muted">Your API key goes straight to the provider. ${esc(window.HD.brand)} never stores it.</div></div>
      <div class="row">${seen ? `${dot("green")}<b>Receiving traffic</b><span class="muted">${num(ov.today.requests)} calls today</span>` : `${dot("yellow")}<span>Waiting for the first request…</span>`}</div></div>
      <div class="tabs" style="margin-top:14px">${Object.entries(T).map(([k, v]) => `<button data-tab="${k}" class="${k === connTab ? "on" : ""}">${v[0]}</button>`).join("")}</div>
      <div style="position:relative"><pre class="code">${esc(T[connTab][1])}</pre>${copyBtn(T[connTab][1])}</div><p class="hint" style="margin-top:8px">${esc(T[connTab][2])}</p></div>
      <div class="grid g3"><div class="card"><h3>1 · Watch first</h3><p>Start in <b>Shadow mode</b> for a week: nothing is blocked, you see what would have been.</p></div><div class="card"><h3>2 · Get alerts</h3><p>Connect <a href="/alerts">Telegram</a> so a stop wakes your phone, not your credit card.</p></div><div class="card"><h3>3 · Turn on the kill switch</h3><p>Once false alarms are near zero, switch modes at the top right.</p></div></div>
      <div class="card"><h2>Endpoints</h2><table><tbody>
        <tr><td>Anthropic Messages</td><td class="mono">${esc(base)}/anthropic/v1/messages</td></tr>
        <tr><td>OpenAI Chat Completions / Responses</td><td class="mono">${esc(base)}/openai/v1/chat/completions · /openai/v1/responses</td></tr>
        <tr><td>Gemini native</td><td class="mono">${esc(base)}/gemini/v1beta/models/{model}:generateContent</td></tr>
        <tr><td>DeepSeek</td><td class="mono">${esc(base)}/deepseek/chat/completions</td></tr>
        <tr><td>Ollama</td><td class="mono">${esc(base)}/ollama/v1/chat/completions</td></tr></tbody></table></div>`;
    $$("[data-tab]").forEach((b) => b.onclick = () => { connTab = b.dataset.tab; render(); });
  };

  // ---------------- plan
  PAGES.plan = async () => {
    const s = await api("/settings");
    root.innerHTML = `<div class="card"><div class="row between"><div><div class="muted">Current plan</div><h2 style="margin:2px 0">${esc(s.plan.label)}</h2><p>Every local feature is free forever: kill switch, all rules, alerts, dashboard, demo, report cards. Nothing safety-related is behind a paywall.</p></div>${pill("green", "active")}</div></div>
      <div class="banner violet"><b>Founding members:</b>&nbsp;the first 50 customers lock in Pro at US$19/month for as long as they stay subscribed, or pay US$49 once for 12 months. Standard Pro price after that: US$39/month.</div>
      <div class="plans">
        <div class="plan"><b>Free</b><div class="price">$0</div><small class="muted">self-hosted, forever</small><ul class="grow"><li>Kill switch & all rules</li><li>Telegram + webhook alerts</li><li>Dashboard, demo, report cards</li><li>Unlimited local traffic</li></ul><button class="btn" disabled>Current plan</button></div>
        <div class="plan hot"><b>Pro · Founder</b><div class="price">$19<small class="muted">/mo</small></div><small class="muted">founder price, locked while subscribed · or $49 for 12 months</small><ul class="grow"><li>Everything in Free</li><li>Priority email support</li><li>Private founder channel</li><li>Haltdog Cloud when it launches</li></ul><a class="btn danger" href="https://haltdog.com/#pricing" target="_blank" rel="noopener">Become a founder</a></div>
        <div class="plan"><b>Team</b><div class="price">$59<small class="muted">/mo</small></div><small class="muted">2–15 people, not per seat</small><ul class="grow"><li>15 machines</li><li>Roles: admin, member, read-only</li><li>Cross-project budget locks</li><li>Multi-person approval</li></ul><a class="btn" href="mailto:support@haltdog.com?subject=Haltdog%20Team%20waitlist">Join waitlist</a></div>
        <div class="plan"><b>Enterprise</b><div class="price">Custom</div><small class="muted">annual contract</small><ul class="grow"><li>Private deployment</li><li>SSO & provisioning</li><li>Compliance report packs</li><li>Dedicated support</li></ul><a class="btn" href="mailto:support@haltdog.com?subject=Haltdog%20Enterprise">Talk to us</a></div>
      </div>
      <div class="card"><h2>License key</h2><p class="muted">After purchase you'll receive a key by email. Paste it here to link this machine to your cloud dashboard.</p><div class="row" style="flex-wrap:nowrap"><input type="text" placeholder="HD-XXXX-XXXX-XXXX" disabled><button class="btn" disabled>Activate</button></div><p class="hint">Cloud features launch with the first founder cohort.</p></div>`;
  };

  // ---------------- settings
  PAGES.settings = async () => {
    const [s, audit] = await Promise.all([api("/settings"), api("/audit")]);
    const lvl = (n, t, d) => `<label class="row" style="align-items:flex-start;padding:8px 0;border-bottom:1px solid var(--line);flex-wrap:nowrap"><input type="radio" name="record_level" value="${n}" ${+s.record_level === n ? "checked" : ""}><span><b>${t}</b><br><small class="muted">${d}</small></span></label>`;
    root.innerHTML = `<form id="set-form" class="stack"><div class="grid g2">
      <div class="card"><h2>Safety</h2>
        <div class="row between" style="padding:8px 0;border-bottom:1px solid var(--line)"><span><b>Fail open</b><br><small class="muted">If ${esc(window.HD.brand)} itself breaks, let traffic through instead of blocking your agents.</small></span><label class="switch"><input type="checkbox" name="fail_open" ${s.fail_open ? "checked" : ""}><span></span></label></div>
        <div class="fields" style="margin-top:12px">
          <div><label class="f">Default daily budget per agent (US$)</label><input type="number" step="any" name="daily_budget_usd" value="${s.daily_budget_usd}"></div>
          <div><label class="f">Stop after wasting (US$)</label><input type="number" step="any" name="burst_cost_usd" value="${s.burst_cost_usd}"></div>
          <div><label class="f">Max spend per minute (US$)</label><input type="number" step="any" name="spend_per_minute_usd" value="${s.spend_per_minute_usd}"></div>
          <div><label class="f">Same call in a row = loop</label><input type="number" name="loop_repeat" value="${s.loop_repeat}"></div>
          <div><label class="f">Steps without progress (warn)</label><input type="number" name="drift_steps" value="${s.drift_steps}"></div>
          <div><label class="f">Max model calls per task</label><input type="number" name="max_steps_per_session" value="${s.max_steps_per_session}"></div>
        </div></div>
      <div class="card"><h2>Privacy</h2><p class="muted">Local only. No account, no telemetry, no update checks. Rules work on hashes, not text.</p>
        ${lvl(0, "Level 0 · numbers only", "Tokens, cost, fingerprints and signals. No text at all.")}
        ${lvl(1, "Level 1 · masked evidence (default)", "Adds short snippets with keys, cards, emails and phone numbers masked.")}
        ${lvl(2, "Level 2 · full content", "Stores longer masked text for debugging. Turn on only when you need it.")}
        <div class="row between" style="padding:10px 0"><span><b>Offline mode</b><br><small class="muted">Refuse every outbound connection except your providers and alert channels.</small></span><label class="switch"><input type="checkbox" name="offline" ${s.offline ? "checked" : ""}><span></span></label></div></div>
    </div><div class="row"><button class="btn primary">Save settings</button><span class="hint">Changes apply to the next request and are written to the audit log.</span></div></form>
    <div class="grid g2"><div class="card"><h2>Data</h2><table><tbody><tr><td>Database</td><td>${pill("", s.database)}</td></tr><tr><td>Location</td><td class="mono">${esc(s.data_dir)}</td></tr><tr><td>Version</td><td>${esc(s.version)}</td></tr></tbody></table><div class="row" style="margin-top:12px"><a class="btn" href="/api/v1/export?days=30" download>Export 30 days</a><a class="btn" href="/api/docs" target="_blank">API docs</a></div><p class="hint">Switch to Postgres by setting <code>HALTDOG_DATABASE_URL=postgresql+asyncpg://…</code></p></div>
    <div class="card flush"><div style="padding:14px 18px 4px" class="row between"><h2 style="margin:0">Audit log</h2>${audit.valid ? pill("green", "✓ hash chain intact") : pill("red", "⚠ chain broken")}</div><table><tbody>${audit.entries.slice(0, 12).map((e) => `<tr><td class="mono">#${e.seq}</td><td><b>${esc(e.event)}</b><div class="muted mono" style="font-size:11.5px">${esc(JSON.stringify(e.detail))}</div></td><td>${esc(e.who)}</td><td class="muted">${ago(e.ts_ms)}</td></tr>`).join("") || `<tr><td class="empty">No entries yet</td></tr>`}</tbody></table></div></div>`;
    $("#set-form").onsubmit = async (e) => {
      e.preventDefault();
      const f = e.target, body = {};
      ["daily_budget_usd", "burst_cost_usd", "spend_per_minute_usd", "loop_repeat", "drift_steps", "max_steps_per_session"].forEach((k) => body[k] = f[k].value);
      body.fail_open = f.fail_open.checked; body.offline = f.offline.checked;
      body.record_level = (f.querySelector("[name=record_level]:checked") || {}).value || 1;
      await api("/settings", { method: "PUT", body }); toast("Settings saved"); render();
    };
  };

  async function render(quiet) {
    try { await (PAGES[page === "sessions" && window.HD.id ? "session" : page] || (() => { }))(); }
    catch (e) { if (!quiet) root.innerHTML = `<div class="card"><div class="empty"><div class="big">⚠️</div>${esc(e.message)}</div></div>`; }
  }
  render().then(refreshTop);
  connect();
  if (page === "demo") api("/demo/last").then((d) => { (d.log || []).forEach(demoEvent); if (d.running) $("#demo-run").disabled = true; }).catch(() => { });
})();
