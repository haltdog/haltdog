/* haltdog.com: theme, menu, copy buttons, the interactive preview, the 3 a.m. demo and legal tables of contents.
   Plain JavaScript, no dependencies, nothing sent anywhere. */
(function () {
  // D3-P1-11: /pricing and /prices land on the price list, also where _redirects is not applied
  if (/^\/(pricing|prices)\/?$/i.test(location.pathname)) { location.replace("/#pricing"); return; }
  "use strict";
  var root = document.documentElement;
  var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function $(s, el) { return (el || document).querySelector(s); }
  function $$(s, el) { return Array.prototype.slice.call((el || document).querySelectorAll(s)); }
  function icon(name) { return '<svg class="ic" aria-hidden="true"><use href="#i-' + name + '"/></svg>'; }

  /* ---------------------------------------------------------------- toast + dialog */
  var toastTimer;
  function toast(msg) {
    var t = $("#site-toast");
    if (!t) {
      t = document.createElement("div");
      t.id = "site-toast"; t.className = "toast"; t.setAttribute("role", "status");
      document.body.appendChild(t);
    }
    t.textContent = msg; t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, 2800);
  }
  function dialog(opts) {
    var d = document.createElement("dialog");
    d.className = "confirm";
    d.setAttribute("aria-labelledby", "dlg-title");
    d.innerHTML = '<div class="box"><button class="icon-btn x" type="button" aria-label="Close" data-close>' + icon("x") + "</button>" +
      '<h2 id="dlg-title"></h2><p></p><div class="row"></div></div>';
    $("h2", d).textContent = opts.title;
    $("p", d).textContent = opts.body;
    var row = $(".row", d);
    (opts.actions || []).forEach(function (a) {
      var el = document.createElement(a.href ? "a" : "button");
      el.className = "btn" + (a.primary ? " primary" : "");
      el.textContent = a.label;
      if (a.href) el.href = a.href; else el.type = "button";
      if (a.close !== false) el.setAttribute("data-close", "");
      row.appendChild(el);
    });
    d.addEventListener("click", function (e) {
      if (e.target === d || e.target.closest("[data-close]")) d.close();
    });
    d.addEventListener("close", function () { d.remove(); });
    document.body.appendChild(d);
    if (d.showModal) d.showModal(); else d.setAttribute("open", "");
    var first = $(".row .btn", d); if (first) first.focus();
    return d;
  }
  window.HaltdogSite = { toast: toast, dialog: dialog };

  /* ---------------------------------------------------------------- theme */
  function setTheme(t) {
    root.setAttribute("data-theme", t);
    try { localStorage.setItem("hd-site-theme", t); } catch (e) { /* private mode */ }
    $$("[data-theme-toggle]").forEach(function (b) {
      b.setAttribute("aria-label", t === "dark" ? "Use light appearance" : "Use dark appearance");
    });
  }
  setTheme(root.getAttribute("data-theme") === "dark" ? "dark" : "light");
  document.addEventListener("click", function (e) {
    if (e.target.closest("[data-theme-toggle]")) setTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark");
  });

  /* ---------------------------------------------------------------- mobile menu */
  var menuBtn = $("[data-menu]"), menu = $("#mobile-menu");
  function setMenu(open) {
    if (!menuBtn || !menu) return;
    menu.hidden = !open;
    menuBtn.setAttribute("aria-expanded", String(open));
    menuBtn.innerHTML = icon(open ? "x" : "menu");
    menuBtn.setAttribute("aria-label", open ? "Close menu" : "Open menu");
  }
  if (menuBtn) {
    menuBtn.addEventListener("click", function () { setMenu(menu.hidden); });
    menu.addEventListener("click", function (e) { if (e.target.closest("a")) setMenu(false); });
    document.addEventListener("keydown", function (e) { if (e.key === "Escape" && !menu.hidden) { setMenu(false); menuBtn.focus(); } });
    window.addEventListener("resize", function () { if (window.innerWidth > 860) setMenu(false); });
  }

  /* ---------------------------------------------------------------- copy buttons */
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-copy]");
    if (!b) return;
    var src = document.getElementById(b.getAttribute("data-copy"));
    if (!src) return;
    var text = src.textContent.replace(/\s+$/, "") + "\n";
    var done = function () {
      b.textContent = "Copied";
      setTimeout(function () { b.textContent = "Copy"; }, 2000);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { toast("Select the text to copy it."); });
    } else { toast("Select the text to copy it."); }
  });

  /* R2-02: what the preview's sidebar opens. Sample data only; Pro and Team items say which plan they are in. */
  function previewViews() {
    function tag(text, cls) { return '<span class="pv-tag' + (cls ? " " + cls : "") + '">' + text + "</span>"; }
    function row(cells) { return "<tr>" + cells.map(function (c) { return "<td>" + c + "</td>"; }).join("") + "</tr>"; }
    function table(head, rows) {
      return '<div class="pv-card pv-table"><table><thead><tr>' + head.map(function (h) { return "<th>" + h + "</th>"; }).join("") +
        "</tr></thead><tbody>" + rows.map(row).join("") + "</tbody></table></div>";
    }
    function plan(items) {
      return '<div class="pv-plans">' + items.map(function (it) {
        return '<div class="pv-card pv-plan">' + tag(it[0], it[1]) + "<p>" + it[2] + "</p></div>";
      }).join("") + "</div>";
    }
    function meter(spent, budget) {
      var p = Math.min(100, Math.round(100 * spent / budget));
      return '<span class="pv-meter"><i style="width:' + p + '%"' + (p >= 90 ? ' class="hot"' : "") + "></i></span>$" + spent.toFixed(2) + " of $" + budget.toFixed(2);
    }
    var go = '<p class="pv-more"><a href="#install">Install Haltdog</a> to see your own. <button type="button" class="pv-link" data-go="center">Back to the command center</button></p>';
    return {
      tasks: '<div class="pv-h"><span>Tasks today</span><span class="pv-dim">6 running · 1 stopped · 1 waiting for you</span></div>' +
        table(["Task", "Agent", "Status", "Spent"], [
          ["Fix the flaky checkout test", "Demo Coder", tag("Stopped: same test failed 3 times", "red"), "$0.90"],
          ["Nightly data sync", "Cron Agent", tag("Asked you: DROP TABLE orders", "orange"), "$0.12"],
          ["Refactor the billing module", "Claude Code", tag("Running", "green"), "$2.10"],
          ["Answer support tickets", "Support Bot", tag("Running", "green"), "$0.84"],
          ["Draft release notes", "Codex", tag("Done"), "$0.41"],
        ]) + plan([["Free", "", "Every task, every rule and the kill switch, on your computer."],
          ["Pro", "blue", "Night mode: a smaller budget and quicker stops from 11 pm to 7 am."]]) + go,
      agents: '<div class="pv-h"><span>Agents</span><span class="pv-dim">Spend against today\'s budget</span></div>' +
        table(["Agent", "Today", "Calls", "Last check"], [
          ["Claude Code", meter(2.10, 10), "41", "Healthy fix cycle"],
          ["Support Bot", meter(0.84, 3), "118", "Customer budget: 2 people held"],
          ["Demo Coder", meter(0.90, 1), "3", tag("Stopped", "red")],
          ["Codex", meter(0.41, 5), "9", "Quiet"],
        ]) + plan([["Pro", "blue", "Alerts to Slack, Microsoft Teams, Discord and email, chosen per kind of alert."],
          ["Team · waitlist", "violet", "Which teammates' computers are connected, such as 6 of 8, in one place."]]) + go,
      reports: '<div class="pv-h"><span>Report cards</span><span class="pv-dim">December, sample data</span></div>' +
        '<div class="pv-card pv-report"><div><small>AI spend</small><b>$182.40</b></div><div><small>Saved by stops (est.)</small><b class="g">$611.90</b></div><div><small>Would have cost</small><b>$794.30</b></div></div>' +
        '<div class="pv-card pv-quiet">Haltdog paid for Pro on 3 Dec, 3 days into the month.</div>' +
        table(["Agent this week", "Health", "Why"], [
          ["Claude Code", tag("Good", "green"), "Spend steady, no stops"],
          ["Demo Coder", tag("Look at it", "red"), "Stopped 3 times"],
          ["Support Bot", tag("Watch", "orange"), "Spend up by half"],
        ]) + plan([["Pro", "blue", "The month's report of spend, savings and every stop, sent to your team on the 1st, plus an audit pack your auditor checks offline."]]) + go,
      plan: '<div class="pv-h"><span>Plan</span><span class="pv-dim">Why Pro, if Free already stops runaway agents?</span></div>' +
        plan([["Free", "", "The kill switch, every rule, Telegram and webhook alerts, the dashboard. Unlimited, on your computer, forever."],
          ["Pro", "blue", "Team alerts in Slack, Teams, Discord and email; night mode; the monthly report and audit pack. Your key arrives the moment you pay."],
          ["Team · waitlist", "violet", "Up to 15 machines, roles, shared budgets and two-person approval for resumes."]]) + go,
    };
  }

  /* ---------------------------------------------------------------- interactive preview (sample data only) */
  var pv = $("#preview");
  if (pv) {
    var st = { mode: "enforce", panic: false, stopped: true, open: false, view: "center" };
    var SIGNALS = [
      ["Same test failed 3 times", "npm test, identical error each time", "Stopped", true],
      ["Repeated tool call", "Same command and same result, 3 in a row", "Alert", false],
      ["Context jump", "Prompt grew from 40k to 118k tokens", "Alert", false],
      ["Spend per minute", "$0.31 a minute, rising", "Recorded", false],
    ];
    var badge = $(".pv-side em", pv), panicBtn = $(".pv-panic", pv);
    var body = $(".pv-body", pv), title = $(".pv-top .t", pv), centerHtml = body.innerHTML;
    var VIEWS = previewViews();
    function show(view) {
      st.view = view;
      $$(".pv-side a", pv).forEach(function (a) {
        var on = a.getAttribute("data-view") === view;
        a.classList.toggle("on", on);
        if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
      });
      var link = $('.pv-side a[data-view="' + view + '"]', pv);
      title.textContent = link ? link.textContent.replace(/\d+$/, "") : "Command center";
      body.innerHTML = view === "center" ? centerHtml : VIEWS[view];
      if (view === "center") paint();
    }
    function paint() {
      if (st.view && st.view !== "center") return;
      var hero = $(".pv-hero", pv), needs = $(".pv-needs", pv);
      var s, title, sub, cls;
      if (st.panic) { cls = "st-red"; s = "Panic active"; title = "All agents paused."; sub = "Every new request is refused until you resume."; }
      else if (st.mode === "shadow") { cls = "st-orange"; s = "Watch only"; title = st.stopped ? "1 task needs you." : "All quiet."; sub = "Problems are recorded. Tasks keep running."; }
      else if (st.stopped) { cls = "st-green"; s = "Protection on"; title = "1 task needs you."; sub = "5 running. Demo Coder is paused for review."; }
      else { cls = "st-green"; s = "Protection on"; title = "All quiet."; sub = "6 running. Nothing needs you right now."; }
      hero.innerHTML = '<span class="s ' + cls + '">' + s + "</span><b>" + title + "</b><p>" + sub + "</p>";
      panicBtn.textContent = st.panic ? "Resume all" : "Panic";
      panicBtn.classList.toggle("resume", st.panic);
      $$(".pv-seg button", pv).forEach(function (b) { b.setAttribute("aria-pressed", String(b.getAttribute("data-mode") === st.mode)); });
      badge.hidden = !st.stopped;
      if (st.stopped) {
        var sig = SIGNALS.map(function (x) {
          return '<div class="pv-sig"><div>' + x[0] + "<small>" + x[1] + '</small></div><span class="tag' + (x[3] ? " red" : "") + '">' + x[2] + "</span></div>";
        }).join("");
        needs.innerHTML = '<div class="pv-card pv-need"><span class="pv-av">DC</span><div><div class="who"><b>Demo Coder</b><span class="pv-pill">Stopped</span><small>2 min ago · $0.90 spent</small></div>' +
          "<p>Haltdog stopped Demo Coder after three identical test failures.</p>" +
          '<button class="pv-link" type="button" data-pv="expand" aria-expanded="' + st.open + '">4 alerts for one task' + icon("chevron") + "</button></div>" +
          '<button class="pv-btn" type="button" data-pv="resume">Resume</button>' +
          (st.open ? '<div class="pv-sigs">' + sig + "</div>" : "") + "</div>";
      } else {
        needs.innerHTML = '<div class="pv-card pv-quiet"><span class="st-green">' + icon("check-circle") + "</span>Nothing needs you. Haltdog keeps watching.</div>";
      }
    }
    pv.addEventListener("click", function (e) {
      var t = e.target.closest("[data-pv],[data-mode],.pv-panic,.pv-side a,.pv-h a,[data-go]");
      if (!t) return;
      e.preventDefault();
      var act = t.getAttribute("data-pv");
      var view = t.getAttribute("data-view") || t.getAttribute("data-go") || (t.closest(".pv-h") ? "tasks" : "");
      if (view === "demo") { jumpToDemo(); return; }
      if (view && VIEWS[view] !== undefined || view === "center") { show(view); return; }
      if (t.hasAttribute("data-mode")) {
        st.mode = t.getAttribute("data-mode");
        toast(st.mode === "shadow" ? "Watch only: problems are recorded, nothing is stopped." : "Protect is on: runaway tasks are stopped.");
      } else if (t.classList.contains("pv-panic")) {
        st.panic = !st.panic;
        toast(st.panic ? "All agents paused. This is sample data." : "All agents resumed.");
      } else if (act === "resume") {
        st.stopped = false; st.open = false; toast("Demo Coder resumed.");
      } else if (act === "expand") {
        st.open = !st.open;
      } else if (act === "theme") {
        setTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark"); return;
      } else {
        toast("This is a preview with sample data. Install Haltdog to open your own command center.");
        return;
      }
      if (st.view !== "center") show("center");
      paint();
      if (act === "expand") { var x = $("[data-pv=expand]", pv); if (x) x.focus(); }
    });
    paint();
  }

  /* ---------------------------------------------------------------- the 3 a.m. demo */
  var demoBtn = $("[data-demo]");
  if (demoBtn) {
    var W = { cost: $("#wo-cost"), state: $("#wo-state"), bar: $("#wo-bar"), facts: $("#wo-facts") };
    var H = { cost: $("#wi-cost"), state: $("#wi-state"), bar: $("#wi-bar"), facts: $("#wi-facts") };
    var running = false, span = 30;  // simulated minutes: 30, or 480 for an 8-hour night
    var result = $("#demo-result"), saved = $("#demo-saved"), share = $("[data-demo-share]");
    function money(v) { return "$" + v.toFixed(2).replace(/\B(?=(\d{3})+(?!\d))/g, ","); }
    function tokens(n) { return n >= 1e6 ? (n / 1e6).toFixed(2).replace(/0$/, "") + "M" : Math.round(n / 1000) + "k"; }
    function facts(calls, mins) { return calls.toLocaleString("en-US") + " calls · " + tokens(calls * 15000) + " tokens · " + mins + " sim min"; }
    function frame(p) {
      var calls = Math.round(3 * span * p), mins = Math.round(span * p), stopAt = 3 / span;
      W.cost.textContent = money(0.30 * calls);
      W.bar.style.width = (96 * p) + "%";
      W.facts.textContent = facts(calls, mins);
      W.state.textContent = p >= 1 ? "Still running" : "Running";
      var hc = Math.min(3, calls), hm = Math.min(3, mins);
      H.cost.textContent = money(0.30 * hc);
      H.bar.style.width = (10 * Math.min(1, p / stopAt)) + "%";
      H.facts.textContent = facts(hc, hm);
      H.state.textContent = p >= stopAt ? "Stopped in 0.4 ms" : "Running";
    }
    function line() {
      var full = 0.30 * 3 * span;
      return "Haltdog stopped a stuck AI agent after 3 calls ($0.90). Left alone " + (span >= 480 ? "overnight (8 hours)" : "for 30 minutes") +
        " it would have cost " + money(full) + " (simulated). Free and self-hosted: https://haltdog.com";
    }
    function idle() {
      [W, H].forEach(function (s) { s.cost.textContent = "$0.00"; s.bar.style.width = "0%"; s.facts.textContent = facts(0, 0); s.state.textContent = "Not started"; });
      if (result) result.hidden = true;
    }
    $$("[data-span]").forEach(function (b) {
      b.addEventListener("click", function () {
        if (running) return;
        span = Number(b.getAttribute("data-span")) || 30;
        $$("[data-span]").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
        idle();
        demoBtn.textContent = "Play the 9-second demo";
      });
    });
    if (share) {
      share.addEventListener("click", function () {
        var text = line();
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () { toast("Copied. Paste it to your boss or your engineer."); },
            function () { toast(text); });
        } else { toast(text); }
      });
    }
    demoBtn.addEventListener("click", function () {
      if (running) return;
      running = true; demoBtn.disabled = true; demoBtn.textContent = "Running the demo…";
      var dur = reduced ? 1 : 9000, t0 = performance.now();
      (function tick(now) {
        var p = Math.min(1, (now - t0) / dur);
        frame(p);
        if (p < 1) { requestAnimationFrame(tick); return; }
        running = false; demoBtn.disabled = false; demoBtn.textContent = "Run it again";
        if (result && saved) {
          saved.textContent = "Haltdog saved " + money(0.30 * 3 * span - 0.90) + (span >= 480 ? " tonight." : " in 30 minutes.");
          result.hidden = false;
        }
      })(t0);
    });
  }

  /* the hero's demo button and the preview's Live demo: scroll to the 3 a.m. demo and play the overnight run */
  function jumpToDemo() {
    var sec = $("#problem"), night = $('[data-span="480"]'), play = $("[data-demo]");
    if (sec) sec.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
    if (night && night.getAttribute("aria-pressed") !== "true") night.click();
    if (play && !play.disabled) setTimeout(function () { play.click(); }, reduced ? 0 : 600);
  }
  $$("[data-demo-jump]").forEach(function (a) { a.addEventListener("click", function (e) { e.preventDefault(); jumpToDemo(); }); });

  /* ---------------------------------------------------------------- legal: on this page */
  var toc = $(".toc");
  if (toc && "IntersectionObserver" in window) {
    var links = {};
    $$("a", toc).forEach(function (a) { links[a.getAttribute("href").slice(1)] = a; });
    var seen = {};
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) { seen[en.target.id] = en.isIntersecting; });
      Object.keys(links).forEach(function (id) { links[id].classList.toggle("on", !!seen[id]); });
    }, { rootMargin: "-80px 0px -35% 0px" });
    $$(".legal h2[id]").forEach(function (h) { io.observe(h); });
  }
})();
