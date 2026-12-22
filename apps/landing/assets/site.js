/* haltdog.com: theme, menu, copy buttons, the interactive preview, the 3 a.m. demo and legal tables of contents.
   Plain JavaScript, no dependencies, nothing sent anywhere. */
(function () {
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

  /* ---------------------------------------------------------------- interactive preview (sample data only) */
  var pv = $("#preview");
  if (pv) {
    var st = { mode: "enforce", panic: false, stopped: true, open: false };
    var SIGNALS = [
      ["Same test failed 3 times", "npm test, identical error each time", "Stopped", true],
      ["Repeated tool call", "Same command and same result, 3 in a row", "Alert", false],
      ["Context jump", "Prompt grew from 40k to 118k tokens", "Alert", false],
      ["Spend per minute", "$0.31 a minute, rising", "Recorded", false],
    ];
    var hero = $(".pv-hero", pv), needs = $(".pv-needs", pv), badge = $(".pv-side em", pv);
    var panicBtn = $(".pv-panic", pv);
    function paint() {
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
      var t = e.target.closest("[data-pv],[data-mode],.pv-panic,.pv-side a,.pv-h a");
      if (!t) return;
      e.preventDefault();
      var act = t.getAttribute("data-pv");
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
    var running = false;
    function money(v) { return "$" + v.toFixed(2); }
    function tokens(n) { return n >= 1e6 ? (n / 1e6).toFixed(2).replace(/0$/, "") + "M" : Math.round(n / 1000) + "k"; }
    function facts(calls, mins) { return calls + " calls · " + tokens(calls * 15000) + " tokens · " + mins + " sim min"; }
    function frame(p) {
      var calls = Math.round(90 * p), mins = Math.round(30 * p);
      W.cost.textContent = money(0.30 * calls);
      W.bar.style.width = (96 * p) + "%";
      W.facts.textContent = facts(calls, mins);
      W.state.textContent = p >= 1 ? "Still running" : "Running";
      var hc = Math.min(3, calls), hm = Math.min(3, mins);
      H.cost.textContent = money(0.30 * hc);
      H.bar.style.width = (10 * Math.min(1, p / 0.1)) + "%";
      H.facts.textContent = facts(hc, hm);
      H.state.textContent = p >= 0.1 ? "Stopped in 0.4 ms" : "Running";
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
      })(t0);
    });
  }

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
