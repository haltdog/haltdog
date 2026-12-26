// Films the 60-second demo from the real product: a simulated agent stuck in a loop, side by side without and with
// Haltdog, then the report card exported as a picture. Nothing leaves this computer and no API key is used.
//
//   node scripts/demo/record.mjs [OUTDIR]          writes haltdog-demo-60s.mp4, haltdog-demo.gif and the exported card
//
// Needs Node 18+ with Playwright and its Chromium (npm i playwright && npx playwright install chromium), ffmpeg, and
// Haltdog itself: HALTDOG names the command (default "uv run haltdog"). The words on screen are in SCRIPT, below, and
// docs/demo-60s.md tells the same story line by line.
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const ROOT = resolve(fileURLToPath(import.meta.url), "../../..");
const OUT = resolve(process.argv[2] || join(ROOT, "dist", "demo"));
const HALTDOG = (process.env.HALTDOG || "uv run haltdog").split(" ");
const W = 1280, H = 720, FPS = 25;
const SCRIPT = {
  open: ["3:12 a.m. Your coding agent is still working.", "It is running the same failing test, again and again.", "Every try costs money."],
  start: "The same simulated agent, twice. One second here is one minute.",
  stopped: (calls) => `With Haltdog: stopped after ${calls} calls. Without it, the bill keeps climbing.`,
  result: (ms) => `The check that stopped it took ${ms}.`,
  card: "Show it to your team: one click makes a picture of what happened.",
  hidden: "The agent's name is hidden. Prompts, commands, paths and keys are never on it.",
  file: "This is the exported file.",
  end: ["Haltdog", "The sleep-safe kill switch for AI agents.", "npx haltdog setup", "Runs on your computer. Open source. haltdog setup --undo puts everything back."],
};

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((ok) => { const s = createServer().listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => ok(port)); }); });

const work = mkdtempSync(join(tmpdir(), "haltdog-demo-")), frames = join(work, "frames");
mkdirSync(frames); mkdirSync(OUT, { recursive: true });
const port = await freePort(), base = `http://127.0.0.1:${port}`;
const env = { ...process.env, HOME: work, USERPROFILE: work, HALTDOG_DATA_DIR: join(work, "data"), HALTDOG_PORT: String(port), HALTDOG_OFFLINE: "1" };
const server = spawn(HALTDOG[0], [...HALTDOG.slice(1), "run", "--port", String(port)], { cwd: ROOT, env, stdio: "ignore" });
let browser;
try {
  for (let i = 0; ; i++) {
    if (await fetch(`${base}/healthz`).then((r) => r.ok, () => false)) break;
    if (i > 100) throw new Error("Haltdog did not start");
    await wait(200);
  }
  const link = execFileSync(HALTDOG[0], [...HALTDOG.slice(1), "open", "--print"], { cwd: ROOT, env, encoding: "utf8" }).split("\n")[0].trim();
  browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: W, height: H }, locale: "en-US", colorScheme: "light", acceptDownloads: true });
  await context.addInitScript(() => { try { localStorage.setItem("hd-side", "rail"); } catch (_) { /* a blank page */ } });
  const page = await context.newPage();
  await page.goto(link); // this browser may now start the demo

  // Chrome hands over a picture whenever the page changes; each is shown until the next one came
  const shots = [];
  const cdp = await context.newCDPSession(page);
  cdp.on("Page.screencastFrame", ({ data, metadata, sessionId }) => {
    const file = join(frames, `${String(shots.length).padStart(5, "0")}.jpg`);
    writeFileSync(file, Buffer.from(data, "base64"));
    shots.push([file, metadata.timestamp]);
    cdp.send("Page.screencastFrameAck", { sessionId }).catch(() => {});
  });
  const marks = {}, mark = (name) => { marks[name] = Date.now() / 1000; };

  const slide = (html) => page.setContent(`<!doctype html><meta charset="utf-8"><style>
    body{margin:0;height:100vh;display:grid;place-content:center;text-align:center;background:#0D1117;color:#fff;font:600 40px/1.35 Inter,-apple-system,"Segoe UI",sans-serif}
    small{display:block;font-size:24px;font-weight:400;color:#9AA4B2;margin:0 0 18px}h1{font-size:64px;margin:0 0 8px}
    code{display:inline-block;margin:26px 0 18px;padding:14px 26px;border-radius:14px;background:#1B2433;font:600 30px ui-monospace,Menlo,Consolas,monospace}
    img{max-width:1000px;max-height:560px;border-radius:18px;box-shadow:0 20px 60px #000a}p{margin:22px 0 0;font-size:26px;font-weight:500}
    .in{animation:in .6s both}@keyframes in{from{opacity:0;transform:translateY(10px)}}</style>${html}`);
  const say = (text) => page.evaluate((t) => {
    let el = document.getElementById("film-line");
    if (!el) {
      el = document.createElement("div"); el.id = "film-line"; el.setAttribute("translate", "no");
      el.style.cssText = "position:fixed;left:50%;bottom:26px;transform:translateX(-50%);z-index:9999;max-width:1080px;padding:14px 26px;border-radius:14px;background:#0D1117f2;color:#fff;font:600 25px/1.35 Inter,-apple-system,'Segoe UI',sans-serif;text-align:center;white-space:nowrap";
      document.body.appendChild(el);
    }
    el.textContent = t;
  }, text);

  // 1. The problem
  await slide(`<small class="in">${SCRIPT.open[0]}</small><div class="in" style="animation-delay:1.2s">${SCRIPT.open[1]}</div><div class="in" style="animation-delay:3s;color:#FF6B5E">${SCRIPT.open[2]}</div>`);
  await cdp.send("Page.startScreencast", { format: "jpeg", quality: 92, maxWidth: W, maxHeight: H });
  mark("start"); await wait(6000);

  // 2. Side by side
  await page.goto(`${base}/demo`);
  await page.selectOption("#demo-secs", "20");
  await page.evaluate(() => window.scrollTo(0, 120));
  await say(SCRIPT.start); mark("demo"); await wait(1500);
  await page.click("#demo-run");
  await page.waitForFunction(() => document.querySelector("#r-state").textContent.startsWith("Stopped"), null, { timeout: 40000 });
  const calls = (await page.textContent("#r-facts")).match(/^\d+/)[0];
  await say(SCRIPT.stopped(calls)); mark("stopped");
  await page.waitForSelector("#demo-result:not([hidden])", { timeout: 60000 });
  const took = (await page.textContent("#r-state")).replace("Stopped in ", "");
  await page.evaluate(() => document.querySelector("#demo-result").scrollIntoView({ block: "center", behavior: "smooth" }));
  await say(SCRIPT.result(took)); mark("result"); await wait(7000);

  // 3. The report card, and its export
  await page.click('#demo-result a[href="/reports"]');
  await page.click('[data-tab="act"]');
  await page.waitForSelector("[data-png]");
  await page.waitForFunction(() => [...document.images].every((i) => i.complete));
  await say(SCRIPT.card); mark("card"); await wait(4500);
  await say(SCRIPT.hidden); await wait(4000);
  await page.locator("[data-png]").first().scrollIntoViewIfNeeded();
  const [file] = await Promise.all([page.waitForEvent("download"), page.locator("[data-png]").first().click()]);
  const card = join(OUT, "haltdog-report-card.png");
  await file.saveAs(card); await wait(1200);
  await slide(`<div class="in"><img src="data:image/png;base64,${readFileSync(card).toString("base64")}"><p>${SCRIPT.file}</p></div>`);
  mark("file"); await wait(6000);

  // 4. How to get it
  const [name, line, command, note] = SCRIPT.end;
  await slide(`<h1 class="in">${name}</h1><div class="in">${line}</div><div class="in" style="animation-delay:1s"><code>${command}</code><small>${note}</small></div>`);
  mark("end"); await wait(Math.max(5000, 60000 - (Date.now() - marks.start * 1000)));
  const until = Date.now() / 1000;
  await cdp.send("Page.stopScreencast");

  // Frames with their own lengths, in the order they came
  const list = shots.map(([f, t], i) => `file '${f}'\nduration ${Math.max(0.001, (i + 1 < shots.length ? shots[i + 1][1] : until) - t).toFixed(4)}`);
  const script = join(work, "frames.txt");
  writeFileSync(script, `${list.join("\n")}\nfile '${shots.at(-1)[0]}'\n`);
  const mp4 = join(OUT, "haltdog-demo-60s.mp4"), gif = join(OUT, "haltdog-demo.gif");
  const ffmpeg = (...args) => execFileSync("ffmpeg", ["-v", "error", "-y", ...args], { stdio: "inherit" });
  ffmpeg("-f", "concat", "-safe", "0", "-i", script, "-vf", `fps=${FPS},scale=${W}:${H}:flags=lanczos,format=yuv420p`, "-t", "60", "-c:v", "libx264", "-crf", "20", "-preset", "medium", "-movflags", "+faststart", mp4);
  // The GIF: from the start of the demo to just after the stop's result, twice as fast
  const from = marks.demo - marks.start, length = marks.result + 4 - marks.demo;
  ffmpeg("-ss", from.toFixed(2), "-t", length.toFixed(2), "-i", mp4, "-vf", "setpts=PTS/2,fps=8,scale=800:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle", gif);
  const at = Object.fromEntries(Object.entries(marks).map(([k, t]) => [k, +(t - marks.start).toFixed(1)]));
  console.log(JSON.stringify({ mp4, gif, card, frames: shots.length, scenes: at, stopped_after_calls: +calls, stopped_in: took }));
} finally {
  await browser?.close();
  server.kill();
  rmSync(work, { recursive: true, force: true });
}
