#!/usr/bin/env node
"use strict";
// `npx haltdog`: runs the Haltdog Python package (https://pypi.org/project/haltdog/) without a manual install.
// It tries, in order: uv (`uvx`), pipx, then a private virtual environment made with Python 3.11 or newer. With none
// of them on the computer it gets uv by itself (lib/uv.js), and uv brings a Python; both stay in Haltdog's folder.
// The Python version it runs is this package's own version, so `npx haltdog@0.5.4` always runs haltdog 0.5.4.
// Everything this launcher says goes to stderr: stdout belongs to Haltdog (`haltdog hook` answers there).

const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const VERSION = require("../package.json").version;
const SPEC = `haltdog==${VERSION}`;
const IS_WIN = process.platform === "win32";

function say(text) {
  process.stderr.write(`haltdog (npx): ${text}\n`);
}

function works(cmd, args) {
  try {
    const r = spawnSync(cmd, args, { stdio: ["ignore", "pipe", "ignore"], encoding: "utf8", timeout: 20000 });
    return r.status === 0 ? (r.stdout || "") : null;
  } catch {
    return null;
  }
}

// A proxy that only npm was told about (`npm config set proxy ...`) is needed by what installs Haltdog, and by Haltdog
// itself; npm hands its settings on as npm_config_*. The same for a company's own certificate.
function takeNpmNetwork(env) {
  const told = (...names) => names.some((n) => env[n] || env[n.toLowerCase()]);
  const { npm_config_https_proxy: https, npm_config_proxy: http, npm_config_noproxy: direct } = env;
  if ((https || http) && !told("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY")) {
    env.HTTPS_PROXY = https || http;
    if (http) env.HTTP_PROXY = http;
    if (direct && !told("NO_PROXY")) env.NO_PROXY = direct;
  }
  if (env.npm_config_cafile && !env.NODE_EXTRA_CA_CERTS) env.NODE_EXTRA_CA_CERTS = env.npm_config_cafile;
}

// uv, pipx or pip getting something. When it fails, once more with the certificates this computer and npm trust: on a
// company network the ones these tools bring with them may not do.
function fetched(cmd, args, env = process.env) {
  const go = (more) => spawnSync(cmd, args, { stdio: ["ignore", process.stderr, process.stderr], env: { ...env, ...more } });
  if (go({}).status === 0) return true;
  say("that did not work; once more with the certificates this computer trusts...");
  const ca = env.NODE_EXTRA_CA_CERTS;
  return go({ UV_SYSTEM_CERTS: "1", UV_NATIVE_TLS: "1", PIP_USE_FEATURE: "truststore",
    ...(ca ? { PIP_CERT: ca, SSL_CERT_FILE: ca } : {}) }).status === 0;
}

function pythonCandidates() {
  if (process.env.HALTDOG_PYTHON) return [[process.env.HALTDOG_PYTHON]];
  const versions = ["3.13", "3.14", "3.15", "3.12", "3.11"];
  if (IS_WIN) return [...versions.map((v) => ["py", `-${v}`]), ["python"], ["python3"]];
  return [...versions.map((v) => [`python${v}`]), ["python3"], ["python"]].filter(([cmd]) => !appleStub(cmd));
}

// macOS's own /usr/bin/python3 is Python 3.9 at best, and without Apple's developer tools running it opens a window
// that offers to install them.
function appleStub(cmd) {
  if (process.platform !== "darwin" || cmd !== "python3") return false;
  const dir = (process.env.PATH || "").split(path.delimiter).find((d) => d && fs.existsSync(path.join(d, cmd)));
  return dir !== undefined && path.resolve(dir) === "/usr/bin";
}

function findPython() {
  const probe = "import sys; print(sys.version_info >= (3, 11))";
  for (const [cmd, ...pre] of pythonCandidates()) {
    const out = works(cmd, [...pre, "-c", probe]);
    if (out && out.trim() === "True") return [cmd, ...pre];
  }
  return null;
}

function cacheRoot() {
  if (process.env.HALTDOG_NPX_HOME) return process.env.HALTDOG_NPX_HOME;
  if (IS_WIN) return path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local"), "haltdog", "npx");
  if (process.platform === "darwin") return path.join(os.homedir(), "Library", "Caches", "haltdog", "npx");
  return path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache"), "haltdog", "npx");
}

// Where `setup`, `join` and `service` keep Haltdog: agent hooks and start-at-login point at it for good, so it
// cannot live in a cache that uv, pipx or the system may clear.
function lastingRoot() {
  const data = process.env.HALTDOG_DATA_DIR || path.join(os.homedir(), ".haltdog");
  return path.join(data, "runtime");
}

// uv in our own folder, for a computer with nothing that runs Python. null when it can't be had or isn't wanted.
function ownUv(root) {
  if (process.env.HALTDOG_PYTHON || process.env.HALTDOG_NPX_DOWNLOAD === "0") return null;
  say("no Python 3.11 or uv here: getting uv, which brings its own Python (about 50 MB, once)...");
  const r = spawnSync(process.execPath, [path.join(__dirname, "..", "lib", "uv.js"), root], {
    stdio: ["ignore", "pipe", process.stderr], encoding: "utf8",
    env: { ...process.env, NODE_USE_ENV_PROXY: "1", NODE_NO_WARNINGS: "1" } });
  return r.status === 0 && r.stdout ? r.stdout : null;
}

// This version in one of our environments. The folder's name is the version it was made with: `haltdog update` changes
// what is in it, and the marker, so the marker says which version it is.
function madeBefore(root) {
  let dirs = [];
  try { dirs = fs.readdirSync(root); } catch { return null; }
  for (const dir of [VERSION, ...dirs]) {
    const exe = path.join(root, dir, ...(IS_WIN ? ["Scripts", "haltdog.exe"] : ["bin", "haltdog"]));
    const marker = path.join(root, dir, ".installed");
    if (fs.existsSync(exe) && fs.existsSync(marker) && fs.readFileSync(marker, "utf8").trim() === SPEC) return exe;
  }
  return null;
}

// A virtual environment of our own, made once per version: `pip install haltdog==VERSION` into it.
function venvCommand(root = cacheRoot()) {
  const have = madeBefore(lastingRoot()) || madeBefore(root);
  if (have) return [have];
  const dir = path.join(root, VERSION);
  const bin = path.join(dir, IS_WIN ? "Scripts" : "bin");
  const exe = path.join(bin, IS_WIN ? "haltdog.exe" : "haltdog");
  const marker = path.join(dir, ".installed");

  if (root === lastingRoot()) fs.mkdirSync(path.dirname(root), { recursive: true, mode: 0o700 }); // records go here
  const python = findPython();
  const uv = python ? null : ownUv(root);
  if (!python && !uv) return null;
  say(`setting up ${SPEC} in ${dir} (first run only)...`);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(path.dirname(dir), { recursive: true });
  const [cmd, ...pre] = python || [];
  const steps = [
    python ? [cmd, [...pre, "-m", "venv", dir]]
      : [uv, ["venv", "--quiet", "--no-config", "--seed", "--managed-python", "--python", "3.13", dir]],
    [path.join(bin, IS_WIN ? "python.exe" : "python"),
      ["-m", "pip", "install", "--disable-pip-version-check", "--quiet", SPEC]],
  ];
  const env = uv ? { ...process.env, UV_PYTHON_INSTALL_DIR: path.join(root, "python"), UV_NO_CACHE: "1",
    UV_PYTHON_INSTALL_BIN: "0", UV_PYTHON_INSTALL_REGISTRY: "0" } : process.env; // nothing outside our folder
  for (const [step, args] of steps) {
    const local = step === cmd; // `python -m venv` gets nothing from the network
    if (local ? spawnSync(step, args, { stdio: ["ignore", process.stderr, process.stderr] }).status !== 0
      : !fetched(step, args, env)) {
      say(`could not install ${SPEC} (${path.basename(step)} ${args.slice(0, 2).join(" ")} failed).`);
      process.exit(1);
    }
  }
  fs.writeFileSync(marker, SPEC + "\n");
  return [exe];
}

function installedHere(binDir) {
  const exe = binDir && path.join(binDir.trim(), IS_WIN ? "haltdog.exe" : "haltdog");
  if (!exe || !fs.existsSync(exe)) return null;
  const out = works(exe, ["--version"]);
  return out && out.trim().endsWith(` ${VERSION}`) ? exe : null;
}

// `setup`, `join`, `service` and `pro` leave Haltdog running after this command ends (hooks, start at login), so
// they install it for good: `uv tool install` (uv brings its own Python), else `pipx install`, else our venv.
function lastingRunner() {
  const tools = {
    uv: () => {
      if (works("uv", ["--version"]) === null) return null;
      const dir = () => works("uv", ["tool", "dir", "--bin"]);
      const have = installedHere(dir());
      if (have) return [have];
      say(`installing ${SPEC} with uv (once)...`);
      if (!fetched("uv", ["tool", "install", "--quiet", "--force", SPEC])) return null;
      const exe = installedHere(dir());
      return exe ? [exe] : null;
    },
    pipx: () => {
      if (works("pipx", ["--version"]) === null) return null;
      const dir = () => works("pipx", ["environment", "--value", "PIPX_BIN_DIR"]);
      const have = installedHere(dir());
      if (have) return [have];
      say(`installing ${SPEC} with pipx (once)...`);
      if (!fetched("pipx", ["install", "--force", SPEC])) return null;
      const exe = installedHere(dir());
      return exe ? [exe] : null;
    },
    venv: () => venvCommand(lastingRoot()),
  };
  const forced = process.env.HALTDOG_NPX_RUNNER;
  if (forced === "uvx") return tools.uv();
  if (forced === "pipx" || forced === "venv") return tools[forced]();
  return tools.uv() || tools.pipx() || tools.venv();
}

const LASTING = new Set(["setup", "join", "service", "pro"]);

// `npx haltdog` with nothing more, typed at a computer: the first time Haltdog sets that computer up (starts at login,
// connects the agents), which needs a copy that stays.
function plainStart(args) {
  return (args.length === 0 || (args[0] === "run" && args.slice(1).every((a) => a === "--lan")))
    && Boolean(process.stdin.isTTY && process.stdout.isTTY) && !process.env.CI && !process.env.SSH_CONNECTION;
}

function chooseRunner() {
  if (LASTING.has(process.argv[2]) || plainStart(process.argv.slice(2))) return lastingRunner();
  const forced = process.env.HALTDOG_NPX_RUNNER;
  const runners = {
    uvx: () => (works("uvx", ["--version"]) !== null ? ["uvx", "--quiet", "--from", SPEC, "haltdog"] : null),
    pipx: () => (works("pipx", ["--version"]) !== null ? ["pipx", "run", "--spec", SPEC, "haltdog"] : null),
    venv: venvCommand,
  };
  if (forced) {
    if (!runners[forced]) {
      say(`HALTDOG_NPX_RUNNER must be uvx, pipx or venv, not "${forced}".`);
      process.exit(2);
    }
    return runners[forced]();
  }
  return runners.uvx() || runners.pipx() || runners.venv();
}

function main() {
  takeNpmNetwork(process.env);
  const runner = chooseRunner();
  if (!runner) {
    say("Haltdog needs Python 3.11 or newer, or uv.");
    say("Install uv (https://docs.astral.sh/uv/) or Python (https://www.python.org/downloads/), then run npx haltdog again.");
    process.exit(1);
  }
  const [cmd, ...pre] = runner;
  const child = spawn(cmd, [...pre, ...process.argv.slice(2)], { stdio: "inherit" });
  const forward = (signal) => {
    if (!child.killed) child.kill(signal);
  };
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => forward(signal));
  child.on("error", (err) => {
    say(`could not start ${cmd}: ${err.message}`);
    process.exit(1);
  });
  child.on("exit", (code, signal) => {
    if (signal) process.exit(128 + (os.constants.signals[signal] || 1));
    process.exit(code === null ? 1 : code);
  });
}

main();
