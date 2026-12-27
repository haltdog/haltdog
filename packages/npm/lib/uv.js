"use strict";
// For a computer with no uv, no pipx and no Python 3.11: gets uv (https://github.com/astral-sh/uv), which brings its
// own Python, into Haltdog's own folder. One fixed version, from the Python Package Index that Haltdog itself comes
// from; a file that is not exactly the one named here is refused. `node uv.js <folder>` prints where uv is.
// Update: scripts/pin_uv.py VERSION.

const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");

const UV = "0.13.17";
const BASE = process.env.HALTDOG_NPX_UV_BASE || "https://files.pythonhosted.org/packages/";
// Linux: the static build, for glibc and musl (Alpine) alike
const FILES = {
  "darwin-arm64": ["78/1a/d2e06501c32819db7583a2d7b2f5d536243087e111f39f7628a84bdd040f/uv-0.13.17-py3-none-macosx_11_0_arm64.whl",
    "f53c76dc63e594d8e897d27f1bc529c708dcc7de6f2491be1e70c16d06989bdb"],
  "darwin-x64": ["e5/bd/a2581ed1c6741adb38526a19049c7f916a6df9ad6cddbb855e2dde54c7a4/uv-0.13.17-py3-none-macosx_10_12_x86_64.whl",
    "1c83e5d4424d0d3a1f56be06ceeb513c4c7d2344248f574dcf4d10a5deecab36"],
  "linux-x64": ["03/d5/80ceef673a17db92a6576193b4ab1334801c112a6727200b5a1e77f9bd0b/uv-0.13.17-py3-none-musllinux_1_1_x86_64.whl",
    "2bd653b22e9917f5b064c570b0815a027f9d9e7c2547fcf853efcaac6d737250"],
  "linux-arm64": ["de/a9/296abc4db18b4989eea2dbfa5469107d9fc68b8b0465ceb75c847aeff05a/uv-0.13.17-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.musllinux_1_1_aarch64.whl",
    "478d36339b19e62d829293b4fd46d3b8668108e0bc2316a34ab1f00da186750a"],
  "win32-x64": ["26/a1/b803c73a9ad6e224bb63f13d3bc8a41372e9f071732fd5084505a9eac425/uv-0.13.17-py3-none-win_amd64.whl",
    "fca08cd01f184648b77bd260809d6d536ec3ebf4d38e143618000630366b1b16"],
  "win32-arm64": ["fc/5f/a56c50a8e93d542495f15f65733606cdf71a0fa74c96740df77bad92e81c/uv-0.13.17-py3-none-win_arm64.whl",
    "d81424ccfb5972f18184046de1bb1567e816223243e21bc776edc740192270c7"],
};

async function download(url) {
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(300000) });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return Buffer.from(await r.arrayBuffer());
  } catch (err) {
    // older Node ignores the proxy settings that curl follows; macOS, Windows 10+ and most Linux have curl
    const r = spawnSync("curl", ["-fsSL", "--max-time", "300", url],
      { stdio: ["ignore", "pipe", "ignore"], maxBuffer: 200 * 1024 * 1024 });
    if (r.status === 0 && r.stdout.length) return r.stdout;
    throw new Error(`could not download ${url} (${(err.cause && err.cause.code) || err.message})`);
  }
}

// The one file whose name ends with `suffix` in a zip archive (a wheel is one).
function unzipOne(zip, suffix) {
  let end = zip.length - 22;
  while (end >= 0 && zip.readUInt32LE(end) !== 0x06054b50) end--;
  if (end < 0) throw new Error("not a zip file");
  let at = zip.readUInt32LE(end + 16);
  for (let left = zip.readUInt16LE(end + 10); left > 0; left--) {
    const size = zip.readUInt32LE(at + 20);
    const [name, extra, comment] = [28, 30, 32].map((o) => zip.readUInt16LE(at + o));
    if (zip.toString("utf8", at + 46, at + 46 + name).endsWith(suffix)) {
      const local = zip.readUInt32LE(at + 42);
      const from = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
      const data = zip.subarray(from, from + size);
      return zip.readUInt16LE(at + 10) === 0 ? data : zlib.inflateRawSync(data);
    }
    at += 46 + name + extra + comment;
  }
  throw new Error(`no ${suffix} in the archive`);
}

async function getUv(root) {
  const file = FILES[`${process.platform}-${process.arch}`];
  if (!file) throw new Error(`there is no uv for ${process.platform} ${process.arch} here`);
  const name = process.platform === "win32" ? "uv.exe" : "uv";
  const exe = path.join(root, `uv-${UV}`, name);
  if (fs.existsSync(exe)) return exe;
  const body = await download(BASE + file[0]);
  const sum = crypto.createHash("sha256").update(body).digest("hex");
  if (sum !== file[1]) throw new Error(`the download is not uv ${UV} (sha256 ${sum}), so it was not used`);
  fs.mkdirSync(path.dirname(exe), { recursive: true });
  const half = `${exe}.${process.pid}`; // renamed when whole, so a cut-off download is never run
  fs.writeFileSync(half, unzipOne(body, `/scripts/${name}`), { mode: 0o755 });
  fs.renameSync(half, exe);
  return exe;
}

module.exports = { FILES, UV, getUv, unzipOne };

if (require.main === module) {
  getUv(process.argv[2]).then((exe) => process.stdout.write(exe), (err) => {
    process.stderr.write(`haltdog (npx): ${err.message}\n`);
    process.exit(1);
  });
}
