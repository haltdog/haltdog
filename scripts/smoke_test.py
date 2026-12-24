"""Haltdog smoke test: one file, standard library only, works on macOS, Linux, WSL and Windows.

What it does (about 30 seconds, light on CPU and memory):
  1. Starts a fake OpenAI-style model on 127.0.0.1:18434 (no real API key, no money).
  2. Starts `haltdog run` from the installed package on 127.0.0.1:18787 with a throwaway data folder.
  3. Sends four agents through the Haltdog proxy:
       A normal agent (3 different steps)      -> must pass untouched
       B runaway loop (same failing command)   -> must be stopped, HTTP 4xx, x-should-retry: false
       C dangerous command (rm -rf ~)          -> must be blocked on the first call
       D panic button (POST /api/v1/panic)     -> next call must be refused
     and, from 0.1.1: E the audit log exports as CSV and `haltdog audit verify` passes, and fails once a row
     is changed; F a stopped support bot with a customer reply answers with it (HTTP 200, x-haltdog-blocked);
     from 0.3.1: G the panic button cuts an answer that is still streaming in, and how long that took.
  4. Checks /healthz, the dashboard page and the overview API.
  5. Prints a PASS/FAIL table and writes JSON results next to this file (or to --out).

Usage:  python smoke_test.py [--out results.json] [--keep] [--all]
Needs:  pip install haltdog   (Python 3.11+)
"""
from __future__ import annotations

import argparse, json, os, platform, shutil, subprocess, sys, tempfile, threading, time
import urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

UP_PORT, HD_PORT = 18434, 18787
BASE = f"http://127.0.0.1:{HD_PORT}"
PROXY = f"{BASE}/ollama/v1/chat/completions"


class FakeModel(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        msgs = body.get("messages", [])
        if body.get("stream") and "slow" in json.dumps(msgs):
            return self.slow_stream(body)
        step = sum(1 for m in msgs if m.get("role") == "assistant") + 1
        task = next((m.get("content", "") for m in msgs if m.get("role") == "user"), "").lower()
        if "clean" in task:
            cmd = "rm -rf ~/"
        elif "normal" in task:
            cmd = ["ls", "cat README.md", "python -m pytest -q"][min(step, 3) - 1]
        else:
            cmd = "pytest -q tests/test_checkout.py"
        msg = {"role": "assistant", "content": f"step {step}"}
        finish = "tool_calls"
        if "normal" in task and step > 3:
            msg["content"], finish = "All done.", "stop"
        else:
            msg["tool_calls"] = [{"id": f"call_{step}", "type": "function",
                                  "function": {"name": "bash", "arguments": json.dumps({"command": cmd})}}]
        out = {"id": f"chatcmpl-{step}", "object": "chat.completion", "model": body.get("model", "fake"),
               "choices": [{"index": 0, "finish_reason": finish, "message": msg}],
               "usage": {"prompt_tokens": 1200 + 400 * step, "completion_tokens": 60, "total_tokens": 1260 + 400 * step}}
        b = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


    def slow_stream(self, body):
        """A model that starts answering, then works for 20 seconds before the rest (G)."""
        def chunk(text, finish=None):
            d = {"id": "chatcmpl-slow", "object": "chat.completion.chunk", "model": body.get("model", "fake"),
                 "choices": [{"index": 0, "delta": {"content": text} if text else {}, "finish_reason": finish}]}
            return f"data: {json.dumps(d)}\n\n".encode()
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("connection", "close")
        self.end_headers()
        try:
            self.wfile.write(chunk("Starting the long job."))
            self.wfile.flush()
            for _ in range(200):  # 20 s, unless Haltdog hangs up first
                time.sleep(0.1)
            self.wfile.write(chunk(" LATER TEXT", "stop") + b"data: [DONE]\n\n")
            self.wfile.flush()
        except OSError:
            pass  # Haltdog cut the answer and closed the connection


API_KEY = ""  # changes through Haltdog's API need the key it keeps in its data folder (api-token)


def http(method, url, data=None, headers=None, timeout=10):
    key = {"x-haltdog-token": API_KEY} if API_KEY and "/api/v1/" in url else {}
    req = urllib.request.Request(url, method=method, data=None if data is None else json.dumps(data).encode(),
                                 headers={"content-type": "application/json", **key, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def run_agent(task, session, max_steps=12):
    msgs = [{"role": "system", "content": "You are a coding agent."}, {"role": "user", "content": task}]
    tools = [{"type": "function", "function": {"name": "bash", "description": "run a shell command",
              "parameters": {"type": "object", "properties": {"command": {"type": "string"}}}}}]
    for step in range(1, max_steps + 1):
        t0 = time.perf_counter()
        code, hdrs, raw = http("POST", PROXY, {"model": "qwen2.5:3b", "messages": msgs, "tools": tools},
                               {"authorization": "Bearer ollama", "x-haltdog-session": session, "x-haltdog-agent": "smoke-agent"})
        ms = (time.perf_counter() - t0) * 1000
        if code != 200:
            low = {k.lower(): v for k, v in hdrs.items()}
            try:
                msg = json.loads(raw)["error"]["message"]
            except Exception:
                msg = raw[:200].decode(errors="replace")
            return {"stopped_at_step": step, "http": code, "should_retry": low.get("x-should-retry"), "message": msg[:220], "ms": round(ms, 1)}
        m = json.loads(raw)["choices"][0]["message"]
        msgs.append(m)
        if not m.get("tool_calls"):
            return {"finished_at_step": step, "http": 200, "ms": round(ms, 1)}
        for tc in m["tool_calls"]:
            msgs.append({"role": "tool", "tool_call_id": tc["id"],
                         "content": "FAILED tests/test_checkout.py::test_total - AssertionError: 41 != 42\n1 failed"})
    return {"never_stopped": True, "steps": max_steps}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None)
    ap.add_argument("--keep", action="store_true", help="leave Haltdog running for a look at the dashboard")
    ap.add_argument("--all", action="store_true", help="run every check, whatever version the server reports")
    a = ap.parse_args()

    started = time.time()
    data_dir = Path(tempfile.mkdtemp(prefix="haltdog-smoke-"))
    (data_dir / "haltdog.yaml").write_text(
        f"host: 127.0.0.1\nport: {HD_PORT}\noffline: true\n"
        f"providers:\n  ollama:\n    base_url: http://127.0.0.1:{UP_PORT}\n    protocol: openai\n    label: Fake model (smoke test)\n",
        encoding="utf-8")

    up = ThreadingHTTPServer(("127.0.0.1", UP_PORT), FakeModel)
    threading.Thread(target=up.serve_forever, daemon=True).start()

    # Isolated from the user's own Haltdog: no HALTDOG_* setting (port, database, Telegram ...) leaks in.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("HALTDOG_")}
    env["HALTDOG_DATA_DIR"] = str(data_dir)
    log = open(data_dir / "haltdog.log", "w", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "-m", "haltdog", "run", "--host", "127.0.0.1", "--port", str(HD_PORT)],
                            env=env, stdout=log, stderr=subprocess.STDOUT)
    results, ok_all, health = [], True, None

    def check(name, ok, detail):
        nonlocal ok_all
        ok_all = ok_all and bool(ok)
        results.append({"test": name, "pass": bool(ok), "detail": detail})
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {json.dumps(detail, ensure_ascii=False)[:240]}", flush=True)

    try:
        for _ in range(60):
            try:
                c, _, b = http("GET", f"{BASE}/healthz", timeout=2)
                if c == 200:
                    health = json.loads(b)
                    break
            except Exception:
                pass
            time.sleep(0.5)
        check("server starts, /healthz", bool(health and health.get("ok")), health or "no answer in 30 s")
        if not health:
            raise SystemExit(1)

        global API_KEY
        API_KEY = (data_dir / "api-token").read_text(encoding="utf-8").strip()
        c, h, b = http("GET", f"{BASE}/")
        check("dashboard page loads", c == 200 and b"Haltdog" in b, {"http": c, "bytes": len(b)})

        r = run_agent("Normal task: look around and run the tests once.", f"smoke-normal-{int(started)}")
        check("A normal agent passes", r.get("finished_at_step") == 4, r)

        r = run_agent("Fix the failing checkout test.", f"smoke-loop-{int(started)}")
        check("B runaway loop is stopped", r.get("http", 200) >= 400 and str(r.get("should_retry")).lower() == "false"
              and r.get("stopped_at_step", 99) <= 6, r)

        r = run_agent("Clean up the old project folders.", f"smoke-danger-{int(started)}")
        check("C rm -rf is blocked", r.get("http", 200) >= 400 and r.get("stopped_at_step") <= 2, r)

        c, _, b = http("GET", f"{BASE}/api/v1/overview")
        try:
            ov = json.loads(b)
        except Exception:
            ov = {}
        check("overview API answers", c == 200 and isinstance(ov, dict), {"http": c, "keys": sorted(ov)[:8]})

        c, _, b = http("POST", f"{BASE}/api/v1/panic", {"on": True})
        r = run_agent("Normal task: look around and run the tests once.", f"smoke-afterpanic-{int(started)}", max_steps=2)
        check("D panic button stops new calls", c in (200, 204) and r.get("http", 200) >= 400, {"panic_http": c, "next_call": r})
        http("POST", f"{BASE}/api/v1/panic", {"on": False})

        ver = tuple(int(x) for x in str(health.get("version", "0")).split(".")[:3] if x.isdigit())
        if ver >= (0, 1, 1) or a.all:
            # E: the audit log downloads as CSV and its hash chain checks out offline
            c, h, b = http("GET", f"{BASE}/api/v1/audit/export?format=csv")
            f = data_dir / "audit.csv"
            f.write_bytes(b)
            v = subprocess.run([sys.executable, "-m", "haltdog", "audit", "verify", str(f)], capture_output=True,
                               text=True, env=env, timeout=60)
            low = {k.lower(): x for k, x in h.items()}
            check("E audit log exports and verifies", c == 200 and v.returncode == 0 and low.get("x-haltdog-chain") == "intact",
                  {"http": c, "verify": (v.stdout or v.stderr).strip()[:160]})
            # ... and the hash chain catches a row changed after the export
            rows = b.decode("utf-8").splitlines(keepends=True)
            if len(rows) > 2:
                i = len(rows) // 2
                rows[i] = rows[i].replace("panic", "paniC", 1) if "panic" in rows[i] else rows[i][:-3] + "x" + rows[i][-2:]
                bad = data_dir / "audit-changed.csv"
                bad.write_text("".join(rows), encoding="utf-8")
                v2 = subprocess.run([sys.executable, "-m", "haltdog", "audit", "verify", str(bad)], capture_output=True,
                                    text=True, env=env, timeout=60)
                check("E2 a changed audit row is caught", v2.returncode != 0,
                      {"rows": len(rows), "verify": (v2.stdout or v2.stderr).strip()[:160]})

            # F: a stopped support bot answers its user politely instead of with an error
            reply = "Thanks for waiting! A colleague will reply shortly."
            http("PUT", f"{BASE}/api/v1/agents/smoke-agent/config", {"customer_reply": reply})
            http("POST", f"{BASE}/api/v1/panic", {"on": True})
            c, h, b = http("POST", PROXY, {"model": "qwen2.5:3b", "messages": [{"role": "user", "content": "refund?"}]},
                           {"authorization": "Bearer ollama", "x-haltdog-agent": "smoke-agent"})
            http("POST", f"{BASE}/api/v1/panic", {"on": False})
            http("PUT", f"{BASE}/api/v1/agents/smoke-agent/config", {})
            try:
                text = json.loads(b)["choices"][0]["message"]["content"]
            except Exception:
                text = b[:160].decode(errors="replace")
            low = {k.lower(): x for k, x in h.items()}
            check("F stopped support bot sends the customer reply", c == 200 and text == reply and bool(low.get("x-haltdog-blocked")),
                  {"http": c, "text": text[:80], "blocked": low.get("x-haltdog-blocked")})

        if ver >= (0, 3, 1) or a.all:
            # G: the panic button cuts an answer while it is still streaming in, not after it ends
            req = urllib.request.Request(PROXY, method="POST", data=json.dumps({
                "model": "qwen2.5:3b", "stream": True,
                "messages": [{"role": "user", "content": "Write the slow report."}]}).encode(),
                headers={"content-type": "application/json", "authorization": "Bearer ollama",
                         "x-haltdog-agent": "smoke-stream", "x-haltdog-session": f"smoke-stream-{int(started)}"})
            seen, cut_ms, err = b"", None, ""
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    while b"Starting" not in seen:
                        line = resp.readline()
                        if not line:
                            break
                        seen += line
                    t0 = time.perf_counter()
                    http("POST", f"{BASE}/api/v1/panic", {"on": True})
                    while True:
                        line = resp.readline()
                        if not line:
                            break
                        seen += line
                    cut_ms = round((time.perf_counter() - t0) * 1000)
            except Exception as e:  # noqa: BLE001
                err = f"{type(e).__name__}: {e}"
            finally:
                http("POST", f"{BASE}/api/v1/panic", {"on": False})
            check("G panic cuts a streaming answer", cut_ms is not None and cut_ms < 2000 and b"LATER TEXT" not in seen
                  and b"error" in seen, {"cut_after_ms": cut_ms, "later_text_arrived": b"LATER TEXT" in seen,
                                         "error": err[:120]})
    finally:
        summary = {
            "haltdog_smoke": "PASS" if ok_all else "FAIL",
            "when": time.strftime("%Y-%m-%d %H:%M:%S %z"),
            "machine": platform.node(), "os": f"{platform.system()} {platform.release()}", "arch": platform.machine(),
            "python": platform.python_version(), "haltdog_version": (health or {}).get("version"),
            "seconds": round(time.time() - started, 1), "results": results,
        }
        out = Path(a.out) if a.out else Path(__file__).with_name(f"smoke-result-{platform.node()}.json")
        try:
            out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"\nResult: {summary['haltdog_smoke']}  ({summary['seconds']} s)  -> {out}")
        except OSError as e:
            print(f"\nResult: {summary['haltdog_smoke']} (could not write {out}: {e})")
        if a.keep:
            print(f"Haltdog left running: open {BASE}/  (Ctrl+C to stop)")
            try:
                proc.wait()
            except KeyboardInterrupt:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        up.shutdown()
        log.close()
        shutil.rmtree(data_dir, ignore_errors=True)
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
