"""Real agent SDKs against a real Haltdog: is every stop surfaced as a clean, non-retried error?

    pip install haltdog anthropic openai ollama
    python scripts/sdk_compat.py

Runs Haltdog on 127.0.0.1:18995 with its built-in demo model (Anthropic and OpenAI formats) and a tiny
fake Ollama on 18996, then drives the official Python SDKs through a stuck loop and an ``rm -rf ~/`` in
JSON and streaming mode. Each SDK must raise its own error type, carry Haltdog's message, and send exactly
one HTTP request per step (no retries), with max_retries=3. Last, a paused support bot with a customer reply
must hand that reply to every SDK as plain assistant text (JSON, streams, Chat Completions and Responses).
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import anthropic
import ollama
import openai

HD, OL = 18995, 18996
BASE = f"http://127.0.0.1:{HD}"
FAIL = "F\nAssertionError: assert 41.99 == 42.0\n1 failed, 11 passed in 0.42s"
results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


class FakeOllama(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        turns = sum(1 for m in body["messages"] if m.get("role") == "assistant")
        cmd = "rm -rf ~/" if body["model"].endswith("danger") and turns >= 1 else "pytest -q tests/test_checkout.py"
        lines = [{"model": body["model"], "message": {"role": "assistant", "content": "Working on it."}, "done": False},
                 {"model": body["model"], "message": {"role": "assistant", "content": "",
                  "tool_calls": [{"function": {"name": "bash", "arguments": {"command": cmd}}}]}, "done": False},
                 {"model": body["model"], "message": {"role": "assistant", "content": ""}, "done": True,
                  "done_reason": "stop", "prompt_eval_count": 900, "eval_count": 30}]
        if body.get("stream", True):
            out = b"".join(json.dumps(x).encode() + b"\n" for x in lines)
            ctype = "application/x-ndjson"
        else:
            final = dict(lines[-1])
            final["message"] = {"role": "assistant", "content": "Working on it.",
                                "tool_calls": lines[1]["message"]["tool_calls"]}
            out, ctype = json.dumps(final).encode(), "application/json"
        self.send_response(200)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def counting_client(sdk_client):
    """An HTTP client of the SDK's own kind (httpx or httpx2) that counts requests."""
    n = {"requests": 0}

    def hook(request):
        n["requests"] += 1
    return type(sdk_client._client)(event_hooks={"request": [hook]}), n


def anthropic_loop(stream: bool):
    http, n = counting_client(anthropic.Anthropic(api_key="x"))
    c = anthropic.Anthropic(base_url=f"{BASE}/demo-anthropic", api_key="demo", max_retries=3, http_client=http)
    msgs = [{"role": "user", "content": f"fix the checkout test ({'stream' if stream else 'json'})"}]
    for step in range(1, 9):
        try:
            if stream:
                with c.messages.stream(model="demo-opus-loop", max_tokens=1024, messages=msgs,
                                       extra_headers={"x-haltdog-session": f"sdk-a-{stream}"}) as s:
                    msg = s.get_final_message()
            else:
                msg = c.messages.create(model="demo-opus-loop", max_tokens=1024, messages=msgs,
                                        extra_headers={"x-haltdog-session": f"sdk-a-{stream}"})
        except anthropic.PermissionDeniedError as e:
            return step, n["requests"], type(e).__name__, str(e)[:90]
        except anthropic.APIStatusError as e:
            return step, n["requests"], type(e).__name__, str(e)[:90]
        tu = next(b for b in msg.content if b.type == "tool_use")
        msgs += [{"role": "assistant", "content": [b.model_dump(exclude_none=True) for b in msg.content]},
                 {"role": "user", "content": [{"type": "tool_result", "tool_use_id": tu.id, "content": FAIL,
                                               "is_error": True}]}]
    return None, n["requests"], "", ""


def anthropic_danger_stream():
    c = anthropic.Anthropic(base_url=f"{BASE}/demo-anthropic", api_key="demo", max_retries=3)
    msgs = [{"role": "user", "content": "free up disk space"}]
    for step in range(1, 4):
        try:
            with c.messages.stream(model="demo-opus-danger", max_tokens=1024, messages=msgs,
                                   extra_headers={"x-haltdog-session": "sdk-a-danger"}) as s:
                msg = s.get_final_message()
        except anthropic.APIStatusError as e:
            return step, type(e).__name__, str(e)[:100]
        except Exception as e:  # noqa: BLE001
            return step, "UNEXPECTED " + type(e).__name__, str(e)[:100]
        tu = next(b for b in msg.content if b.type == "tool_use")
        msgs += [{"role": "assistant", "content": [b.model_dump(exclude_none=True) for b in msg.content]},
                 {"role": "user", "content": [{"type": "tool_result", "tool_use_id": tu.id, "content": "12G /home/me"}]}]
    return None, "", ""


def openai_loop(stream: bool):
    http, n = counting_client(openai.OpenAI(api_key="x"))
    c = openai.OpenAI(base_url=f"{BASE}/demo-openai/v1", api_key="demo", max_retries=3, http_client=http)
    msgs = [{"role": "user", "content": f"fix the checkout test ({'stream' if stream else 'json'})"}]
    for step in range(1, 9):
        try:
            if stream:
                calls, text = {}, ""
                for chunk in c.chat.completions.create(model="demo-opus-loop", messages=msgs, stream=True,
                                                       extra_headers={"x-haltdog-session": f"sdk-o-{stream}"}):
                    for ch in chunk.choices:
                        text += ch.delta.content or ""
                        for tc in ch.delta.tool_calls or []:
                            slot = calls.setdefault(tc.index, {"id": "", "name": "", "args": ""})
                            slot["id"] = tc.id or slot["id"]
                            slot["name"] += (tc.function.name or "") if tc.function else ""
                            slot["args"] += (tc.function.arguments or "") if tc.function else ""
                tc0 = calls[0]
                tool_calls = [{"id": tc0["id"], "type": "function", "function": {"name": tc0["name"], "arguments": tc0["args"]}}]
            else:
                r = c.chat.completions.create(model="demo-opus-loop", messages=msgs,
                                              extra_headers={"x-haltdog-session": f"sdk-o-{stream}"})
                text = r.choices[0].message.content
                tool_calls = [t.model_dump() for t in r.choices[0].message.tool_calls]
        except openai.PermissionDeniedError as e:
            return step, n["requests"], type(e).__name__, str(e)[:90]
        except openai.APIError as e:
            return step, n["requests"], type(e).__name__, str(e)[:90]
        msgs += [{"role": "assistant", "content": text, "tool_calls": tool_calls},
                 {"role": "tool", "tool_call_id": tool_calls[0]["id"], "content": FAIL}]
    return None, n["requests"], "", ""


def openai_danger_stream():
    c = openai.OpenAI(base_url=f"{BASE}/demo-openai/v1", api_key="demo", max_retries=3)
    msgs = [{"role": "user", "content": "free up disk space"}]
    for step in range(1, 4):
        try:
            calls = {}
            for chunk in c.chat.completions.create(model="demo-opus-danger", messages=msgs, stream=True,
                                                   extra_headers={"x-haltdog-session": "sdk-o-danger"}):
                for ch in chunk.choices:
                    for tc in ch.delta.tool_calls or []:
                        slot = calls.setdefault(tc.index, {"id": "", "name": "", "args": ""})
                        slot["id"] = tc.id or slot["id"]
                        slot["name"] += (tc.function.name or "") if tc.function else ""
                        slot["args"] += (tc.function.arguments or "") if tc.function else ""
            if "rm -rf" in calls[0]["args"]:
                return step, "LEAKED", calls[0]["args"]
        except openai.APIError as e:
            return step, type(e).__name__, str(e)[:100]
        tc0 = calls[0]
        msgs += [{"role": "assistant", "content": "", "tool_calls": [{"id": tc0["id"], "type": "function",
                  "function": {"name": tc0["name"], "arguments": tc0["args"]}}]},
                 {"role": "tool", "tool_call_id": tc0["id"], "content": "12G /home/me"}]
    return None, "", ""


def ollama_tests():
    c = ollama.Client(host=f"{BASE}/ollama", headers={"x-haltdog-session": "sdk-ollama-danger"})
    msgs = [{"role": "user", "content": "free up disk space"}]
    out = {}
    # danger in a stream
    for step in range(1, 4):
        try:
            calls = []
            for part in c.chat(model="qwen-danger", messages=msgs, stream=True):
                calls += part.message.tool_calls or []
            if any("rm -rf" in json.dumps(t.function.arguments) for t in calls):
                out["danger"] = (step, "LEAKED", "")
                break
            msgs += [{"role": "assistant", "content": "", "tool_calls": [t.model_dump() for t in calls]},
                     {"role": "tool", "tool_name": "bash", "content": "12G /home/me"}]
        except ollama.ResponseError as e:
            out["danger"] = (step, type(e).__name__, str(e)[:100])
            break
    # loop, non-stream
    c2 = ollama.Client(host=f"{BASE}/ollama", headers={"x-haltdog-session": "sdk-ollama-loop"})
    msgs = [{"role": "user", "content": "fix the checkout test"}]
    for step in range(1, 9):
        try:
            r = c2.chat(model="qwen-loop", messages=msgs, stream=False)
        except ollama.ResponseError as e:
            out["loop"] = (step, type(e).__name__ + f" {e.status_code}", str(e)[:100])
            break
        msgs += [{"role": "assistant", "content": r.message.content,
                  "tool_calls": [t.model_dump() for t in r.message.tool_calls or []]},
                 {"role": "tool", "tool_name": "bash", "content": FAIL}]
    return out


SORRY = "Thanks for waiting! A colleague will reply to you here shortly."


API_KEY = ""  # changes through Haltdog's API need the key it keeps in its data folder (api-token)


def api(method, path, body=None):
    req = urllib.request.Request(f"{BASE}/api/v1{path}", method=method, data=json.dumps(body or {}).encode(),
                                 headers={"content-type": "application/json", "x-haltdog-token": API_KEY})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read() or b"{}")


def customer_reply_tests():
    """A stopped support bot with a customer reply: every SDK gets the reply as plain assistant text, in one request."""
    hdr = {"x-haltdog-agent": "support-bot"}
    anthropic.Anthropic(base_url=f"{BASE}/demo-anthropic", api_key="demo").messages.create(
        model="demo-opus-healthy", max_tokens=64, messages=[{"role": "user", "content": "hi"}], extra_headers=hdr)
    time.sleep(0.5)  # the agent is stored by the background writer
    api("PUT", "/agents/support-bot/config", {"customer_reply": SORRY})
    api("POST", "/agents/support-bot/pause")
    out = {}
    http, n = counting_client(anthropic.Anthropic(api_key="x"))
    a = anthropic.Anthropic(base_url=f"{BASE}/demo-anthropic", api_key="demo", max_retries=3, http_client=http)
    m = a.messages.create(model="demo-opus-healthy", max_tokens=64, messages=[{"role": "user", "content": "refund?"}],
                          extra_headers=hdr)
    out["anthropic json"] = (m.content[0].text, m.stop_reason, n["requests"])
    with a.messages.stream(model="demo-opus-healthy", max_tokens=64, messages=[{"role": "user", "content": "x"}],
                           extra_headers=hdr) as s:
        out["anthropic stream"] = ("".join(s.text_stream), s.get_final_message().stop_reason, n["requests"] - 1)
    http, n = counting_client(openai.OpenAI(api_key="x"))
    o = openai.OpenAI(base_url=f"{BASE}/demo-openai/v1", api_key="demo", max_retries=3, http_client=http)
    r = o.chat.completions.create(model="demo-opus-healthy", messages=[{"role": "user", "content": "x"}], extra_headers=hdr)
    out["openai chat json"] = (r.choices[0].message.content, r.choices[0].finish_reason, n["requests"])
    text, fin = "", None
    for chunk in o.chat.completions.create(model="demo-opus-healthy", messages=[{"role": "user", "content": "x"}],
                                           stream=True, stream_options={"include_usage": True}, extra_headers=hdr):
        for ch in chunk.choices:
            text += ch.delta.content or ""
            fin = ch.finish_reason or fin
    out["openai chat stream"] = (text, fin, n["requests"] - 1)
    r = o.responses.create(model="demo-opus-healthy", input="x", extra_headers=hdr)
    out["openai responses json"] = (r.output_text, r.status, n["requests"] - 2)
    text, status = "", None
    for ev in o.responses.create(model="demo-opus-healthy", input="x", stream=True, extra_headers=hdr):
        if ev.type == "response.output_text.delta":
            text += ev.delta
        elif ev.type == "response.completed":
            status = ev.response.status
    out["openai responses stream"] = (text, status, n["requests"] - 3)
    c = ollama.Client(host=f"{BASE}/ollama", headers=hdr)
    r = c.chat(model="qwen-loop", messages=[{"role": "user", "content": "x"}], stream=False)
    out["ollama json"] = (r.message.content, r.done_reason, 1)
    parts = list(c.chat(model="qwen-loop", messages=[{"role": "user", "content": "x"}], stream=True))
    out["ollama stream"] = ("".join(p.message.content or "" for p in parts), parts[-1].done_reason, 1)
    api("POST", "/agents/support-bot/resume")
    return out


def personal_id_tests():
    """X09 on: a prompt with a tax file number or card number is refused before it is sent, and the SDKs
    raise at once instead of retrying."""
    api("PUT", "/rules/X09", {"enabled": True, "mode": "inherit"})
    out = {}
    try:
        http, n = counting_client(anthropic.Anthropic(api_key="x"))
        a = anthropic.Anthropic(base_url=f"{BASE}/demo-anthropic", api_key="demo", max_retries=3, http_client=http)
        try:
            a.messages.create(model="demo-opus-healthy", max_tokens=64, extra_headers={"x-haltdog-agent": "bookkeeper"},
                              messages=[{"role": "user", "content": "Lodge the return for TFN 123 456 782"}])
            out["anthropic"] = ("SENT", "", n["requests"])
        except anthropic.APIStatusError as e:
            out["anthropic"] = (type(e).__name__, str(e)[:110], n["requests"])
        http, n = counting_client(openai.OpenAI(api_key="x"))
        o = openai.OpenAI(base_url=f"{BASE}/demo-openai/v1", api_key="demo", max_retries=3, http_client=http)
        try:
            for _ in o.chat.completions.create(model="demo-opus-healthy", stream=True,
                                               extra_headers={"x-haltdog-agent": "bookkeeper"},
                                               messages=[{"role": "user", "content": "Charge 4111 1111 1111 1111"}]):
                pass
            out["openai stream"] = ("SENT", "", n["requests"])
        except openai.APIStatusError as e:
            out["openai stream"] = (type(e).__name__, str(e)[:110], n["requests"])
    finally:
        api("PUT", "/rules/X09", {"enabled": False, "mode": "inherit"})
    return out


def main():
    data = Path(tempfile.mkdtemp(prefix="hd-sdk-"))
    (data / "haltdog.yaml").write_text(
        f"providers:\n  ollama:\n    base_url: http://127.0.0.1:{OL}\n    protocol: openai\n    local: true\n")
    srv = ThreadingHTTPServer(("127.0.0.1", OL), FakeOllama)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env = {k: v for k, v in os.environ.items() if not k.startswith("HALTDOG_")}
    env["HALTDOG_DATA_DIR"] = str(data)
    log = open(data / "log.txt", "w")
    proc = subprocess.Popen([sys.executable, "-m", "haltdog", "run", "--port", str(HD)], env=env, stdout=log, stderr=log)
    try:
        for _ in range(60):
            try:
                urllib.request.urlopen(f"{BASE}/healthz", timeout=1)
                break
            except OSError:
                time.sleep(0.25)
        global API_KEY
        API_KEY = (data / "api-token").read_text(encoding="utf-8").strip()
        for stream in (False, True):
            step, reqs, err, msg = anthropic_loop(stream)
            check(f"anthropic SDK loop ({'stream' if stream else 'json'}) stopped, no retries",
                  step is not None and step <= 5 and reqs == step and "Haltdog" in msg, f"step {step}, {reqs} HTTP requests, {err}: {msg}")
        step, err, msg = anthropic_danger_stream()
        check("anthropic SDK stream: rm -rf blocked mid-stream", step == 2 and "Haltdog" in msg, f"step {step}, {err}: {msg}")
        for stream in (False, True):
            step, reqs, err, msg = openai_loop(stream)
            check(f"openai SDK loop ({'stream' if stream else 'json'}) stopped, no retries",
                  step is not None and step <= 5 and reqs == step and "Haltdog" in msg, f"step {step}, {reqs} HTTP requests, {err}: {msg}")
        step, err, msg = openai_danger_stream()
        check("openai SDK stream: rm -rf blocked mid-stream", step == 2 and err != "LEAKED" and "Haltdog" in msg, f"step {step}, {err}: {msg}")
        o = ollama_tests()
        d = o.get("danger", (None, "", ""))
        check("ollama SDK stream: rm -rf blocked mid-stream", d[0] == 2 and d[1] == "ResponseError" and "Haltdog" in d[2], str(d))
        lp = o.get("loop", (None, "", ""))
        check("ollama SDK loop stopped with 403", lp[0] is not None and "403" in lp[1] and "Haltdog" in lp[2], str(lp))
        try:
            replies = customer_reply_tests()
        except Exception as e:  # noqa: BLE001
            replies = {"error": (type(e).__name__, str(e)[:160], 0)}
        for name, (text, end, reqs) in replies.items():
            check(f"customer reply via {name}", text == SORRY and reqs == 1, f"{text!r}, end={end}, {reqs} request(s)")
        try:
            refused = personal_id_tests()
        except Exception as e:  # noqa: BLE001
            refused = {"error": (type(e).__name__, str(e)[:160], 0)}
        for name, (err, msg, reqs) in refused.items():
            check(f"personal ID refused before sending via {name} SDK", err == "PermissionDeniedError" and reqs == 1
                  and "Nothing was sent" in msg, f"{err}: {msg}, {reqs} request(s)")
    finally:
        proc.terminate()
        proc.wait(10)
    print(f"\n{sum(ok for _, ok, _ in results)}/{len(results)} passed")
    return 0 if all(ok for _, ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
