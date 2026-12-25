"""Wave I1: haltdog migrate --from langsmith|langfuse|helicone|litellm."""

import json
import subprocess
import sys
from pathlib import Path

from haltdog import migrate_from as mf

URL = "http://127.0.0.1:8787"
HELICONE_APP = '''from openai import OpenAI
client = OpenAI(base_url="https://oai.helicone.ai/v1", default_headers={
    "Helicone-Auth": "Bearer sk-helicone-abcdefgh1234",
    "Helicone-User-Id": "alice",
    "helicone-session-id": "run-42",
    "Helicone-Property-Project": "acme",
    "Helicone-Property-Env": "prod",
})
import anthropic
a = anthropic.Anthropic(base_url="https://anthropic.helicone.ai")
g = "https://gateway.helicone.ai"
'''


def _project(tmp_path: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return tmp_path


def test_helicone_report_and_write_and_undo(tmp_path):
    root = _project(tmp_path, {"app.py": HELICONE_APP, ".env": "HELICONE_API_KEY=sk-helicone-zzzzzzzz9999\n",
                               "node_modules/x/index.js": "https://oai.helicone.ai/v1"})
    r = mf.scan(root, "helicone", URL)
    files = {i.file for i in r.items}
    assert files == {"app.py", ".env"}  # node_modules is never read
    changes = {i.change for i in r.items if i.change}
    assert (f"https://oai.helicone.ai/v1", f"{URL}/openai/v1") in changes
    assert ("https://anthropic.helicone.ai", f"{URL}/anthropic") in changes
    assert ("Helicone-User-Id", "x-haltdog-user") in changes and ("helicone-session-id", "x-haltdog-task") in changes
    assert ("Helicone-Property-Project", "x-haltdog-project") in changes
    gateway = [i for i in r.items if "gateway" in i.found]
    assert gateway and gateway[0].change is None  # the gateway needs a person's choice of provider
    text = mf.text_report(r)
    assert "sk-helicone-abcdefgh1234" not in text and "zzzzzzzz9999" not in text  # keys never shown
    assert "Helicone-Property-Env" in text

    written = mf.write(r)
    assert written == ["app.py"]
    out = (root / "app.py").read_text(encoding="utf-8")
    assert "helicone.ai/v1" not in out and f'base_url="{URL}/openai/v1"' in out
    assert "Helicone-Auth" not in out and "sk-helicone" not in out  # the key line is taken out
    assert '"x-haltdog-user": "alice"' in out and '"Helicone-Property-Env": "prod"' in out
    assert (root / ".env").read_text(encoding="utf-8").startswith("HELICONE_API_KEY")  # .env is only reported

    assert mf.undo(root) == ["app.py"]
    assert (root / "app.py").read_text(encoding="utf-8") == HELICONE_APP
    assert not (root / mf.BACKUP).exists()


def test_write_twice_keeps_the_first_originals(tmp_path):
    root = _project(tmp_path, {"app.py": HELICONE_APP})
    mf.write(mf.scan(root, "helicone", URL))
    (root / "app.py").write_text((root / "app.py").read_text() + "\nx = 'https://oai.helicone.ai/v1'\n")
    mf.write(mf.scan(root, "helicone", URL))
    mf.undo(root)
    assert (root / "app.py").read_text(encoding="utf-8") == HELICONE_APP


def test_langsmith_project_goes_to_haltdog_json_and_undo_takes_it_away(tmp_path):
    root = _project(tmp_path, {".env": 'LANGCHAIN_PROJECT="support-bot"\nLANGCHAIN_TRACING_V2=true\n'
                                       "LANGCHAIN_API_KEY=lsv2_pt_0123456789abcdef\n",
                               "agent.py": "llm = ChatOpenAI(model='gpt-5')\n@traceable\ndef run(): ...\n"})
    r = mf.scan(root, "langsmith", URL)
    assert r.project == "support-bot"
    means = " ".join(i.means for i in r.items)
    assert "langchain_callback" in means and "guard" in means
    assert "lsv2_pt_0123456789abcdef" not in mf.text_report(r)
    assert ".haltdog.json" in mf.write(r)
    assert json.loads((root / ".haltdog.json").read_text()) == {"project": "support-bot"}
    mf.undo(root)
    assert not (root / ".haltdog.json").exists()


def test_existing_haltdog_json_is_left_alone(tmp_path):
    root = _project(tmp_path, {".env": "LANGSMITH_PROJECT=new\n", ".haltdog.json": '{"project": "mine"}\n'})
    assert mf.write(mf.scan(root, "langsmith", URL)) == []
    assert json.loads((root / ".haltdog.json").read_text()) == {"project": "mine"}


def test_langfuse_is_reported_with_what_to_keep(tmp_path):
    root = _project(tmp_path, {"main.py": "from langfuse.openai import openai\n@observe\ndef step(): ...\n"
                                          "h = CallbackHandler()\nmeta = {'langfuse_user_id': 'u1'}\n",
                               ".env": "LANGFUSE_PUBLIC_KEY=pk-lf-1234567890\nLANGFUSE_HOST=https://cloud.langfuse.com\n"})
    r = mf.scan(root, "langfuse", URL)
    assert len(r.items) == 6 and not any(i.change for i in r.items)
    text = mf.text_report(r)
    assert "pk-lf-1234567890" not in text and "Keep it if you still want their traces" in text
    assert "x-haltdog-user" in text


def test_litellm_config_becomes_haltdog_settings(tmp_path):
    cfg = """model_list:
  - model_name: big
    litellm_params: {model: anthropic/claude-opus-5-6, api_key: os.environ/ANTHROPIC_API_KEY}
  - model_name: small
    litellm_params: {model: anthropic/claude-sonnet-5-6}
  - model_name: local
    litellm_params: {model: ollama/llama3, api_base: "http://192.168.0.10:11434"}
  - model_name: odd
    litellm_params: {model: bedrock/anthropic.claude-v2}
litellm_settings:
  max_budget: 300
  budget_duration: 30d
router_settings:
  fallbacks: [{"big": ["small"]}]
"""
    root = _project(tmp_path, {"proxy/config.yaml": cfg, "client.py": "import litellm\nURL='http://0.0.0.0:4000/v1'\n"})
    r = mf.scan(root, "litellm", URL)
    c = r.config
    assert c["daily_budget_usd"] == 10.0
    assert c["fallback_models"] == {"claude-opus-5-6": "claude-sonnet-5-6"}
    assert c["providers"]["ollama-local"] == {"base_url": "http://192.168.0.10:11434", "protocol": "openai",
                                              "label": "local"}
    bases = {m["model_name"]: m.get("haltdog_api_base") for m in c["litellm_models"]}
    assert bases["big"] == f"{URL}/anthropic" and bases["local"] == f"{URL}/ollama-local/v1" and bases["odd"] is None
    assert "ANTHROPIC_API_KEY" not in json.dumps(c)  # keys are not copied, not even their names
    assert "haltdog.migrate.yaml" in mf.write(r)
    assert "fallback_models" in (root / "haltdog.migrate.yaml").read_text()
    mf.undo(root)
    assert not (root / "haltdog.migrate.yaml").exists()


def test_nothing_found_says_so(tmp_path):
    root = _project(tmp_path, {"app.py": "print('hi')\n"})
    r = mf.scan(root, "helicone", URL)
    assert not r.items and "No Helicone found" in mf.text_report(r)


def test_cli(tmp_path):
    root = _project(tmp_path, {"app.py": HELICONE_APP})
    run = [sys.executable, "-m", "haltdog", "migrate", "--from", "helicone", str(root), "--url", URL]
    out = subprocess.run(run + ["--json"], capture_output=True, text=True, check=True)
    data = json.loads(out.stdout)
    assert data["source"] == "helicone" and data["changes"] == 6 and data["written"] is None
    out = subprocess.run(run + ["--write"], capture_output=True, text=True, check=True)
    assert "Written: app.py" in out.stdout
    out = subprocess.run([sys.executable, "-m", "haltdog", "migrate", "--undo", str(root)], capture_output=True,
                         text=True, check=True)
    assert "Put back 1 file" in out.stdout
    bad = subprocess.run([sys.executable, "-m", "haltdog", "migrate", str(root)], capture_output=True, text=True)
    assert bad.returncode == 2
