"""`npx haltdog`: the npm launcher in packages/npm runs the matching PyPI version through uvx, pipx or its own
virtual environment, passes arguments, stdin, stdout and the exit code through, and says nothing on stdout
(`haltdog hook` answers there). The runners are stand-in scripts, so nothing is downloaded."""

import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "packages" / "npm" / "bin" / "haltdog.js"
PACKAGE = json.loads((ROOT / "packages" / "npm" / "package.json").read_text())
NODE = shutil.which("node")

pytestmark = [
    pytest.mark.skipif(NODE is None, reason="node is not installed"),
    pytest.mark.skipif(sys.platform == "win32", reason="the stand-in runners are shell scripts"),
]

# Prints how it was called as JSON, echoes stdin, and exits with $FAKE_EXIT.
FAKE = """#!/bin/sh
if [ "$1" = "--version" ]; then echo "fake 1.0"; exit 0; fi
python3 -c 'import json,sys; print(json.dumps({"tool": sys.argv[1], "argv": sys.argv[2:], "stdin": sys.stdin.read()}))' "$(basename "$0")" "$@"
exit "${FAKE_EXIT:-0}"
"""


def fake(folder: Path, name: str, body: str = FAKE) -> Path:
    path = folder / name
    path.write_text(body)
    path.chmod(0o755)
    return path


def run(tmp_path, args, *, path_dirs, stdin="", **env):
    environ = {"PATH": os.pathsep.join(str(d) for d in path_dirs), "HOME": str(tmp_path),
               "HALTDOG_NPX_HOME": str(tmp_path / "cache"), **env}
    return subprocess.run([NODE, str(LAUNCHER), *args], input=stdin, capture_output=True, text=True,
                          env=environ, timeout=60)


@pytest.fixture
def bin_dir(tmp_path):
    folder = tmp_path / "bin"
    folder.mkdir()
    # the stand-ins themselves need python3 and sh
    for tool in ("python3", "sh", "basename", "dirname", "mkdir", "chmod", "cat"):
        real = shutil.which(tool)
        if real:
            os.symlink(real, folder / tool)
    return folder


def test_the_npm_version_matches_the_python_version():
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert PACKAGE["version"] == version
    assert PACKAGE["name"] == "haltdog" and PACKAGE["bin"] == {"haltdog": "bin/haltdog.js"}


def test_uvx_runs_the_matching_version_with_the_arguments(tmp_path, bin_dir):
    fake(bin_dir, "uvx")
    fake(bin_dir, "pipx")
    r = run(tmp_path, ["run", "--port", "9999"], path_dirs=[bin_dir], FAKE_EXIT="3")
    assert r.returncode == 3
    call = json.loads(r.stdout)
    assert call["tool"] == "uvx"
    assert call["argv"] == ["--quiet", "--from", f"haltdog=={PACKAGE['version']}", "haltdog", "run", "--port", "9999"]


def test_pipx_is_used_without_uv(tmp_path, bin_dir):
    fake(bin_dir, "pipx")
    r = run(tmp_path, ["doctor"], path_dirs=[bin_dir])
    assert r.returncode == 0
    assert json.loads(r.stdout)["argv"] == ["run", "--spec", f"haltdog=={PACKAGE['version']}", "haltdog", "doctor"]


def test_the_hook_reads_stdin_and_only_haltdog_writes_to_stdout(tmp_path, bin_dir):
    fake(bin_dir, "uvx")
    event = '{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}'
    r = run(tmp_path, ["hook"], path_dirs=[bin_dir], stdin=event)
    call = json.loads(r.stdout)  # the whole of stdout is the runner's answer
    assert call["stdin"] == event and call["argv"][-1] == "hook"


def test_with_only_python_it_makes_its_own_environment_once(tmp_path, bin_dir):
    # a stand-in Python 3.12: answers the version probe, "makes" a venv whose haltdog is the fake runner
    venv_python = FAKE.replace('if [ "$1" = "--version" ]', 'if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then echo "$@" >> "$(dirname "$0")/../pip.log"; exit 0; fi\nif [ "$1" = "--version" ]')
    python = fake(bin_dir, "python3.12", f"""#!/bin/sh
if [ "$1" = "-c" ]; then echo True; exit 0; fi
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
  mkdir -p "$3/bin"
  cat > "$3/bin/python" <<'PY'
{venv_python}PY
  cat > "$3/bin/haltdog" <<'PY'
{FAKE}PY
  chmod +x "$3/bin/python" "$3/bin/haltdog"
  exit 0
fi
exit 9
""")
    assert python.exists()
    first = run(tmp_path, ["doctor"], path_dirs=[bin_dir])
    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout) == {"tool": "haltdog", "argv": ["doctor"], "stdin": ""}
    assert "first run only" in first.stderr
    venv = tmp_path / "cache" / PACKAGE["version"]
    assert f"install --disable-pip-version-check --quiet haltdog=={PACKAGE['version']}" in (venv / "pip.log").read_text()

    second = run(tmp_path, ["run"], path_dirs=[bin_dir])
    assert json.loads(second.stdout)["argv"] == ["run"]
    assert "first run only" not in second.stderr  # made once
    assert (venv / "pip.log").read_text().count("install") == 1


def test_without_python_or_uv_it_says_what_to_install(tmp_path, bin_dir):
    r = run(tmp_path, ["run"], path_dirs=[bin_dir], HALTDOG_PYTHON=str(tmp_path / "no-such-python"))
    assert r.returncode == 1 and r.stdout == ""
    assert "Python 3.11 or newer, or uv" in r.stderr and "docs.astral.sh/uv" in r.stderr


def test_a_runner_can_be_chosen(tmp_path, bin_dir):
    fake(bin_dir, "uvx")
    fake(bin_dir, "pipx")
    r = run(tmp_path, ["run"], path_dirs=[bin_dir], HALTDOG_NPX_RUNNER="pipx")
    assert json.loads(r.stdout)["tool"] == "pipx"
    bad = run(tmp_path, ["run"], path_dirs=[bin_dir], HALTDOG_NPX_RUNNER="brew")
    assert bad.returncode == 2 and "must be uvx, pipx or venv" in bad.stderr


# A stand-in `uv`: `uv tool install` puts a haltdog into $HOME/uvbin that answers --version with this version.
UV = """#!/bin/sh
if [ "$1" = "--version" ]; then echo "uv 1.0"; exit 0; fi
if [ "$1" = "tool" ] && [ "$2" = "dir" ]; then echo "$HOME/uvbin"; exit 0; fi
if [ "$1" = "tool" ] && [ "$2" = "install" ]; then
  echo "$@" >> "$HOME/uv.log"
  mkdir -p "$HOME/uvbin"
  cat > "$HOME/uvbin/haltdog" <<'PY'
#!/bin/sh
if [ "$1" = "--version" ]; then echo "Haltdog VERSION"; exit 0; fi
FAKE_BODY
PY
  chmod +x "$HOME/uvbin/haltdog"
  exit 0
fi
exit 9
"""


def test_setup_and_join_install_haltdog_for_good_not_in_a_cache(tmp_path, bin_dir):
    body = FAKE.split("\n", 1)[1].replace('if [ "$1" = "--version" ]; then echo "fake 1.0"; exit 0; fi\n', "")
    fake(bin_dir, "uv", UV.replace("VERSION", PACKAGE["version"]).replace("FAKE_BODY", body))
    fake(bin_dir, "uvx")
    first = run(tmp_path, ["setup", "--lan"], path_dirs=[bin_dir])
    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout) == {"tool": "haltdog", "argv": ["setup", "--lan"], "stdin": ""}
    assert f"tool install --quiet --force haltdog=={PACKAGE['version']}" in (tmp_path / "uv.log").read_text()
    again = run(tmp_path, ["join"], path_dirs=[bin_dir])
    assert json.loads(again.stdout)["argv"] == ["join"]
    assert (tmp_path / "uv.log").read_text().count("install") == 1  # already there: not installed again
    # everything else still runs through uvx
    assert json.loads(run(tmp_path, ["doctor"], path_dirs=[bin_dir]).stdout)["tool"] == "uvx"


def test_without_uv_or_pipx_setup_keeps_its_own_environment_out_of_the_cache(tmp_path, bin_dir):
    fake(bin_dir, "python3.12", f"""#!/bin/sh
if [ "$1" = "-c" ]; then echo True; exit 0; fi
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
  mkdir -p "$3/bin"
  printf '#!/bin/sh\\nexit 0\\n' > "$3/bin/python"
  cat > "$3/bin/haltdog" <<'PY'
{FAKE}PY
  chmod +x "$3/bin/python" "$3/bin/haltdog"
  exit 0
fi
exit 9
""")
    r = run(tmp_path, ["service", "install"], path_dirs=[bin_dir], HALTDOG_DATA_DIR=str(tmp_path / "data"))
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["argv"] == ["service", "install"]
    assert (tmp_path / "data" / "runtime" / PACKAGE["version"] / "bin" / "haltdog").exists()
    assert not (tmp_path / "cache").exists()
