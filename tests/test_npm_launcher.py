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


# ---------------------------------------------------------------- a computer with no Python and no uv
UV_JS = ROOT / "packages" / "npm" / "lib" / "uv.js"
UV_VERSION = next(line.split('"')[1] for line in UV_JS.read_text().splitlines() if line.startswith("const UV = "))


@pytest.fixture
def bare_dir(tmp_path):
    folder = tmp_path / "bare"
    folder.mkdir()
    for tool in ("sh", "basename", "dirname", "mkdir", "chmod", "cat"):
        os.symlink(shutil.which(tool), folder / tool)
    return folder


def _uv_already_here(root: Path) -> None:
    """A stand-in for the uv the launcher gets: `uv venv ... DIR` makes DIR/bin/python and DIR/bin/haltdog."""
    folder = root / f"uv-{UV_VERSION}"
    folder.mkdir(parents=True)
    fake(folder, "uv", """#!/bin/sh
echo "$@ | $UV_PYTHON_INSTALL_DIR" >> "$HOME/uv.log"
for dir in "$@"; do :; done
mkdir -p "$dir/bin"
printf '#!/bin/sh\\necho "$@" >> "$HOME/pip.log"\\n' > "$dir/bin/python"
printf '#!/bin/sh\\necho "ran $*"\\n' > "$dir/bin/haltdog"
chmod +x "$dir/bin/python" "$dir/bin/haltdog"
""")


def test_with_nothing_installed_uv_brings_the_python(tmp_path, bare_dir):
    runtime = tmp_path / "data" / "runtime"
    _uv_already_here(runtime)
    r = run(tmp_path, ["setup", "--lan"], path_dirs=[bare_dir], HALTDOG_DATA_DIR=str(tmp_path / "data"))
    assert r.returncode == 0 and r.stdout == "ran setup --lan\n", r.stderr
    log = (tmp_path / "uv.log").read_text()
    assert "--managed-python" in log and f"{runtime / PACKAGE['version']} | {runtime / 'python'}" in log
    assert f"haltdog=={PACKAGE['version']}" in (tmp_path / "pip.log").read_text()
    again = run(tmp_path, ["setup"], path_dirs=[bare_dir], HALTDOG_DATA_DIR=str(tmp_path / "data"))
    assert again.stdout == "ran setup\n" and (tmp_path / "uv.log").read_text() == log  # once


def test_a_download_that_is_not_that_uv_is_refused(tmp_path, bare_dir):
    import functools
    import http.server
    import threading

    listing = json.loads(subprocess.run([NODE, "-p", f"JSON.stringify(require({json.dumps(str(UV_JS))}).FILES)"],
                                        capture_output=True, text=True, check=True).stdout)
    assert {"darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "win32-x64"} <= set(listing)
    for name, sha in listing.values():
        assert f"uv-{UV_VERSION}-" in name and len(sha) == 64
        (tmp_path / "www" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "www" / name).write_bytes(b"not uv")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(tmp_path / "www"))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        r = run(tmp_path, ["run"], path_dirs=[bare_dir],
                HALTDOG_NPX_UV_BASE=f"http://127.0.0.1:{httpd.server_address[1]}/")
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert r.returncode == 1 and r.stdout == ""
    assert f"not uv {UV_VERSION}" in r.stderr and "docs.astral.sh/uv" in r.stderr
    assert not list((tmp_path / "cache").rglob("uv"))


def test_getting_uv_can_be_turned_off(tmp_path, bare_dir):
    r = run(tmp_path, ["run"], path_dirs=[bare_dir], HALTDOG_NPX_DOWNLOAD="0")
    assert r.returncode == 1 and "getting uv" not in r.stderr and "Python 3.11 or newer, or uv" in r.stderr


@pytest.mark.parametrize("deflate", [True, False])
def test_uv_is_taken_out_of_its_wheel(tmp_path, deflate):
    import zipfile

    body = os.urandom(5000) + b"uv" * 5000
    with zipfile.ZipFile(tmp_path / "w.whl", "w", zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED) as z:
        z.writestr("uv/__init__.py", "x")
        z.writestr("uv-1.data/scripts/uv", body)
        z.writestr("uv-1.data/scripts/uvx", "other")
        z.comment = b"a comment"
    js = (f"process.stdout.write(require({json.dumps(str(UV_JS))}).unzipOne("
          f"require('fs').readFileSync({json.dumps(str(tmp_path / 'w.whl'))}), '/scripts/uv'))")
    assert subprocess.run([NODE, "-e", js], capture_output=True, check=True).stdout == body


def test_a_mac_without_developer_tools_gets_no_install_window(tmp_path):
    """/usr/bin/python3 there is a stub that opens Apple's installer; it is never Python 3.11, so it isn't run."""
    pre = tmp_path / "mac.js"
    pre.write_text("Object.defineProperty(process, 'platform', { value: 'darwin' });\n"
                   "const cp = require('child_process'); const real = cp.spawnSync;\n"
                   "cp.spawnSync = (c, a, o) => { process.stderr.write(`RAN ${c}\\n`);"
                   " return { status: 1, stdout: '' }; };\n")
    env = {"HOME": str(tmp_path), "HALTDOG_NPX_HOME": str(tmp_path / "cache"), "HALTDOG_NPX_DOWNLOAD": "0"}

    def ran(path):
        r = subprocess.run([NODE, "-r", str(pre), str(LAUNCHER), "run"], capture_output=True, text=True,
                           env={**env, "PATH": path}, timeout=60)
        return r.stderr.split("\n")
    assert "RAN python3.13" in ran("/usr/bin") and "RAN python3" not in ran("/usr/bin")
    brew = tmp_path / "brew"
    brew.mkdir()
    fake(brew, "python3")
    assert "RAN python3" in ran(f"{brew}:/usr/bin")


def test_after_setup_npx_runs_that_copy_and_the_data_folder_is_private(tmp_path, bare_dir):
    data = tmp_path / "data"
    _uv_already_here(tmp_path / "elsewhere")
    fake(bare_dir, "python3.12", """#!/bin/sh
if [ "$1" = "-c" ]; then echo True; exit 0; fi
mkdir -p "$3/bin"
printf '#!/bin/sh\\nexit 0\\n' > "$3/bin/python"
printf '#!/bin/sh\\necho "ran $*"\\n' > "$3/bin/haltdog"
chmod +x "$3/bin/python" "$3/bin/haltdog"
""")
    env = {"HALTDOG_DATA_DIR": str(data)}
    assert run(tmp_path, ["setup"], path_dirs=[bare_dir], **env).stdout == "ran setup\n"
    assert data.stat().st_mode & 0o777 == 0o700
    made = data / "runtime" / PACKAGE["version"]
    made.rename(made.with_name("0.1.0"))  # made by an older launcher, then `haltdog update`
    r = run(tmp_path, ["doctor"], path_dirs=[bare_dir], **env)
    assert r.stdout == "ran doctor\n" and "first run only" not in r.stderr
    assert not (tmp_path / "cache").exists()
    (made.with_name("0.1.0") / ".installed").write_text("haltdog==0.1.0\n")
    assert "first run only" in run(tmp_path, ["doctor"], path_dirs=[bare_dir], **env).stderr


SHOW_NETWORK = """#!/bin/sh
if [ "$1" = "--version" ]; then echo "fake 1.0"; exit 0; fi
echo "$HTTPS_PROXY|$HTTP_PROXY|$NO_PROXY|$NODE_EXTRA_CA_CERTS"
"""


def test_a_proxy_only_npm_was_told_about_is_handed_on(tmp_path, bin_dir):
    fake(bin_dir, "uvx", SHOW_NETWORK)
    npm = {"npm_config_https_proxy": "http://proxy.corp:3129", "npm_config_proxy": "http://proxy.corp:3128",
           "npm_config_noproxy": ".corp", "npm_config_cafile": "/etc/corp.pem"}
    r = run(tmp_path, ["run"], path_dirs=[bin_dir], **npm)
    assert r.stdout == "http://proxy.corp:3129|http://proxy.corp:3128|.corp|/etc/corp.pem\n", r.stderr
    # the terminal's own settings win
    r = run(tmp_path, ["run"], path_dirs=[bin_dir], https_proxy="http://mine:1", NODE_EXTRA_CA_CERTS="/mine.pem", **npm)
    assert r.stdout == "|||/mine.pem\n"
    assert run(tmp_path, ["run"], path_dirs=[bin_dir], npm_config_noproxy="").stdout == "|||\n"


def test_an_install_that_fails_is_tried_once_more_with_this_computers_certificates(tmp_path, bin_dir):
    fake(bin_dir, "uv", f"""#!/bin/sh
case "$1 $2" in
  "--version ") echo "uv 1"; exit 0;;
  "tool dir") echo "$HOME/tools"; exit 0;;
esac
echo "$UV_SYSTEM_CERTS|$SSL_CERT_FILE" >> "$HOME/uv.log"
[ -n "$UV_SYSTEM_CERTS" ] || {{ echo "invalid peer certificate" >&2; exit 2; }}
mkdir -p "$HOME/tools"
printf '#!/bin/sh\\nif [ "$1" = "--version" ]; then echo "haltdog {PACKAGE['version']}"; else echo "ran $*"; fi\\n' > "$HOME/tools/haltdog"
chmod +x "$HOME/tools/haltdog"
""")
    r = run(tmp_path, ["setup"], path_dirs=[bin_dir], npm_config_cafile="/etc/corp.pem")
    assert r.stdout == "ran setup\n", r.stderr
    assert (tmp_path / "uv.log").read_text() == "|\n1|/etc/corp.pem\n"
