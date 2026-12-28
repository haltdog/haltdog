"""The dashboard in Traditional and Simplified Chinese: who gets it, and that no text of ours is left behind in English."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from haltdog import discover, selfcheck
from haltdog.config import load_settings
from haltdog.dashboard.routes import PAGES
from haltdog.entitlements import PLAN_FEATURES
from haltdog.lan import login_page
from haltdog.lang import page_language, reads_chinese
from haltdog.rules.engine import RULES
from haltdog.rules.pack import NOTES
from helpers import running_app

STATIC = Path(__file__).resolve().parents[1] / "src/haltdog/dashboard/static"
I18N = STATIC / "i18n"
BROWSER = {"sec-fetch-site": "none", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document"}
SAME = {"OK", "URL", "Telegram", "UTC", "TypeScript", "no WebGL"}  # the same in both languages, or never shown


LISTS = ("zh-Hant", "zh-Hans")
both = pytest.mark.parametrize("lang", LISTS)


def words(lang: str = "zh-Hant") -> dict[str, str]:
    text = (I18N / f"{lang}.js").read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("//")]
    pairs = json.loads("\n".join(lines).removeprefix("window.HDI18n.add(").rstrip().removesuffix(");"),
                       object_pairs_hook=list)
    assert len(pairs) == len({k for k, _ in pairs}), "a text is listed twice"
    return dict(pairs)


@pytest.mark.parametrize(("setting", "accept", "lang"), [
    ("auto", None, "en"), ("auto", "en-AU,en;q=0.9", "en"), ("auto", "zh-HK,zh;q=0.9,en;q=0.8", "zh-Hant"),
    ("auto", "zh-Hant-TW", "zh-Hant"), ("auto", "en-AU,zh-TW;q=0.9", "en"), ("auto", "zh-CN,zh;q=0.9,en;q=0.8", "zh-Hans"),
    ("auto", "zh", "zh-Hans"), ("auto", "zh-SG", "zh-Hans"), ("auto", "zh-Hans-HK", "zh-Hans"),
    ("auto", "en;q=0.3,zh-TW;q=0.9", "zh-Hant"), ("auto", "fr,;q=x,zh-TW;q=oops", "en"),
    ("zh-Hant", "zh-CN", "zh-Hant"), ("zh-Hans", "zh-HK", "zh-Hans"), ("en", "zh-HK", "en")])
def test_the_setting_wins_and_auto_follows_the_browser(setting, accept, lang):
    assert page_language(setting, accept) == lang


def test_the_switch_is_offered_to_who_reads_chinese():
    assert reads_chinese("en-AU,zh-CN;q=0.5") == "zh-Hans" and reads_chinese("en-AU,zh-HK,zh;q=0.5") == "zh-Hant"
    assert not reads_chinese("en-AU,fr") and not reads_chinese(None)


def test_both_lists_have_the_same_lines():
    assert list(words("zh-Hans")) == list(words("zh-Hant"))
    assert not re.search("[設檔個與務過這會說請]", "".join(words("zh-Hans").values()))


@pytest.mark.anyio
async def test_an_english_page_loads_none_of_it_and_the_setting_changes_every_page(tmp_path):
    async with running_app(tmp_path) as (_, client):
        page = (await client.get("/settings", headers={**BROWSER, "accept-language": "en-AU"})).text
        assert '<html lang="en"' in page and "i18n" not in page and "lang-btn" not in page
        page = (await client.get("/", headers={**BROWSER, "accept-language": "zh-TW"})).text
        assert '<html lang="zh-Hant"' in page and page.index("i18n.js") < page.index("zh-Hant.js") < page.index("app.js")
        assert (await client.put("/api/v1/settings", json={"language": "fr"})).status_code == 400
        r = await client.put("/api/v1/settings", json={"language": "zh-Hant"})
        assert r.status_code == 200 and r.json()["language"] == "zh-Hant"
        page = (await client.get("/", headers={**BROWSER, "accept-language": "en-AU"})).text
        assert '<html lang="zh-Hant"' in page and 'data-lang="en"' in page
        assert '<span class="on">中</span><span>EN</span>' in page  # the language in use is the marked one
        assert (await client.put("/api/v1/settings", json={"language": "zh-Hans"})).status_code == 200
        assert "i18n/zh-Hans.js" in (await client.get("/", headers=BROWSER)).text
        assert (await client.put("/api/v1/settings", json={"language": "en"})).status_code == 200
        page = (await client.get("/", headers={**BROWSER, "accept-language": "en-AU,zh-CN;q=0.5"})).text
        assert '<html lang="en"' in page and 'data-lang="zh-Hans"' in page
        assert '<span>中</span><span class="on">EN</span>' in page
        for name in ("i18n.js", "zh-Hant.js", "zh-Hans.js"):
            assert (await client.get(f"/static/i18n/{name}")).status_code == 200


def test_the_language_from_the_environment(tmp_path):
    assert load_settings(env={"HALTDOG_LANGUAGE": "ZH-hant"}, data_dir=tmp_path).language == "zh-Hant"
    assert load_settings(env={"HALTDOG_LANGUAGE": "klingon"}, data_dir=tmp_path).language == "auto"


def test_the_sign_in_page():
    page = login_page("That is not the password, or there were too many tries. Wait a few minutes and try again.",
                      lang="zh-Hant")
    assert "登入" in page and "密碼不正確" in page and "Enter the password" not in page
    page = login_page(lang="zh-Hans")
    assert "登录" in page and "Enter the password" not in page
    assert "Sign in" in login_page()


@both
def test_every_line_keeps_what_it_was_given(lang):
    hole = re.compile(r"\{\w+\}|<\d+>")
    for key, to in words(lang).items():
        assert to.strip(), key
        assert set(hole.findall(to)) <= set(hole.findall(key)), key
        assert set(re.findall(r"<\d+>", key)) == set(re.findall(r"<\d+>", to)), key  # no link or command is lost


def test_every_rule_and_plan_line_is_translated():
    have = words()
    ours = [r[k] for r in RULES.values() for k in ("name", "desc")] + [n for ns in NOTES.values() for n in ns]
    ours += [line for lines in PLAN_FEATURES.values() for line in lines]
    assert [t for t in ours if t not in have] == [], "add these to static/i18n/zh-Hant.js"


node = pytest.mark.skipif(not shutil.which("node"), reason="needs Node")


def translate(texts: list[str], lang: str = "zh-Hant") -> list[str | None]:
    script = ("global.window = global; const [dir, lang] = process.argv.slice(1); require(dir + '/i18n.js'); "
              "require(dir + '/' + lang + '.js'); const all = JSON.parse(require('fs').readFileSync(0, 'utf8')); "
              "console.log(JSON.stringify(all.map((t) => HDI18n.find(t))));")
    out = subprocess.run(["node", "-e", script, str(I18N), lang], input=json.dumps(texts), capture_output=True, text=True,
                         encoding="utf-8", timeout=60, check=True)
    return json.loads(out.stdout)


@node
@both
def test_every_reason_the_guard_gives_is_translated(lang):
    """What the guard says about each dangerous call we know of, as the dashboard shows it."""
    import yaml

    from haltdog.rules.danger import check_tool_call
    cases = yaml.safe_load((Path(__file__).parent / "golden/dangerous_tool_calls.yaml").read_text(encoding="utf-8"))
    said = {f.summary for part in cases.values() for c in part
            for f in check_tool_call(c.get("tool", "Bash"), c.get("args") or {"command": c.get("command", "")})}
    assert len(said) > 400
    said = sorted(said)
    assert [t for t, to in zip(said, translate(said, lang)) if to is None] == [], f"add these to static/i18n/{lang}.js"


@node
def test_what_the_dashboard_says_is_translated():
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    said = set(re.findall(r'(?:toast|infoBox|pageHead|sheet|Error)\("([^"\\]+)"', js))
    said |= set(re.findall(r'(?:pill|status)\("\w*", "([^"\\]+)"', js))
    said |= set(re.findall(r'(?:title|body|ok): "([^"\\]+)"', js))
    said |= set(re.findall(r"<(?:h1|h2|h3|b|th|p|small|button[^>`$]*)>([A-Z][^<$`]*[a-z][^<$`]*)</", js))
    said = sorted(t for t in said if re.search("[A-Za-z]{2}", t) and t not in SAME)
    assert len(said) > 180
    assert [t for t, to in zip(said, translate(said)) if to is None] == [], "add these to static/i18n/zh-Hant.js"


@node
@both
def test_the_browser_tab_says_what_the_sidebar_says(lang):
    pages = list(PAGES.values())
    names = translate(pages, lang)
    assert None not in names
    assert translate([f"{p} · Haltdog" for p in pages], lang) == [f"{n} · Haltdog" for n in names]


@node
def test_numbers_names_and_commands_stay_as_they_are():
    got = translate([
        "Two tasks need you.", "Spending $6.35/min (limit $5.00/min)", "3 calls · 0 blocked · 5 min ago",
        "Repeated `Bash: git status. Stopped` 3 times in a row with the same result",
        "Runs `clean.sh`, a script with a dangerous line (recursive delete of `~/`)",
        "Sends a GitHub token and a Slack token to evil.example", "Fix my own thing", "rm -rf ~/ · Stopped"])
    assert got == [
        "有 2 個任務需要你處理。", "每分鐘花費 $6.35（上限每分鐘 $5.00）", "3 次呼叫 · 攔截 0 次 · 5 分鐘前",
        "連續 3 次重複 `Bash: git status. Stopped`，結果都一樣",
        "執行 `clean.sh`，這個腳本有危險的一行（連同子資料夾刪除 `~/`）",
        "把GitHub 權杖、Slack 權杖送到 evil.example", None, "rm -rf ~/ · 已停止"]


@node
def test_what_was_found_on_this_computer_is_translated():
    said = {why for *_, why in discover.OTHERS} | {t for row in selfcheck._HOOK_ONLY.values() for t in (row[0], row[2])}
    said |= {"2 of the 3 models you added with your own key", "Haltdog found it on this computer and connected it by "
             "itself. Start a new session of it to use it.", "Hermes Agent is pointed at http://x.example/v1, which is "
             "not this Haltdog: its calls are not checked. Connect it again."}
    said = sorted(said)
    got = translate(said)
    assert [t for t, to in zip(said, got) if to is None] == [], "add these to static/i18n/zh-Hant.js"
    assert None not in translate(said, "zh-Hans")
    assert "3 個模型中的 2 個" in got[said.index("2 of the 3 models you added with your own key")]


@node
def test_a_long_hostile_text_does_not_hang_the_page():
    long = ["The same " + "and to in a row " * 90, "a `" * 700, "Sends " + "a, b and " * 160 + "to", "1 steps " * 180]
    assert len(translate(long)) == 4  # within translate's time limit


@node
@both
def test_every_month_of_the_statement_is_shown_in_chinese(lang):
    """R4-03: app.js writes the dates in English and the word list turns them round, every month of the year."""
    script = ("console.log(JSON.stringify([...Array(12).keys()].map((m) => { const d = new Date(Date.UTC(2026, m, 5)); "
              "const f = (o) => d.toLocaleDateString('en-AU', { ...o, timeZone: 'UTC' }); "
              "return [f({ day: 'numeric', month: 'short' }), f({ month: 'long', year: 'numeric' })]; })))")
    dates = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60, check=True).stdout)
    for m, (day, month) in enumerate(dates, 1):
        title, paid, bar = translate([f"Month statement · {month}", f"Pro paid for itself on {day}, 5 days into the month.",
                                      f"{day}: $1.00 spent, $2.00 saved"], lang)
        assert title.endswith(f" · 2026 年 {m} 月") and f"{m}月5日" in paid and bar.startswith(f"{m}月5日："), day


def test_plan_page_leads_who_has_a_key_to_the_field_and_copying_has_one_way():
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    soon = js[js.index('infoBox("Buy it on haltdog.com"'):][:1200]
    assert "I have a license key" in soon and '$("#lic").focus()' in soon and "https://haltdog.com/#pricing" in soon
    assert "refund policy" in js and all(words(lang)["I have a license key"] for lang in LISTS)
    assert js.count("navigator.clipboard") == 1, "copy() is the one place that knows what to do without HTTPS"
