"""The language of the dashboard: English, or another one a word list exists for (dashboard/static/i18n)."""

from __future__ import annotations

AUTO = "auto"  # follow the browser
ENGLISH = "en"
TRADITIONAL = "zh-Hant"
SIMPLIFIED = "zh-Hans"
LANGUAGES = (AUTO, ENGLISH, TRADITIONAL, SIMPLIFIED)
_TRADITIONAL_TAGS = ("zh-hant", "zh-tw", "zh-hk", "zh-mo", "yue")

# The two small pages that load no script: the sign-in page, and the one shown after a link from another app
_PAGES = {TRADITIONAL: {
    "Sign in": "登入",
    "Password": "密碼",
    "Enter the password shown in Settings on the computer Haltdog runs on.": "請輸入執行 Haltdog 的電腦上「設定」頁顯示的密碼。",
    "That is not the password, or there were too many tries. Wait a few minutes and try again.":
        "密碼不正確，或嘗試次數太多。請等幾分鐘再試。",
    "You followed a link from another app.": "你從另一個程式的連結來到這裡。",
    "Open the Haltdog dashboard": "開啟 Haltdog 主控台",
}, SIMPLIFIED: {
    "Sign in": "登录",
    "Password": "密码",
    "Enter the password shown in Settings on the computer Haltdog runs on.": "请输入运行 Haltdog 的电脑上“设置”页显示的密码。",
    "That is not the password, or there were too many tries. Wait a few minutes and try again.":
        "密码不正确，或尝试次数太多。请等几分钟再试。",
    "You followed a link from another app.": "你从另一个程序的链接来到这里。",
    "Open the Haltdog dashboard": "打开 Haltdog 控制台",
}}


def _wanted(accept: str | None) -> list[str]:
    """The browser's languages, the most wanted first (Accept-Language)."""
    found = []
    for i, part in enumerate((accept or "")[:500].split(",")):
        tag, _, rest = part.strip().lower().partition(";")
        try:
            q = float(rest.partition("q=")[2] or 1)
        except ValueError:
            q = 0.0
        if tag and q > 0:
            found.append((-q, i, tag))
    return [tag for _, _, tag in sorted(found)]


def page_language(setting: str, accept: str | None = None) -> str:
    """The language a page is shown in: the one chosen in Settings, else the first of the browser's that we have."""
    if setting in LANGUAGES and setting != AUTO:
        return setting
    for tag in _wanted(accept):
        if tag == "en" or tag.startswith("en-"):
            return ENGLISH
        if chinese := _chinese(tag):
            return chinese
    return ENGLISH


def _chinese(tag: str) -> str | None:
    if tag.startswith(_TRADITIONAL_TAGS):
        return TRADITIONAL
    return SIMPLIFIED if tag == "zh" or tag.startswith("zh-") else None


def reads_chinese(accept: str | None) -> str | None:
    """The first Chinese the browser lists, if any: the top bar then offers the switch to it."""
    return next(filter(None, map(_chinese, _wanted(accept))), None)


def words(text: str, language: str) -> str:
    return _PAGES.get(language, {}).get(text, text)
