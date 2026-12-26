"""The language of the dashboard: English, or another one a word list exists for (dashboard/static/i18n)."""

from __future__ import annotations

AUTO = "auto"  # follow the browser
ENGLISH = "en"
TRADITIONAL = "zh-Hant"
LANGUAGES = (AUTO, ENGLISH, TRADITIONAL)
_TRADITIONAL_TAGS = ("zh-hant", "zh-tw", "zh-hk", "zh-mo", "yue")

# The two small pages that load no script: the sign-in page, and the one shown after a link from another app
_PAGES = {
    "Sign in": "登入",
    "Password": "密碼",
    "Enter the password shown in Settings on the computer Haltdog runs on.": "請輸入執行 Haltdog 的電腦上「設定」頁顯示的密碼。",
    "That is not the password, or there were too many tries. Wait a few minutes and try again.":
        "密碼不正確，或嘗試次數太多。請等幾分鐘再試。",
    "You followed a link from another app.": "你從另一個程式的連結來到這裡。",
    "Open the Haltdog dashboard": "開啟 Haltdog 主控台",
}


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
        if tag.startswith(_TRADITIONAL_TAGS):
            return TRADITIONAL
    return ENGLISH


def reads_chinese(accept: str | None) -> bool:
    """Whether the browser lists any Chinese: the top bar then offers the switch."""
    return any(tag.startswith(("zh", "yue")) for tag in _wanted(accept))


def words(text: str, language: str) -> str:
    return _PAGES.get(text, text) if language == TRADITIONAL else text
