"""The language of the dashboard: English, or another one a word list exists for (dashboard/static/i18n)."""

from __future__ import annotations

AUTO = "auto"  # follow the browser
ENGLISH = "en"
TRADITIONAL = "zh-Hant"
SIMPLIFIED = "zh-Hans"
LANGUAGES = (AUTO, ENGLISH, TRADITIONAL, SIMPLIFIED)
_TRADITIONAL_TAGS = ("zh-hant", "zh-tw", "zh-hk", "zh-mo", "yue")

# The small pages that load no word list: the sign-in page, the one shown after a link from another app, and joinpage.py
_PAGES = {TRADITIONAL: {
    "Sign in": "登入",
    "Password": "密碼",
    "Enter the password shown in Settings on the computer Haltdog runs on.": "請輸入執行 Haltdog 的電腦上「設定」頁顯示的密碼。",
    "That is not the password, or there were too many tries. Wait a few minutes and try again.":
        "密碼不正確，或嘗試次數太多。請等幾分鐘再試。",
    "You followed a link from another app.": "你從另一個程式的連結來到這裡。",
    "Open the Haltdog dashboard": "開啟 Haltdog 主控台",
    # the page a computer to be connected opens (joinpage.py)
    "Done. You can close this window.":
        "完成。你可以關閉這個視窗。",
    "It did not work. Take a photo of this window and show it to whoever runs the main computer.":
        "未能完成。請拍下這個視窗，給管理主電腦的人看。",
    "This computer is connected":
        "這部電腦已連接",
    "You can close this page.":
        "你可以關閉這個頁面。",
    "One press is missing":
        "還差按一下",
    "On the main computer, open Work computers and press Connect beside this computer. This page goes on by itself.":
        "在主電腦的 Haltdog 開「代理辦公室」，在「工作機」找到這部電腦，按「連接」。這個頁面會自動更新。",
    "Connect this computer":
        "連接這部電腦",
    "This connects the AI agents that run in Windows itself. Those in WSL or Docker are left alone.":
        "這會連接在 Windows 本身執行的 AI 代理。WSL 或 Docker 裡的不會改動。",
    "Press here to copy":
        "按這裡複製",
    "Copied":
        "已複製",
    "Press the Windows key, type PowerShell and press Enter.":
        "按 Windows 鍵，輸入 PowerShell，再按 Enter。",
    "Press Command and the space bar, type Terminal and press Enter.":
        "同時按 Command ⌘ 和空白鍵，輸入 Terminal，再按 Enter。",
    "Open a terminal.":
        "開啟終端機。",
    "Click in the window that opened, press Control and V, then Enter.":
        "在開啟的視窗按一下，同時按 Ctrl 和 V，再按 Enter。",
    "Click in the window that opened, press Command and V, then Enter.":
        "在開啟的視窗按一下，同時按 Command ⌘ 和 V，再按 Enter。",
    "If this Mac asks to find devices on the local network, press Allow: that is how it reaches the main computer.":
        "如果這部 Mac 問你是否允許尋找本地網絡上的裝置，請按「允許」，它要這樣才能連到主電腦。",
    "Paste it there and press Enter.":
        "在那裡貼上，再按 Enter。",
    "It takes a minute or two and asks for no password. This page tells you when it is done.":
        "需要一兩分鐘，不會問你密碼。完成後，這個頁面會告訴你。",
}, SIMPLIFIED: {
    "Sign in": "登录",
    "Password": "密码",
    "Enter the password shown in Settings on the computer Haltdog runs on.": "请输入运行 Haltdog 的电脑上“设置”页显示的密码。",
    "That is not the password, or there were too many tries. Wait a few minutes and try again.":
        "密码不正确，或尝试次数太多。请等几分钟再试。",
    "You followed a link from another app.": "你从另一个程序的链接来到这里。",
    "Open the Haltdog dashboard": "打开 Haltdog 控制台",
    # the page a computer to be connected opens (joinpage.py)
    "Done. You can close this window.":
        "完成。你可以关闭这个窗口。",
    "It did not work. Take a photo of this window and show it to whoever runs the main computer.":
        "未能完成。请拍下这个窗口，给管理主电脑的人看。",
    "This computer is connected":
        "这台电脑已连接",
    "You can close this page.":
        "你可以关闭这个页面。",
    "One press is missing":
        "还差按一下",
    "On the main computer, open Work computers and press Connect beside this computer. This page goes on by itself.":
        "在主电脑的 Haltdog 打开“智能体办公室”，在“工作机”找到这台电脑，按“连接”。这个页面会自动更新。",
    "Connect this computer":
        "连接这台电脑",
    "This connects the AI agents that run in Windows itself. Those in WSL or Docker are left alone.":
        "这会连接在 Windows 本身运行的 AI 智能体。WSL 或 Docker 里的不会改动。",
    "Press here to copy":
        "按这里复制",
    "Copied":
        "已复制",
    "Press the Windows key, type PowerShell and press Enter.":
        "按 Windows 键，输入 PowerShell，再按 Enter。",
    "Press Command and the space bar, type Terminal and press Enter.":
        "同时按 Command ⌘ 和空格键，输入 Terminal，再按 Enter。",
    "Open a terminal.":
        "打开终端。",
    "Click in the window that opened, press Control and V, then Enter.":
        "在打开的窗口点一下，同时按 Ctrl 和 V，再按 Enter。",
    "Click in the window that opened, press Command and V, then Enter.":
        "在打开的窗口点一下，同时按 Command ⌘ 和 V，再按 Enter。",
    "If this Mac asks to find devices on the local network, press Allow: that is how it reaches the main computer.":
        "如果这台 Mac 问你是否允许查找本地网络上的设备，请按“允许”，它要这样才能连到主电脑。",
    "Paste it there and press Enter.":
        "在那里粘贴，再按 Enter。",
    "It takes a minute or two and asks for no password. This page tells you when it is done.":
        "需要一两分钟，不会问你密码。完成后，这个页面会告诉你。",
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
