"""The words on report cards and in the posts beside them, in English and in both Chinese scripts.

English is the source. A rule's own name and description come from the dashboard's word lists, so a card says what the
page next to it says; the lines only a card has are here. Something without a translation stays English."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

LANGS = ("en", "zh-Hant", "zh-Hans")
_LISTS = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "i18n"
_LINE = re.compile(r'^\s+("(?:[^"\\]|\\.)*"):\s*("(?:[^"\\]|\\.)*"),?\s*$', re.M)

# English -> (Traditional, Simplified). {} is filled in by the card.
_WORDS: dict[str, tuple[str, str]] = {
    "Loop stopped": ("停止了死循環", "停止了死循环"),
    "Token burn stopped": ("停止了狂燒 token", "停止了狂烧 token"),
    "Chatter stopped": ("停止了代理空談", "停止了智能体空谈"),
    "Dangerous action blocked": ("攔截了危險動作", "拦截了危险动作"),
    "Shortcut flagged": ("發現偷工減料", "发现偷工减料"),
    "Fake “done” flagged": ("發現假完成", "发现假完成"),
    "Stopped when told to": ("一叫就停", "一叫就停"),
    "Waited for your go-ahead": ("等你批准才做", "等你批准才做"),
    "Personal data kept back": ("個人資料沒有送出", "个人信息没有送出"),
    "Key kept from the model": ("密鑰沒有交給模型", "密钥没有交给模型"),
    "Agent stopped": ("停止了代理", "停止了智能体"),
    "Simulated demo": ("模擬示範", "模拟演示"),
    "An AI agent": ("一個 AI 代理", "一个 AI 智能体"),
    "in {} ms": ("用時 {} 毫秒", "用时 {} 毫秒"),
    "Outcome": ("結果", "结果"),
    "Blocked": ("已攔截", "已拦截"),
    "Stopped": ("已停止", "已停止"),
    "Flagged": ("已標記", "已标记"),
    "Spend": ("花費", "花费"),
    "Calls": ("呼叫次數", "调用次数"),
    "Tokens": ("Token", "Token"),
    "Saved · estimate": ("節省 · 估計", "节省 · 估计"),
    "AI spend": ("AI 花費", "AI 花费"),
    "Last {} days": ("最近 {} 天", "最近 {} 天"),
    "Sleep-safe kill switch for AI agents.": ("AI 代理的緊急停止開關，安心入睡。", "AI 智能体的紧急停止开关，安心入睡。"),
    "{} runaway tasks stopped": ("停止了 {} 個失控任務", "停止了 {} 个失控任务"),
    "runaway tasks stopped": ("個失控任務已停止", "个失控任务已停止"),
    "{} loops": ("{} 次死循環", "{} 次死循环"),
    "{} dangerous actions": ("{} 個危險動作", "{} 个危险动作"),
    "{} model calls": ("{} 次模型呼叫", "{} 次模型调用"),
    # posts
    "Try it: npx {}": ("試用：npx {}", "试用：npx {}"),
    "this week": ("這個星期", "这个星期"),
    "in the last {} days": ("最近 {} 天", "最近 {} 天"),
    "{who} watched every call my AI agents made {span}.": ("{span}，{who} 一直看著我的 AI 代理的每次呼叫。",
                                                           "{span}，{who} 一直看着我的 AI 智能体的每次调用。"),
    "{who} stopped {n} runaway tasks {span}": ("{span}，{who} 停止了 {n} 個失控的 AI 任務", "{span}，{who} 停止了 {n} 个失控的 AI 任务"),
    "saved about {}": ("估計節省了 {}", "估计节省了 {}"),
    "caught {}": ("當中有 {}", "其中有 {}"),
    "{who} caught an AI agent: {rule}.": ("{who} 捉到一個 AI 代理：{rule}。", "{who} 抓到一个 AI 智能体：{rule}。"),
    "blocked the action before it ran": ("動作執行前已攔截", "动作执行前已拦截"),
    "stopped the task": ("任務已停止", "任务已停止"),
    "flagged it": ("已標記", "已标记"),
}


@lru_cache(maxsize=2)
def _list(lang: str) -> dict[str, str]:
    try:
        text = (_LISTS / f"{lang}.js").read_text(encoding="utf-8")
        return {json.loads(m[1]): json.loads(m[2]) for m in _LINE.finditer(text)}
    except (OSError, ValueError):
        return {}  # the card is still made, with English rule names


def say(text: str, lang: str = "en", *values: object, **named: object) -> str:
    """``text`` in that language, its {} filled in."""
    if lang != "en" and lang in LANGS:
        own = _WORDS.get(text)
        text = own[LANGS.index(lang) - 1] if own else _list(lang).get(text, text)
    return text.format(*values, **named) if values or named else text
