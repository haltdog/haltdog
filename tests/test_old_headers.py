"""Headers named in early test plans (X-AI-Monitor-*) are not read; Haltdog says once which to send."""


def test_old_ai_monitor_headers_are_named_once(caplog):
    from haltdog import core

    core._old_headers_seen.discard("x-ai-monitor-agent")
    with caplog.at_level("WARNING", logger="haltdog"):
        core._warn_old_headers({"X-AI-Monitor-Agent": "Sorter", "user-agent": "x"})
        core._warn_old_headers({"x-ai-monitor-agent": "Sorter"})
    said = [r.getMessage() for r in caplog.records if "old AI Monitor" in r.getMessage()]
    assert said == ["Header x-ai-monitor-agent is the old AI Monitor name and is not read; send x-haltdog-agent instead"]
