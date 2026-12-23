

def test_ollama_is_found_where_ollama_host_says(tmp_path):
    from haltdog.config import load_settings, ollama_url

    assert ollama_url("", 8787) is None
    assert ollama_url("0.0.0.0", 8787) == "http://127.0.0.1:11434"
    assert ollama_url("0.0.0.0:11500", 8787) == "http://127.0.0.1:11500"
    assert ollama_url("http://host.docker.internal:11434/", 8787) == "http://host.docker.internal:11434"
    assert ollama_url("https://gpu.example.net", 8787) == "https://gpu.example.net:443"
    assert ollama_url("http://127.0.0.1:8787/ollama", 8787) is None  # Haltdog itself: would loop
    assert ollama_url("127.0.0.1:8787", 8787) is None and ollama_url("ftp://x", 8787) is None
    s = load_settings(env={"OLLAMA_HOST": "box:11434"}, data_dir=tmp_path)
    assert s.providers["ollama"].base_url == "http://box:11434" and s.providers["ollama"].local
    assert s.providers["openai"].base_url == "https://api.openai.com"
    (tmp_path / "haltdog.yaml").write_text("providers:\n  ollama:\n    base_url: http://mine:1\n    protocol: openai\n")
    s = load_settings(env={"OLLAMA_HOST": "box:11434", "HALTDOG_DATA_DIR": str(tmp_path)})
    assert s.providers["ollama"].base_url == "http://mine:1"  # haltdog.yaml wins
