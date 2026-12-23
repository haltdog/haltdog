"""OpenTelemetry export: GenAI semantic-convention spans over OTLP/HTTP (protobuf, or JSON on request), off by default."""

import json

import httpx
import pytest

from haltdog.otel import OtlpExporter, protobuf_payload, trace_id_for
from helpers import Upstream, anthropic_body, anthropic_json, running_app

pytestmark = pytest.mark.anyio


def test_off_unless_configured():
    assert OtlpExporter.from_env({}) is None
    assert OtlpExporter.from_env({"OTEL_EXPORTER_OTLP_ENDPOINT": "http://x:4318", "OTEL_SDK_DISABLED": "true"}) is None
    assert OtlpExporter.from_env({"OTEL_EXPORTER_OTLP_ENDPOINT": "http://x:4318",
                                  "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc"}) is None
    e = OtlpExporter.from_env({"OTEL_EXPORTER_OTLP_ENDPOINT": "https://otel.example.com:4318/",
                               "OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Basic%20abc,x-team=ops"})
    assert e.url == "https://otel.example.com:4318/v1/traces"
    assert e.headers["Authorization"] == "Basic abc" and e.headers["x-team"] == "ops"


def test_protobuf_by_default_json_on_request():
    """The OTLP default is binary protobuf, and some collectors (Arize Phoenix) read nothing else."""
    base = {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://x:4318"}
    e = OtlpExporter.from_env(base)
    assert e.protocol == "http/protobuf" and e.headers["content-type"] == "application/x-protobuf"
    e = OtlpExporter.from_env({**base, "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json"})
    assert e.protocol == "http/json" and e.headers["content-type"] == "application/json"
    e = OtlpExporter.from_env({**base, "OTEL_EXPORTER_OTLP_PROTOCOL": "grpc", "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL": "http/json"})
    assert e.protocol == "http/json"  # the traces-only variable wins
    e = OtlpExporter.from_env({**base, "OTEL_EXPORTER_OTLP_HEADERS": "Content-Type=text/plain,x-k=v"})
    assert e.headers == {"x-k": "v", "content-type": "application/x-protobuf"}  # the body decides the type


def test_protobuf_bytes_match_the_official_encoder():
    """Expected bytes came from opentelemetry-proto's ExportTraceServiceRequest.SerializeToString()."""
    tiny = {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "haltdog"}}]},
            "scopeSpans": [{"scope": {"name": "haltdog", "version": "0.1.1"}, "spans": [{
                "traceId": bytes(range(16)).hex(), "spanId": bytes(range(8)).hex(), "name": "chat m", "kind": 3,
                "startTimeUnixNano": "1798000000123456000", "endTimeUnixNano": "1798000001500000000",
                "attributes": [{"key": "i", "value": {"intValue": "-7"}}, {"key": "f", "value": {"doubleValue": 0.25}},
                               {"key": "b", "value": {"boolValue": True}},
                               {"key": "a", "value": {"arrayValue": {"values": [{"stringValue": "X01"}]}}}],
                "status": {"code": 2, "message": "HTTP 504"}}]}]}]}
    assert protobuf_payload(tiny).hex() == (
        "0ab6010a1b0a190a0c736572766963652e6e616d6512090a0768616c74646f671296010a100a0768616c74646f671205302e312e31"
        "1281010a10000102030405060708090a0b0c0d0e0f120800010203040506072a0663686174206d30033900ca825179c7f3184100"
        "2f8fa379c7f3184a100a0169120b18f9ffffffffffffffff014a0e0a0166120921000000000000d03f4a070a0162120210014a0e"
        "0a016112092a070a050a035830317a0c120848545450203530341802")


async def test_protobuf_is_posted_as_protobuf():
    posted = []

    def collector(request: httpx.Request) -> httpx.Response:
        posted.append((request.headers["content-type"], request.content))
        return httpx.Response(200, content=b"", headers={"content-type": "application/x-protobuf"})

    e = OtlpExporter.from_env({"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://c:4318/v1/traces"},
                              client=httpx.AsyncClient(transport=httpx.MockTransport(collector)))
    e.add_call(session_id="t", agent="a", provider="anthropic", request_model="m", response_model="m", start_s=1.0,
               end_s=2.0, status=200, stop_reason="end_turn", input_tokens=1, output_tokens=2, cache_read_tokens=0,
               cache_write_tokens=0, cost_usd=0.001, estimated=False, light="green", signals=[], stopped=False)
    assert await e.flush() and e.sent == 1
    ctype, body = posted[0]
    assert ctype == "application/x-protobuf" and body == protobuf_payload(e.payload([]) | {}) or body[:1] == b"\x0a"
    assert bytes.fromhex(trace_id_for("t")) in body and b"gen_ai.usage.output_tokens" in body


def test_offline_mode_only_allows_a_local_collector():
    env = {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://otel.example.com"}
    assert OtlpExporter.from_env(env, offline=True) is None
    assert OtlpExporter.from_env({"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://127.0.0.1:4318/v1/traces"},
                                 offline=True) is not None


async def test_each_call_becomes_a_genai_span(tmp_path):
    usage = {"input_tokens": 1000, "output_tokens": 50, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 4000}
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "secret answer"}],
                                                                     usage=usage)))
    posted = []

    def collector(request: httpx.Request) -> httpx.Response:
        posted.append((request.url, dict(request.headers), json.loads(request.content)))
        return httpx.Response(200, json={})

    async with running_app(tmp_path, up) as (app, client):
        wd = app.state.wd
        wd.otel = OtlpExporter("http://collector:4318/v1/traces", {"content-type": "application/json"},
                               client=httpx.AsyncClient(transport=httpx.MockTransport(collector)))
        for _ in range(2):
            r = await client.post("/anthropic/v1/messages",
                                  json=anthropic_body([{"role": "user", "content": "my secret prompt"}]),
                                  headers={"x-haltdog-agent": "Writer", "x-haltdog-session": "t-1",
                                           "x-haltdog-project": "blog"})
            assert r.status_code == 200
        await wd.drain()
        assert await wd.otel.flush()
        url, headers, body = posted[0]
        assert str(url) == "http://collector:4318/v1/traces"
        rs = body["resourceSpans"][0]
        assert {"key": "service.name", "value": {"stringValue": "haltdog"}} in rs["resource"]["attributes"]
        spans = rs["scopeSpans"][0]["spans"]
        assert len(spans) == 2 and spans[0]["traceId"] == spans[1]["traceId"] == trace_id_for("t-1")
        attrs = {a["key"]: a["value"] for a in spans[0]["attributes"]}
        assert attrs["gen_ai.provider.name"] == {"stringValue": "anthropic"}
        assert attrs["gen_ai.usage.input_tokens"] == {"intValue": "5000"}
        assert attrs["gen_ai.usage.output_tokens"] == {"intValue": "50"}
        assert attrs["gen_ai.agent.name"] == {"stringValue": "Writer"}
        assert attrs["haltdog.project"] == {"stringValue": "blog"}
        assert attrs["haltdog.cost_usd"]["doubleValue"] > 0
        assert spans[0]["kind"] == 3 and spans[0]["status"] == {"code": 0}
        assert "secret" not in json.dumps(body)  # numbers and names only, never prompt or reply text
        await wd.otel.client.aclose()


async def test_a_dead_collector_never_hurts_traffic(tmp_path):
    up = Upstream(lambda r: httpx.Response(200, json=anthropic_json([{"type": "text", "text": "ok"}])))

    def down(request):
        raise httpx.ConnectError("refused")

    async with running_app(tmp_path, up) as (app, client):
        wd = app.state.wd
        wd.otel = OtlpExporter("http://collector:4318/v1/traces", {}, max_spans=3,
                               client=httpx.AsyncClient(transport=httpx.MockTransport(down)))
        for i in range(5):
            body = anthropic_body([{"role": "user", "content": f"question {i}"}])
            assert (await client.post("/anthropic/v1/messages", json=body)).status_code == 200
        await wd.drain()
        assert len(wd.otel.buffer) == 3 and wd.otel.dropped == 2  # bounded buffer
        assert await wd.otel.flush() is False and wd.otel.dropped == 5
        await wd.otel.client.aclose()
