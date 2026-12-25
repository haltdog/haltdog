"""An address under /api/ that doesn't exist says so, instead of 'Unknown provider api'."""

from __future__ import annotations

import pytest
from helpers import running_app

pytestmark = pytest.mark.anyio


async def test_a_mistyped_api_address_is_a_plain_404(tmp_path):
    async with running_app(tmp_path) as (_app, client):
        r = await client.get("/api/v1/alertz")
        assert r.status_code == 404
        err = r.json()["error"]
        assert err["type"] == "not_found" and "/api/v1/alertz" in err["message"] and "/api/docs" in err["message"]
        assert "provider" not in err["message"]
        r = await client.post("/nosuch/v1/messages", json={})
        assert r.status_code == 404 and "Unknown provider 'nosuch'" in r.json()["error"]["message"]
        assert (await client.get("/api/v1/overview")).status_code == 200
