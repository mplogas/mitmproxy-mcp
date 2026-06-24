import json

import pytest

from mitm_mcp.server import call_tool


@pytest.mark.asyncio
async def test_legacy_project_path_rejected():
    """Hard rename: passing legacy project_path to start_proxy fails loudly."""
    result = await call_tool("start_proxy", {"project_path": "/tmp/x"})
    payload = json.loads(result[0].text)
    assert "engagement_path" in payload["error"]
