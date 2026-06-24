"""Dispatch tests for mitm-mcp.

Verifies that server.py call_tool correctly routes every tool name to the
corresponding tools.tool_* function without TypeError or missing arguments.
Tool functions are patched to AsyncMock so this tests ONLY the dispatch
routing and argument unpacking, not tool logic.
"""

import json

import pytest
from unittest.mock import patch, MagicMock, AsyncMock
from mcp.types import TextContent

from mitm_mcp import server, tools

TOOL_ARGS = {
    "start_ap": {},
    "stop_ap": {},
    "list_clients": {},
    "start_proxy": {"engagement_name": "test"},
    "stop_proxy": {"session_id": "t"},
    "start_capture": {"session_id": "t"},
    "stop_capture": {"session_id": "t"},
    "get_flows": {"session_id": "t"},
    "get_findings": {"session_id": "t"},
    "capture_status": {"session_id": "t"},
}


@pytest.fixture(autouse=True)
def _mock_globals():
    """Patch module-level globals and all tool functions."""
    # session_manager.get() is called inline for get_flows and get_findings.
    # MagicMock auto-creates attributes, so session.flows_path returns a
    # MagicMock whose str() is a valid argument for the patched tool function.
    patches = [
        patch.object(server, "session_manager", MagicMock()),
    ]
    for name in dir(tools):
        if name.startswith("tool_"):
            patches.append(
                patch.object(
                    tools, name, new_callable=AsyncMock, return_value={"ok": True}
                )
            )
    for p in patches:
        p.start()
    yield
    patch.stopall()


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name,args", TOOL_ARGS.items())
async def test_dispatch(tool_name, args):
    """call_tool should route {tool_name} without crashing."""
    result = await server.call_tool(tool_name, args)
    assert len(result) == 1
    assert isinstance(result[0], TextContent)
    data = json.loads(result[0].text)
    assert "Unknown tool" not in data.get("error", "")


async def test_unknown_tool():
    """Unknown tool names return a structured error, not an uncaught raise."""
    result = await server.call_tool("nonexistent_tool", {})
    payload = json.loads(result[0].text)
    assert payload == {"error": "Unknown tool: nonexistent_tool"}
