"""MITM MCP server -- stdio transport.

Registers all tools from tools.py with the MCP SDK and runs the
server. Claude Code spawns this process and communicates over stdin/stdout.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent

from mitm_mcp.safety import classify_tool, SafetyTier
from mitm_mcp.session import SessionManager
from mitm_mcp import tools

logger = logging.getLogger("mitm-mcp")

# Engagements dir: env var overrides, fallback to package root.
# In standalone mode: defaults to <repo>/engagements/
# When submoduled: parent repo sets PIDEV_ENGAGEMENTS_DIR via .mcp.json env.
_PACKAGE_ROOT = Path(__file__).resolve().parents[2]
ENGAGEMENTS_DIR = Path(
    os.environ.get("PIDEV_ENGAGEMENTS_DIR", str(_PACKAGE_ROOT / "engagements"))
)

# Default paths
_AP_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "ap-toggle.sh"
_LEASES_PATH = "/var/lib/misc/dnsmasq.leases"

app = Server("mitm-mcp")
session_manager = SessionManager(engagements_dir=ENGAGEMENTS_DIR)


# Duration class convention (consistent across pidev-sec tool MCPs):
#   instant    -- <1 s wall clock, foregroundable always
#   fast       -- 1-10 s, foregroundable
#   slow       -- 10 s-2 min, background-dispatch recommended
#   very-slow  -- >2 min, background-dispatch effectively required
# Lifecycle notes are added when a tool starts or stops a persistent
# process / network state that must be explicitly torn down.


TOOL_DEFINITIONS = [
    Tool(
        name="start_ap",
        description=(
            "Start the hostapd access point via ap-toggle.sh. "
            "Set passthrough=true for a plain NAT AP without mitmproxy "
            "redirection (sacrificial-pair captures, AP-as-AP). "
            "[allowed-write] [Duration: fast (~2-5 s -- hostapd + dnsmasq + iptables). "
            "Lifecycle: persistent -- the AP keeps running until stop_ap is called.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "passthrough": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, skip REDIRECT to mitmproxy. NAT only.",
                },
            },
            "required": [],
        },
    ),
    Tool(
        name="stop_ap",
        description=(
            "Stop the hostapd access point via ap-toggle.sh. "
            "[allowed-write] [Duration: fast (~1-2 s).]"
        ),
        inputSchema={"type": "object", "properties": {}, "required": []},
    ),
    Tool(
        name="list_clients",
        description=(
            "List DHCP clients from the dnsmasq leases file. "
            "[read-only] [Duration: instant (file read).]"
        ),
        inputSchema={"type": "object", "properties": {}, "required": []},
    ),
    Tool(
        name="start_proxy",
        description=(
            "Start a mitmproxy interception session for the named engagement. "
            "Creates engagement folder and starts mitmdump. "
            "[allowed-write] [Duration: fast (~1-3 s -- mitmdump startup). "
            "Lifecycle: persistent -- mitmdump runs until stop_proxy is called.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "engagement_name": {
                    "type": "string",
                    "description": "Target device or engagement name",
                },
                "port": {
                    "type": "integer",
                    "default": 8080,
                    "description": "Port for the MITM proxy to listen on",
                },
                "transparent": {
                    "type": "boolean",
                    "default": True,
                    "description": "Enable transparent proxy mode",
                },
                "engagement_path": {
                    "type": "string",
                    "description": "Path to an engagement folder (from project-mcp). If provided, writes to <engagement_path>/mitm/ instead of creating a standalone engagement.",
                },
            },
            "required": ["engagement_name"],
        },
    ),
    Tool(
        name="stop_proxy",
        description=(
            "Stop a running mitmproxy session and finalize logs. "
            "[allowed-write] [Duration: fast (~1-2 s).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="start_capture",
        description=(
            "Start tshark packet capture on an interface for a session. "
            "[allowed-write] [Duration: fast (~1-2 s -- tshark spawn). "
            "Lifecycle: persistent -- tshark runs until stop_capture is called.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "interface": {
                    "type": "string",
                    "default": "wlan0",
                    "description": "Network interface to capture on",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="stop_capture",
        description=(
            "Stop tshark packet capture for a session. "
            "[allowed-write] [Duration: instant (~0.5 s).]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="get_flows",
        description=(
            "Read intercepted HTTP/TLS flows from a session, with optional filtering. "
            "[read-only] [Duration: instant for small sessions; fast (1-3 s) on long-"
            "running captures with many thousands of flows.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "host_filter": {
                    "type": "string",
                    "description": "Filter flows by hostname substring",
                },
                "path_filter": {
                    "type": "string",
                    "description": "Filter flows by URL path substring",
                },
                "protocol_filter": {
                    "type": "string",
                    "description": "Filter flows by protocol type (e.g., http, tls)",
                },
                "last_n": {
                    "type": "integer",
                    "default": 20,
                    "description": "Return only the last N matching flows",
                },
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="get_findings",
        description=(
            "Extract security findings from intercepted flows for a session. "
            "[read-only] [Duration: instant to fast (1-3 s) depending on flow count.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
            },
            "required": ["session_id"],
        },
    ),
    Tool(
        name="capture_status",
        description=(
            "Return current proxy and capture status, flow count, and pcap size "
            "for a session. [read-only] [Duration: instant.]"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
            },
            "required": ["session_id"],
        },
    ),
]


@app.list_tools()
async def list_tools():
    return TOOL_DEFINITIONS


@app.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name == "start_proxy" and "project_path" in arguments:
        return [TextContent(type="text", text=json.dumps(
            {"error": "project_path was renamed to engagement_path in v0.3; "
                      "pass engagement_path instead."}))]
    try:
        tier = classify_tool(name)
    except ValueError:
        return [TextContent(type="text", text=json.dumps({"error": f"Unknown tool: {name}"}, indent=2))]
    logger.info("tool=%s tier=%s args=%s", name, tier.value, arguments)

    # No approval-write tools in MVP, but keep the gate for future use.
    if tier == SafetyTier.APPROVAL_WRITE:
        if not arguments.get("_confirmed", False):
            desc = f"{name}({', '.join(f'{k}={v}' for k, v in arguments.items())})"
            return [TextContent(
                type="text",
                text=json.dumps({
                    "confirmation_required": True,
                    "tool": name,
                    "arguments": arguments,
                    "message": f"APPROVAL REQUIRED: {desc}. "
                    f"Re-call with _confirmed=true to execute.",
                }),
            )]
        arguments = {k: v for k, v in arguments.items() if k != "_confirmed"}

    try:
        if name == "start_ap":
            result = await tools.tool_start_ap(
                script_path=str(_AP_SCRIPT),
                passthrough=arguments.get("passthrough", False),
            )

        elif name == "stop_ap":
            result = await tools.tool_stop_ap(script_path=str(_AP_SCRIPT))

        elif name == "list_clients":
            result = await tools.tool_list_clients(leases_path=_LEASES_PATH)

        elif name == "start_proxy":
            result = await tools.tool_start_proxy(
                session_manager=session_manager,
                engagement_name=arguments["engagement_name"],
                port=arguments.get("port", 8080),
                transparent=arguments.get("transparent", True),
                engagement_path=arguments.get("engagement_path"),
            )

        elif name == "stop_proxy":
            result = await tools.tool_stop_proxy(
                session_manager=session_manager,
                session_id=arguments["session_id"],
            )

        elif name == "start_capture":
            result = await tools.tool_start_capture(
                session_manager=session_manager,
                session_id=arguments["session_id"],
                interface=arguments.get("interface", "wlan0"),
            )

        elif name == "stop_capture":
            result = await tools.tool_stop_capture(
                session_manager=session_manager,
                session_id=arguments["session_id"],
            )

        elif name == "get_flows":
            # Look up the session to get the flows_path
            try:
                session = session_manager.get(arguments["session_id"])
                flows_path = str(session.flows_path)
            except KeyError:
                return [TextContent(
                    type="text",
                    text=json.dumps({"error": f"Session not found: {arguments['session_id']}"}),
                )]
            result = await tools.tool_get_flows(
                flows_path=flows_path,
                host_filter=arguments.get("host_filter"),
                path_filter=arguments.get("path_filter"),
                protocol_filter=arguments.get("protocol_filter"),
                last_n=arguments.get("last_n", 20),
            )

        elif name == "get_findings":
            # Look up the session to get the flows_path
            try:
                session = session_manager.get(arguments["session_id"])
                flows_path = str(session.flows_path)
            except KeyError:
                return [TextContent(
                    type="text",
                    text=json.dumps({"error": f"Session not found: {arguments['session_id']}"}),
                )]
            result = await tools.tool_get_findings(flows_path=flows_path)

        elif name == "capture_status":
            result = await tools.tool_capture_status(
                session_manager=session_manager,
                session_id=arguments["session_id"],
            )

        else:
            result = {"error": f"Unknown tool: {name}"}

    except Exception as exc:
        logger.error("tool=%s error=%s", name, exc)
        result = {"error": str(exc), "tool": name}

    return [TextContent(type="text", text=json.dumps(result, indent=2))]


async def main():
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
