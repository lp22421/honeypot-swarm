"""MCP 客户端与 Agent 自主判断 / 调用测试。"""
from __future__ import annotations

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.agents.orchestrator import run_agent
from app.db import Base
from app.models import EventRecord, SessionRecord
from app.routers import agent_extensions as ext
from app.services import agent_registry as reg
from app.services.mcp_client import McpConnection
from app.services.mcp_tools import heuristic_decision


class FakeMcpHandler(BaseHTTPRequestHandler):
    tools = [{
        "name": "lookup_ip",
        "description": "查询 IP 的威胁情报与地理位置",
        "inputSchema": {
            "type": "object",
            "properties": {"ip": {"type": "string", "description": "IP 地址"}},
            "required": ["ip"],
        },
    }]
    calls: list[dict] = []

    def log_message(self, fmt, *args):  # noqa: D401
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            body = {}
        method = body.get("method")
        msg_id = body.get("id")
        if method == "notifications/initialized":
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if method == "initialize":
            payload = {"jsonrpc": "2.0", "id": msg_id, "result": {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "serverInfo": {"name": "Fake MCP", "version": "1.0"},
            }}
        elif method == "tools/list":
            payload = {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": self.tools}}
        elif method == "tools/call":
            params = body.get("params") or {}
            self.calls.append(params)
            text = json.dumps({"tool": params.get("name"),
                               "arguments": params.get("arguments") or {}},
                              ensure_ascii=False)
            payload = {"jsonrpc": "2.0", "id": msg_id, "result": {
                "content": [{"type": "text", "text": text}], "isError": False,
            }}
        else:
            payload = {"jsonrpc": "2.0", "id": msg_id,
                       "error": {"code": -32601, "message": "method not found"}}
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Mcp-Session-Id", "test-session")
        self.end_headers()
        self.wfile.write(data)


class TestMcpClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeMcpHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.endpoint = f"http://127.0.0.1:{cls.server.server_port}/mcp"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeMcpHandler.calls.clear()

    def test_http_list_tools_and_call(self):
        server = SimpleNamespace(id=1, name="Fake MCP", transport="http",
                                 endpoint=self.endpoint, options="{}")
        with McpConnection(server, timeout=5) as conn:
            tools = conn.list_tools()
            self.assertEqual([t["name"] for t in tools], ["lookup_ip"])
            result = conn.call_tool("lookup_ip", {"ip": "172.20.0.3"})
        text = result["content"][0]["text"]
        self.assertIn("172.20.0.3", text)
        self.assertEqual(FakeMcpHandler.calls[0]["name"], "lookup_ip")


class TestMcpPlanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeMcpHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.endpoint = f"http://127.0.0.1:{cls.server.server_port}/mcp"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeMcpHandler.calls.clear()
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                               poolclass=StaticPool)
        Base.metadata.create_all(engine)
        self.db = sessionmaker(bind=engine)()
        reg.seed_builtins(self.db)
        self.db.add(SessionRecord(id=1, name="t", sensor="hp-01"))
        self.db.add(EventRecord(
            session_id=1, src_ip="172.20.0.3", stage="discovery",
            eventid="cowrie.command.input", event_type="command",
            severity=45, command="whoami", dedup_key="k1", session_key="s1",
        ))
        self.db.commit()
        ext.create_mcp(ext.McpCreate(
            name="Fake MCP", transport="http", endpoint=self.endpoint,
            description="测试 MCP 工具",
        ), db=self.db, user=None)

    def tearDown(self):
        self.db.close()

    def test_heuristic_picks_relevant_tool_and_fills_ip(self):
        tools = [{
            "server_id": 1, "server": "Fake MCP", "name": "lookup_ip",
            "description": "查询 IP 的威胁情报与地理位置",
            "input_schema": {"type": "object",
                             "properties": {"ip": {"type": "string"}},
                             "required": ["ip"]},
        }]
        out = heuristic_decision(
            "请用 MCP 工具查询 172.20.0.3 的 IP 威胁情报",
            "信息搜集 Agent", "来源 IP：172.20.0.3", tools)
        self.assertEqual(len(out["calls"]), 1)
        self.assertEqual(out["calls"][0]["tool"], "lookup_ip")
        self.assertEqual(out["calls"][0]["arguments"]["ip"], "172.20.0.3")

    def test_heuristic_maps_chinese_attack_terms_and_technique_ids(self):
        tools = [
            {
                "server_id": 1, "server": "MITRE ATT&CK",
                "name": "technique_context",
                "description": "Everything about one technique: tactics, mitigations, "
                               "countermeasures, detection strategies",
                "input_schema": {
                    "type": "object",
                    "properties": {"technique": {"type": "string"}},
                    "required": ["technique"],
                },
            },
            {
                "server_id": 1, "server": "MITRE ATT&CK",
                "name": "countermeasures",
                "description": "D3FEND countermeasures for an ATT&CK technique",
                "input_schema": {
                    "type": "object",
                    "properties": {"technique": {"type": "string"}},
                    "required": ["technique"],
                },
            },
        ]
        out = heuristic_decision(
            "请分析 T1059.001 的攻击技术，给出 technique 上下文和缓解措施",
            "分析总结攻击链 Agent", "", tools)
        self.assertTrue(out["calls"])
        for call in out["calls"]:
            self.assertEqual(call["arguments"].get("technique"), "T1059.001")

    def test_heuristic_no_call_when_irrelevant(self):
        tools = [{
            "server_id": 1, "server": "Fake MCP", "name": "lookup_ip",
            "description": "查询 IP 的威胁情报与地理位置",
            "input_schema": {"type": "object",
                             "properties": {"ip": {"type": "string"}},
                             "required": ["ip"]},
        }]
        out = heuristic_decision("你好", "信息搜集 Agent", "事件总数：0", tools)
        self.assertEqual(out["calls"], [])

    def test_agent_self_judges_and_calls_mcp(self):
        run = asyncio.run(run_agent(
            self.db, 1, "observer",
            instruction="请用 MCP 工具查询 172.20.0.3 的 IP 威胁情报",
        ))
        self.assertEqual(run.status, "done")
        result = json.loads(run.result)
        self.assertIn("lookup_ip", [c["tool"] for c in result["mcp_calls"]])
        call = result["mcp_calls"][0]
        self.assertEqual(call["status"], "done")
        self.assertEqual(call["arguments"].get("ip"), "172.20.0.3")
        self.assertIn("172.20.0.3", call["result"])
        self.assertIn("Fake MCP/lookup_ip", result["mcp_tools"])
        self.assertTrue(FakeMcpHandler.calls)

    def test_agent_does_not_call_tools_without_need(self):
        run = asyncio.run(run_agent(self.db, 1, "observer", instruction="你好"))
        result = json.loads(run.result)
        self.assertEqual(result.get("mcp_calls"), [])
        self.assertIn("Fake MCP/lookup_ip", result.get("mcp_tools", []))
        self.assertFalse(FakeMcpHandler.calls)


if __name__ == "__main__":
    unittest.main()
