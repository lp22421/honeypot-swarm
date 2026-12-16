"""MCP / Skill 配置与 Skill 注入测试。"""
from __future__ import annotations

import asyncio
import json
import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.errors import ApiError
from app.db import Base
from app.llm.client import BaseLLM, LLMResult, SkilledLLM
from app.models import EventRecord, SessionRecord
from app.routers import agent_extensions as ext
from app.services import agent_registry as reg
from app.services.mcp_tools import mcp_servers_for_agent
from app.services.skills import skill_prompt


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


class CaptureLLM(BaseLLM):
    provider = "capture"

    def __init__(self):
        self.messages = None

    async def chat(self, messages, *, model=None, **kwargs):
        self.messages = messages
        return LLMResult(text="ok", provider="capture", model=model or "m")


class TestAgentExtensions(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        reg.seed_builtins(self.db)

    def tearDown(self):
        self.db.close()

    def test_mcp_crud(self):
        out = ext.create_mcp(ext.McpCreate(
            name="文件系统 MCP", transport="http", endpoint="https://mcp.example.com/mcp",
            options={"headers": {"Authorization": "Bearer x"}}, description="读文件",
        ), db=self.db, user=None)
        self.assertEqual(out["name"], "文件系统 MCP")
        self.assertTrue(out["enabled"])
        self.assertEqual(out["options"]["headers"]["Authorization"], "Bearer x")
        self.assertEqual(len(ext.list_mcp(db=self.db)), 1)
        self.assertEqual([m.id for m in mcp_servers_for_agent(self.db, "observer")], [out["id"]])

        patched = ext.patch_mcp(out["id"], ext.McpPatch(enabled=False), db=self.db, user=None)
        self.assertFalse(patched["enabled"])
        self.assertFalse(ext.list_mcp(db=self.db)[0]["enabled"])

        self.assertTrue(ext.delete_mcp(out["id"], db=self.db, user=None)["ok"])
        self.assertEqual(ext.list_mcp(db=self.db), [])
        self.assertEqual(mcp_servers_for_agent(self.db, "observer"), [])

    def test_skill_crud_and_injection(self):
        one = ext.create_skill(ext.SkillCreate(
            name="报告格式化", description="格式化输出", content="请用表格输出结论。",
            agents=["observer"],
        ), db=self.db, user=None)
        all_agents = ext.create_skill(ext.SkillCreate(
            name="通用谨慎原则", content="证据不足时标注不确定。", agents=[],
        ), db=self.db, user=None)
        self.assertEqual(one["agents"], ["observer"])
        self.assertEqual(all_agents["agents"], ["observer", "profiler", "designer"])
        self.assertEqual(len(ext.list_skills(db=self.db)), 2)

        observer_prompt = skill_prompt(self.db, "observer")
        self.assertIn("报告格式化", observer_prompt)
        self.assertIn("通用谨慎原则", observer_prompt)
        profiler_prompt = skill_prompt(self.db, "profiler")
        self.assertNotIn("报告格式化", profiler_prompt)
        self.assertIn("通用谨慎原则", profiler_prompt)

        ext.patch_skill(all_agents["id"], ext.SkillPatch(enabled=False), db=self.db, user=None)
        self.assertNotIn("通用谨慎原则", skill_prompt(self.db, "observer"))
        ext.delete_skill(one["id"], db=self.db, user=None)
        self.assertEqual(len(ext.list_skills(db=self.db)), 1)

    def test_skill_rejects_unknown_agent(self):
        with self.assertRaises(ApiError):
            ext.create_skill(ext.SkillCreate(
                name="bad", content="x", agents=["no_such_agent"],
            ), db=self.db, user=None)

    def test_skilled_llm_injects_system_prompt(self):
        inner = CaptureLLM()
        llm = SkilledLLM(inner, "【Skill：报告格式化】\n请用表格输出。")
        asyncio.run(llm.chat([
            {"role": "system", "content": "你是分析助手"},
            {"role": "user", "content": "分析一下"},
        ]))
        msgs = inner.messages
        self.assertEqual(len(msgs), 3)
        self.assertEqual(msgs[0]["role"], "system")
        self.assertIn("强制 Skill 规范", msgs[0]["content"])
        self.assertIn("必须严格执行", msgs[0]["content"])
        self.assertIn("请用表格输出", msgs[0]["content"])
        self.assertEqual(msgs[1]["content"], "你是分析助手")
        self.assertEqual(msgs[2]["role"], "user")

    def test_import_markdown_with_frontmatter(self):
        text = (
            "---\n"
            "name: 报告格式化\n"
            "description: 统一分析报告格式\n"
            "agents: observer, profiler\n"
            "---\n"
            "\n"
            "# 规范\n"
            "请用表格输出结论，并附证据事件 id。\n"
        )
        out = ext.import_skill_markdown(
            ext.SkillImport(filename="report.md", content=text), db=self.db, user=None)
        self.assertEqual(out["name"], "报告格式化")
        self.assertEqual(out["description"], "统一分析报告格式")
        # frontmatter 中的 agents 不再作为绑定来源；关联改由新建 Agent 时勾选
        self.assertEqual(out["agents"], ["observer", "profiler", "designer"])
        self.assertIn("# 规范", out["content"])
        self.assertNotIn("name: 报告格式化", out["content"])
        self.assertNotIn("---", out["content"])

    def test_import_markdown_without_frontmatter_uses_filename(self):
        out = ext.import_skill_markdown(
            ext.SkillImport(filename="strict-rule.md", content="# 规则\n所有结论必须附证据。"),
            db=self.db, user=None)
        self.assertEqual(out["name"], "strict-rule")
        self.assertEqual(out["agents"], ["observer", "profiler", "designer"])
        self.assertEqual(out["content"], "# 规则\n所有结论必须附证据。")

    def test_import_markdown_rejects_bad_extension(self):
        with self.assertRaises(ApiError):
            ext.import_skill_markdown(
                ext.SkillImport(filename="rule.txt", content="# x\n内容"), db=self.db, user=None)

    def test_agent_creation_binds_selected_skills(self):
        from app.routers import agent_defs as ad
        skill = ext.create_skill(ext.SkillCreate(
            name="报告格式化", content="请用表格输出。"), db=self.db, user=None)
        self.assertIn("observer", skill["agents"])

        ad.create_agent(ad.AgentCreate(
            name="带 Skill 的 Agent", key="with_skill", skills=[skill["id"]],
        ), db=self.db, user=None)
        ad.create_agent(ad.AgentCreate(
            name="未选 Skill 的 Agent", key="without_skill", skills=[],
        ), db=self.db, user=None)

        latest = next(x for x in ext.list_skills(db=self.db) if x["id"] == skill["id"])
        self.assertIn("with_skill", latest["agents"])
        self.assertNotIn("without_skill", latest["agents"])
        # 绑定新 Agent 不应把原来的 Agent 集合收窄
        self.assertIn("observer", latest["agents"])
        self.assertIn("profiler", latest["agents"])

    def test_agent_creation_binds_selected_mcp(self):
        from app.routers import agent_defs as ad
        mcp = ext.create_mcp(ext.McpCreate(
            name="IP 情报 MCP", transport="http", endpoint="http://127.0.0.1:9/mcp",
        ), db=self.db, user=None)
        # 新建 MCP 默认对当前已有 Agent 生效
        self.assertEqual([m.id for m in mcp_servers_for_agent(self.db, "observer")], [mcp["id"]])

        ad.create_agent(ad.AgentCreate(
            name="MCP 绑定 Agent", key="mcp_agent", mcps=[mcp["id"]],
        ), db=self.db, user=None)
        ad.create_agent(ad.AgentCreate(
            name="未选 MCP 的 Agent", key="no_mcp_agent", mcps=[],
        ), db=self.db, user=None)
        self.assertEqual([m.id for m in mcp_servers_for_agent(self.db, "mcp_agent")], [mcp["id"]])
        self.assertEqual(mcp_servers_for_agent(self.db, "no_mcp_agent"), [])
        # 新 MCP 默认关联的老 Agent 仍保留关联
        self.assertEqual([m.id for m in mcp_servers_for_agent(self.db, "profiler")], [mcp["id"]])

    def test_agent_creation_rejects_unknown_skill(self):
        from app.routers import agent_defs as ad
        with self.assertRaises(ApiError):
            ad.create_agent(ad.AgentCreate(
                name="bad", key="bad_skill_agent", skills=[9999],
            ), db=self.db, user=None)

    def test_skill_applied_is_recorded_in_agent_run(self):
        from app.agents.orchestrator import run_agent
        self.db.add(SessionRecord(id=1, name="t", sensor="hp-01"))
        self.db.add(EventRecord(
            session_id=1, src_ip="1.2.3.4", stage="discovery",
            eventid="cowrie.command.input", event_type="command",
            severity=45, command="whoami", dedup_key="k1", session_key="s1",
        ))
        self.db.commit()
        ext.create_skill(ext.SkillCreate(
            name="报告格式化", content="请用表格输出结论。", agents=["observer"]),
            db=self.db, user=None)
        run = asyncio.run(run_agent(self.db, 1, "observer"))
        data = json.loads(run.result)
        self.assertIn("报告格式化", data["skills_applied"])


if __name__ == "__main__":
    unittest.main()
