"""LLM 运行时配置测试。"""
from __future__ import annotations

import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings as env
from app.db import Base
from app.models import AppSetting
from app.services import llm_settings as s


def make_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


class TestLlmSettings(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self._saved = (env.llm_provider, env.llm_base_url, env.llm_api_key,
                       env.llm_model_fast, env.llm_model_strong)

    def tearDown(self):
        (env.llm_provider, env.llm_base_url, env.llm_api_key,
         env.llm_model_fast, env.llm_model_strong) = self._saved
        self.db.close()

    def test_defaults_from_env(self):
        cfg = s.load(self.db)
        self.assertEqual(cfg["provider"], env.llm_provider)
        self.assertEqual(set(cfg["agent_models"]), set(s.AGENTS))

    def test_save_and_load(self):
        s.save(self.db, {"provider": "openai", "base_url": "https://api.example.com/v1",
                         "api_key": "sk-test-12345678", "model_fast": "m-fast",
                         "model_strong": "m-strong"})
        cfg = s.load(self.db)
        self.assertEqual(cfg["provider"], "openai")
        self.assertEqual(cfg["base_url"], "https://api.example.com/v1")
        self.assertEqual(cfg["api_key"], "sk-test-12345678")
        self.assertEqual(cfg["model_fast"], "m-fast")

    def test_masked_key_kept(self):
        s.save(self.db, {"api_key": "sk-test-12345678"})
        cfg = s.save(self.db, {"api_key": "sk-****5678"})
        self.assertEqual(cfg["api_key"], "sk-test-12345678")

    def test_empty_key_kept(self):
        s.save(self.db, {"api_key": "sk-test-12345678"})
        cfg = s.save(self.db, {"api_key": ""})
        self.assertEqual(cfg["api_key"], "sk-test-12345678")

    def test_public_masks_key(self):
        s.save(self.db, {"api_key": "sk-test-12345678"})
        pub = s.public(s.load(self.db))
        self.assertTrue(pub["has_key"])
        self.assertNotIn("sk-test-12345678", str(pub))
        self.assertIn("****", pub["api_key_masked"])

    def test_agent_models_saved(self):
        s.save(self.db, {"agent_models": {"observer": "strong", "bogus": "x"}})
        cfg = s.load(self.db)
        self.assertEqual(cfg["agent_models"]["observer"], "strong")
        self.assertNotIn("bogus", cfg["agent_models"])
        self.assertIn("designer", cfg["agent_models"])

    def test_model_for_resolution(self):
        s.apply(s.save(self.db, {"model_fast": "F", "model_strong": "S",
                                 "agent_models": {"observer": "fast", "designer": "strong",
                                                  "profiler": "custom-x"}}))
        self.assertEqual(s.model_for("observer"), "F")
        self.assertEqual(s.model_for("designer"), "S")
        self.assertEqual(s.model_for("profiler"), "custom-x")

    def test_apply_updates_env_settings(self):
        cfg = s.save(self.db, {"provider": "openai", "base_url": "http://x/v1",
                               "api_key": "sk-zzzzzzzz", "timeout": 12, "retries": 1})
        s.apply(cfg)
        self.assertEqual(env.llm_provider, "openai")
        self.assertEqual(env.llm_base_url, "http://x/v1")
        self.assertEqual(env.llm_api_key, "sk-zzzzzzzz")
        self.assertEqual(env.llm_timeout, 12.0)
        self.assertEqual(env.llm_max_retries, 1)

    def test_row_persisted_in_table(self):
        s.save(self.db, {"provider": "openai"})
        self.assertIsNotNone(self.db.get(AppSetting, "llm"))


if __name__ == "__main__":
    unittest.main()
