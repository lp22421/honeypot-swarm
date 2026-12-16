"""评测模块测试。"""
from __future__ import annotations

import unittest

from app.eval.dataset import INTENTS, make_samples
from app.eval.metrics import accuracy, confusion, per_class, set_metrics
from app.eval.run import build_events, evaluate


class TestMetrics(unittest.TestCase):
    def test_accuracy(self):
        self.assertEqual(accuracy([(1, 1), (1, 0), (0, 0), (0, 0)]), 0.75)
        self.assertEqual(accuracy([]), 0.0)

    def test_per_class(self):
        pairs = [("a", "a"), ("a", "a"), ("a", "b"), ("b", "b")]
        m = per_class(pairs)
        self.assertEqual(m["a"]["precision"], 1.0)
        self.assertAlmostEqual(m["a"]["recall"], 2 / 3, places=2)
        self.assertEqual(m["b"]["recall"], 1.0)

    def test_confusion(self):
        c = confusion([("a", "a"), ("a", "b")])
        self.assertEqual(c["a"], {"a": 1, "b": 1})

    def test_set_metrics(self):
        r = set_metrics([{"a", "b"}, {"c"}], [{"a"}, {"c"}])
        self.assertAlmostEqual(r["precision"], 1.0)
        self.assertAlmostEqual(r["recall"], 2 / 3, places=2)
        self.assertEqual(r["exact_match"], 0.5)


class TestDataset(unittest.TestCase):
    def test_deterministic(self):
        a = make_samples(20, seed=7)
        b = make_samples(20, seed=7)
        self.assertEqual([s.id for s in a], [s.id for s in b])
        self.assertEqual([s.commands for s in a], [s.commands for s in b])

    def test_all_intents_present(self):
        samples = make_samples(50, seed=1)
        self.assertEqual({s.intent for s in samples}, set(INTENTS))

    def test_attacker_types_balanced(self):
        samples = make_samples(20, seed=1)
        self.assertEqual(sum(1 for s in samples if s.attacker_type == "scripted"), 10)
        self.assertEqual(sum(1 for s in samples if s.attacker_type == "human"), 10)

    def test_hard_samples_exist_and_flagged(self):
        samples = make_samples(20, seed=1)
        hard = [c for s in samples for c in s.commands if c[2]]
        self.assertTrue(hard)

    def test_label_stages_exclude_recon(self):
        for s in make_samples(10, seed=1):
            self.assertNotIn("recon", s.label_stages)

    def test_build_events_shape(self):
        s = make_samples(1, seed=1)[0]
        events = build_events(s)
        self.assertTrue(events)
        self.assertEqual(events[0].event_type, "session_start")
        self.assertTrue(all(hasattr(e, "stage") for e in events))


class TestEvaluate(unittest.TestCase):
    def test_small_run_has_all_sections(self):
        r = evaluate(n=6, seed=3)
        for key in ("meta", "command_stage", "session_stage", "attacker_type",
                    "intent", "skill", "critic", "evidence"):
            self.assertIn(key, r)
        self.assertEqual(r["meta"]["n"], 6)
        self.assertTrue(0 <= r["attacker_type"]["accuracy"] <= 1)
        self.assertIn("hard_accuracy", r["command_stage"])

    def test_critic_detect_rate_present(self):
        r = evaluate(n=10, seed=4)
        self.assertGreaterEqual(r["critic"]["adversarial_detect_rate"], 0.0)
        self.assertLessEqual(r["critic"]["adversarial_detect_rate"], 1.0)


if __name__ == "__main__":
    unittest.main()
