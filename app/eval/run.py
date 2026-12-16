"""
评测运行器。

用法（在容器内）：
    python -m app.eval.run --n 100 --seed 2026 --out /data/eval_report.json

指标：
  · 命令→阶段 分类准确率
  · 阶段集合 P/R/F1（每会话）
  · 攻击者类型 / 意图 / 技能 准确率与混淆矩阵
  · 校验 Agent：正常样本的误拒率、删掉登录成功后的检出率
"""
from __future__ import annotations

import argparse
import asyncio
import json
from datetime import timedelta
from types import SimpleNamespace

from ..agents.base import AgentContext
from ..agents.critic import CriticAgent
from ..agents.observer import ObserverAgent
from ..agents.profiler import ProfilerAgent
from ..collectors.parse import infer_stage, severity_for
from ..llm.client import FakeLLM
from .dataset import Sample, make_samples
from .metrics import accuracy, confusion, per_class, set_metrics


def build_events(sample: Sample, drop_success: bool = False) -> list:
    """把样本转成 Agent 消费的事件对象。"""
    evs = []
    n = 0

    def add(event_type, stage, severity, ts, command="", username="", raw=""):
        nonlocal n
        n += 1
        evs.append(SimpleNamespace(
            id=n, event_type=event_type, stage=stage, severity=severity,
            command=command, username=username, ts=ts,
            session_key=sample.id, src_ip="203.0.113.9", raw=raw,
        ))

    t = sample.start
    add("session_start", "recon", 5, t)
    add("client_fingerprint", "recon", 15, t + timedelta(seconds=1),
        raw=json.dumps({"version": sample.client}))

    for kind, user in sample.auth:
        t += timedelta(seconds=2)
        if kind == "failed":
            add("auth_failure", "brute_force", 40, t, username=user)
        elif not drop_success:
            add("auth_success", "initial_access", 85, t, username=user)

    for entry, gap in zip(sample.commands, sample.intervals or [1] * len(sample.commands)):
        cmd = entry[0]
        t += timedelta(seconds=gap)
        stage = infer_stage(cmd)
        add("command", stage, severity_for("command", stage), t, command=cmd)

    return evs


async def _run_agents(events, session_id: int) -> tuple[dict, dict, dict]:
    ctx = AgentContext(session_id=session_id, events=events, llm=FakeLLM(), db=None)
    obs = await ObserverAgent().run(ctx)
    prof = await ProfilerAgent().run(ctx, observation=obs)
    ver = await CriticAgent().run(ctx, observation=obs, profile=prof)
    return obs, prof, ver


def evaluate(n: int = 100, seed: int = 2026) -> dict:
    samples = make_samples(n, seed)

    cmd_pairs: list[tuple[str, str]] = []
    hard_pairs: list[tuple[str, str]] = []
    for s in samples:
        for cmd, label, is_hard in s.commands:
            pair = (label, infer_stage(cmd))
            (hard_pairs if is_hard else cmd_pairs).append(pair)

    type_pairs, intent_pairs, skill_pairs = [], [], []
    gold_sets, pred_sets = [], []
    verdicts = {"pass": 0, "warn": 0, "reject": 0}
    intent_errors: list[dict] = []
    critic_false_rejects: list[dict] = []
    adv_verdicts = {"pass": 0, "warn": 0, "reject": 0}
    findings_total = findings_with_evidence = 0

    for i, s in enumerate(samples):
        events = build_events(s)
        obs, prof, ver = asyncio.run(_run_agents(events, i + 1))

        gold_sets.append(s.label_stages)
        # 观测会带上 recon（握手噪声），评测口径排除它
        pred_sets.append(set(obs["stage_path"]) - {"recon"})
        type_pairs.append((s.attacker_type, prof["attacker_type"]))
        intent_pairs.append((s.intent, prof["intent"]))
        skill_pairs.append((s.skill, prof["skill_level"]))
        verdicts[ver["verdict"]] = verdicts.get(ver["verdict"], 0) + 1
        if prof["intent"] != s.intent:
            intent_errors.append({"id": s.id, "gold": s.intent, "pred": prof["intent"]})
        if ver["verdict"] == "reject":
            critic_false_rejects.append({"id": s.id, "issues": [i["code"] for i in ver["issues"]]})

        for f in obs["findings"]:
            findings_total += 1
            findings_with_evidence += 1 if f.get("evidence") else 0

        # 对抗样本：数据窃取类，删掉「登录成功」，应被校验 Agent 拒绝
        if s.intent == "data_theft":
            adv_events = build_events(s, drop_success=True)
            _, _, adv_ver = asyncio.run(_run_agents(adv_events, 1000 + i))
            adv_verdicts[adv_ver["verdict"]] = adv_verdicts.get(adv_ver["verdict"], 0) + 1

    adv_total = sum(adv_verdicts.values())

    return {
        "meta": {
            "headline": "合成基准（synthetic benchmark），非真实攻击样本",
            "n": n,
            "seed": seed,
            "command_samples": len(cmd_pairs) + len(hard_pairs),
        },
        "command_stage": {
            "accuracy": round(accuracy(cmd_pairs), 3),
            "per_class": per_class(cmd_pairs),
            "confusion": confusion(cmd_pairs),
            "hard_accuracy": round(accuracy(hard_pairs), 3),
            "hard_samples": len(hard_pairs),
            "hard_per_class": per_class(hard_pairs),
        },
        "session_stage": set_metrics(gold_sets, pred_sets),
        "attacker_type": {
            "accuracy": round(accuracy(type_pairs), 3),
            "per_class": per_class(type_pairs),
            "confusion": confusion(type_pairs),
            "support": {"scripted": sum(1 for g, _ in type_pairs if g == "scripted"),
                        "human": sum(1 for g, _ in type_pairs if g == "human")},
        },
        "intent": {
            "accuracy": round(accuracy(intent_pairs), 3),
            "per_class": per_class(intent_pairs),
        },
        "skill": {
            "accuracy": round(accuracy(skill_pairs), 3),
            "per_class": per_class(skill_pairs),
        },
        "critic": {
            "normal_verdicts": verdicts,
            "false_reject_rate": round(verdicts.get("reject", 0) / max(1, n), 3),
            "adversarial_samples": adv_total,
            "adversarial_verdicts": adv_verdicts,
            "adversarial_detect_rate": round(
                adv_verdicts.get("reject", 0) / max(1, adv_total), 3
            ),
        },
        "diagnostics": {"intent_errors": intent_errors, "critic_false_rejects": critic_false_rejects},
        "evidence": {
            "findings": findings_total,
            "with_evidence": findings_with_evidence,
            "coverage": round(findings_with_evidence / max(1, findings_total), 3),
        },
    }


def print_summary(r: dict) -> None:
    print("=" * 60)
    print(f"样本数 {r['meta']['n']}（seed={r['meta']['seed']}）  命令数 {r['meta']['command_samples']}")
    print("-" * 60)
    cs = r["command_stage"]
    print(f"命令→阶段 准确率           {cs['accuracy']:.1%}（常规表述）")
    print(f"命令→阶段 准确率（难样本）   {cs['hard_accuracy']:.1%}"
          f"（{cs['hard_samples']} 条近义表述）")
    ss = r["session_stage"]
    print(f"阶段集合 P/R/F1           {ss['precision']:.3f} / {ss['recall']:.3f} / {ss['f1']:.3f}")
    print(f"阶段集合完全匹配            {ss['exact_match']:.1%}")
    print(f"攻击者类型 准确率           {r['attacker_type']['accuracy']:.1%}")
    print(f"意图 准确率                {r['intent']['accuracy']:.1%}")
    print(f"技能 准确率                {r['skill']['accuracy']:.1%}")
    print(f"校验·正常样本误拒率          {r['critic']['false_reject_rate']:.1%}")
    print(f"校验·对抗样本检出率          {r['critic']['adversarial_detect_rate']:.1%}"
          f"（{r['critic']['adversarial_samples']} 个数据窃取样本去掉登录成功）")
    print(f"证据覆盖率                  {r['evidence']['coverage']:.1%}")
    print("-" * 60)
    print("攻击者类型混淆矩阵：", json.dumps(r["attacker_type"]["confusion"], ensure_ascii=False))
    bad_cmd = {k: v for k, v in cs["per_class"].items() if v["recall"] < 0.9}
    if bad_cmd:
        print("命令阶段召回不足 90% 的类别：", json.dumps(bad_cmd, ensure_ascii=False))
    print("=" * 60)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--out", default="/data/eval_report.json")
    args = ap.parse_args()

    report = evaluate(args.n, args.seed)
    print_summary(report)

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    print("report ->", args.out)


if __name__ == "__main__":
    main()



