"""
真实日志独立评测。

数据来源：`honeypot-lab/cowrie/logs/cowrie.json`（2026-12-14 捕获，入库到会话 2）
标签：`app/eval/data/real_labels.json`（人工语义标注）

与合成基准的关系：
  · 合成基准由规则关键词拼装 → 高分有自证成分
  · 真实日志里的命令是新写的措辞 → 检验泛化能力
"""
from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..agents.base import AgentContext
from ..agents.critic import CriticAgent
from ..agents.observer import ObserverAgent
from ..agents.profiler import ProfilerAgent
from ..collectors.parse import infer_stage, severity_for
from ..db import SessionLocal
from ..llm.client import FakeLLM
from ..models import EventRecord
from .metrics import accuracy, confusion, per_class

DEFAULT_LABELS = Path(__file__).resolve().parent / "data" / "real_labels.json"


def load_labels(path: Path = DEFAULT_LABELS) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _events_of(db: Session, session_id: int, keys: set[str]) -> list[EventRecord]:
    rows = db.scalars(
        select(EventRecord)
        .where(EventRecord.session_id == session_id)
        .order_by(EventRecord.ts.asc(), EventRecord.id.asc())
    )
    return [e for e in rows if e.session_key in keys]


async def _run_agents(events, session_id: int) -> tuple[dict, dict, dict]:
    ctx = AgentContext(session_id=session_id, events=events, llm=FakeLLM(), db=None)
    obs = await ObserverAgent().run(ctx)
    prof = await ProfilerAgent().run(ctx, observation=obs)
    ver = await CriticAgent().run(ctx, observation=obs, profile=prof)
    return obs, prof, ver


def evaluate_real(session_id: int = 2, labels_path: Path | None = None,
                  db: Session | None = None) -> dict:
    labels = load_labels(labels_path or DEFAULT_LABELS)
    from types import SimpleNamespace

    def to_ns(e: EventRecord) -> SimpleNamespace:
        return SimpleNamespace(
            id=e.id, event_type=e.event_type, stage=e.stage, severity=e.severity,
            command=e.command, username=e.username, ts=e.ts,
            session_key=e.session_key, src_ip=e.src_ip, raw=e.raw,
        )

    own_db = db is None
    if own_db:
        db = SessionLocal()
    try:
        keys = {s["session_key"] for s in labels["sessions"]}
        all_events = _events_of(db, session_id, keys)
    finally:
        if own_db:
            db.close()

    cmd_pairs: list[tuple[str, str]] = []
    errors: list[dict] = []
    type_pairs, intent_pairs = [], []
    per_session: list[dict] = []

    for s in labels["sessions"]:
        key = s["session_key"]
        sess_events = [to_ns(e) for e in all_events if e.session_key == key]
        cmd_events = [e for e in sess_events if e.event_type == "command"]

        # 命令级：按顺序对标签
        for ev, label in zip(cmd_events, s["commands"]):
            pred = infer_stage(ev.command)
            cmd_pairs.append((label["stage"], pred))
            if pred != label["stage"]:
                errors.append({
                    "session": key, "cmd": ev.command,
                    "gold": label["stage"], "pred": pred,
                })

        obs, prof, ver = asyncio.run(_run_agents(sess_events, session_id))
        type_pairs.append((s["attacker_type"], prof["attacker_type"]))
        intent_pairs.append((s["intent"], prof["intent"]))
        per_session.append({
            "session_key": key,
            "attacker_type": {"gold": s["attacker_type"], "pred": prof["attacker_type"]},
            "intent": {"gold": s["intent"], "pred": prof["intent"]},
            "skill": prof["skill_level"],
            "stage_path": obs["stage_path"],
            "critic": ver["verdict"],
        })

    return {
        "source": labels.get("source", ""),
        "sessions": len(labels["sessions"]),
        "commands": len(cmd_pairs),
        "command_stage": {
            "accuracy": round(accuracy(cmd_pairs), 3),
            "per_class": per_class(cmd_pairs),
            "confusion": confusion(cmd_pairs),
            "errors": errors,
        },
        "attacker_type": {
            "accuracy": round(accuracy(type_pairs), 3),
            "pairs": type_pairs,
        },
        "intent": {
            "accuracy": round(accuracy(intent_pairs), 3),
            "pairs": intent_pairs,
        },
        "per_session": per_session,
    }


def print_summary(r: dict) -> None:
    print("=" * 60)
    print(f"真实日志独立评测：{r['sessions']} 个会话，{r['commands']} 条命令")
    print(f"来源：{r['source']}")
    print("-" * 60)
    cs = r["command_stage"]
    print(f"命令→阶段 准确率      {cs['accuracy']:.1%}")
    print(f"攻击者类型 准确率     {r['attacker_type']['accuracy']:.1%}")
    print(f"意图 准确率          {r['intent']['accuracy']:.1%}")
    print("-" * 60)
    print("逐会话：")
    for s in r["per_session"]:
        print(f"  {s['session_key']}  type={s['attacker_type']['pred']}"
              f"（gold={s['attacker_type']['gold']}）  intent={s['intent']['pred']}"
              f"（gold={s['intent']['gold']}）  critic={s['critic']}")
    if cs["errors"]:
        print("-" * 60)
        print("分类错误：")
        for e in cs["errors"]:
            print(f"  [{e['gold']} → {e['pred']}] {e['cmd']}")
    print("=" * 60)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--session-id", type=int, default=2)
    ap.add_argument("--labels", default=str(DEFAULT_LABELS))
    ap.add_argument("--out", default="/data/eval_real.json")
    args = ap.parse_args()

    report = evaluate_real(args.session_id, Path(args.labels))
    print_summary(report)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    print("report ->", args.out)


if __name__ == "__main__":
    main()

