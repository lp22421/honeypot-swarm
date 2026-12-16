"""
Cowrie 日志采集器

能力：
  1. 增量读取（记录文件字节偏移，重启不重复）
  2. 幂等去重（dedup_key 唯一）
  3. 归一化（事件类型 / 攻击阶段 / 严重度）
  4. 可循环监听（--loop），用于边打边采

用法：
    # 一次性导入
    python -m app.collectors.cowrie --file /data/cowrie.json --session-id 1

    # 从头重导（忽略已保存的偏移）
    python -m app.collectors.cowrie --file ... --from-start

    # 持续监听（每 5 秒增量读一次）
    python -m app.collectors.cowrie --file ... --loop --interval 5

    # 只看解析结果，不写库
    python -m app.collectors.cowrie --file ... --dry-run --limit 5
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import SessionLocal, init_db
from ..models import CollectorState, EventRecord, SessionRecord
from .parse import normalize, summarize

logger = logging.getLogger("collector")


# ---------------------------------------------------------------------------
# 读取
# ---------------------------------------------------------------------------
def read_new_lines(path: Path, offset: int) -> tuple[list[str], int]:
    """从 offset 开始读完整行。

    只消费到最后一个换行符为止——文件正在被写时，末行可能只有半截，
    留到下一轮再读，否则会解析出半条 JSON。
    """
    if not path.exists():
        return [], offset

    with path.open("rb") as fh:
        fh.seek(offset)
        data = fh.read()

    if not data:
        return [], offset

    cut = data.rfind(b"\n")
    if cut == -1:
        # 一行都没写完
        return [], offset

    complete = data[: cut + 1]
    consumed = len(complete)
    text = complete.decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return lines, offset + consumed


# ---------------------------------------------------------------------------
# 入库
# ---------------------------------------------------------------------------
def ingest_lines(
    db: Session,
    lines: list[str],
    *,
    session_id: int,
    source: str = "cowrie",
    dry_run: bool = False,
    limit: int | None = None,
) -> dict:
    """解析并写入事件；返回统计。"""
    parsed: list[dict] = []
    bad = 0
    for line in lines:
        item = normalize(line, source=source)
        if item is None:
            bad += 1
            continue
        item["session_id"] = session_id
        parsed.append(item)
        if limit and len(parsed) >= limit:
            break

    if not parsed:
        return {"read": len(lines), "parsed": 0, "inserted": 0, "duplicated": 0, "bad": bad}

    if dry_run:
        for p in parsed[:5]:
            print(f"  [{p['event_type']:<18}] stage={p['stage']:<18} sev={p['severity']:<3} "
                  f"{(p['command'] or p['username'] or '')[:50]}")
        return {"read": len(lines), "parsed": len(parsed), "inserted": 0,
                "duplicated": 0, "bad": bad, "dry_run": True}

    # 批量查已存在的 dedup_key，避免重复插入
    keys = [p["dedup_key"] for p in parsed]
    existing = set(
        db.scalars(select(EventRecord.dedup_key).where(EventRecord.dedup_key.in_(keys))).all()
    )
    fresh = [p for p in parsed if p["dedup_key"] not in existing]

    inserted = 0
    for p in fresh:
        db.add(EventRecord(**p))
        inserted += 1

    try:
        db.commit()
    except IntegrityError:
        # 并发导入时可能撞唯一键，回滚后逐条重试
        db.rollback()
        inserted = 0
        for p in fresh:
            try:
                db.add(EventRecord(**p))
                db.commit()
                inserted += 1
            except IntegrityError:
                db.rollback()

    return {
        "read": len(lines),
        "parsed": len(parsed),
        "inserted": inserted,
        "duplicated": len(parsed) - inserted,
        "bad": bad,
    }


# ---------------------------------------------------------------------------
# 偏移量
# ---------------------------------------------------------------------------
def get_offset(db: Session, name: str) -> int:
    row = db.get(CollectorState, name)
    return row.offset if row else 0


def set_offset(db: Session, name: str, offset: int) -> None:
    row = db.get(CollectorState, name)
    if row:
        row.offset = offset
    else:
        db.add(CollectorState(name=name, offset=offset))
    db.commit()


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def collect_once(
    path: Path,
    session_id: int,
    *,
    source: str = "cowrie",
    from_start: bool = False,
    dry_run: bool = False,
    limit: int | None = None,
) -> dict:
    with SessionLocal() as db:
        from ..services import system_settings
        system_settings.apply(db)
        if not system_settings.get("traffic_capture"):
            logger.warning("流量捕获已关闭，跳过采集")
            return {"read": 0, "parsed": 0, "inserted": 0, "duplicated": 0,
                    "bad": 0, "skipped": True}
        # 会话不存在就自动建一个（接入真实蜜罐日志时不用先手工建会话）
        if db.get(SessionRecord, session_id) is None:
            db.add(SessionRecord(id=session_id, name=f"蜜罐会话 {session_id}", sensor="cowrie"))
            db.commit()

        name = f"file:{path.resolve()}"
        offset = 0 if from_start else get_offset(db, name)

        # 日志轮转：文件被截断/替换后大小小于游标，只能从头读
        if offset and path.exists() and path.stat().st_size < offset:
            logger.warning("检测到日志轮转（%s），游标 %s -> 0", path, offset)
            offset = 0

        lines, new_offset = read_new_lines(path, offset)
        if not lines:
            return {"read": 0, "parsed": 0, "inserted": 0, "duplicated": 0, "bad": 0}

        stats = ingest_lines(db, lines, session_id=session_id, source=source,
                             dry_run=dry_run, limit=limit)

        if not dry_run:
            set_offset(db, name, new_offset)
        return stats


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    ap = argparse.ArgumentParser(description="Cowrie 日志采集器")
    ap.add_argument("--file", required=True, help="cowrie.json 路径")
    ap.add_argument("--session-id", type=int, default=1, help="归入哪个会话")
    ap.add_argument("--source", default="cowrie")
    ap.add_argument("--from-start", action="store_true", help="忽略已保存偏移，从头读")
    ap.add_argument("--loop", action="store_true", help="持续监听")
    ap.add_argument("--interval", type=float, default=5.0, help="监听间隔（秒）")
    ap.add_argument("--dry-run", action="store_true", help="只解析不写库")
    ap.add_argument("--limit", type=int, default=0, help="最多处理多少条（0=不限）")
    args = ap.parse_args()

    path = Path(args.file)
    if not path.exists():
        print(f"[!] 日志文件不存在：{path}", file=sys.stderr)
        return 1

    init_db()

    limit = args.limit or None
    total = {"read": 0, "parsed": 0, "inserted": 0, "duplicated": 0, "bad": 0}

    def run_once():
        st = collect_once(path, args.session_id, source=args.source,
                          from_start=args.from_start, dry_run=args.dry_run, limit=limit)
        for k in ("read", "parsed", "inserted", "duplicated", "bad"):
            total[k] += st.get(k, 0)
        if st.get("read"):
            logger.info("read=%(read)s parsed=%(parsed)s inserted=%(inserted)s "
                        "dup=%(duplicated)s bad=%(bad)s", st)
        return st

    if not args.loop:
        st = run_once()
        if args.dry_run and st.get("parsed"):
            logger.info("dry-run: %s 条可解析", st["parsed"])
        # 打印一次会话摘要，便于确认归一化效果
        if not args.dry_run:
            with SessionLocal() as db:
                rows = db.scalars(
                    select(EventRecord).where(EventRecord.session_id == args.session_id)
                ).all()
                if rows:
                    s = summarize([
                        {"stage": r.stage, "event_type": r.event_type,
                         "severity": r.severity, "src_ip": r.src_ip}
                        for r in rows
                    ])
                    logger.info("会话摘要：%s", s)
        return 0

    logger.info("开始监听 %s（间隔 %.1fs，Ctrl+C 退出）", path, args.interval)
    try:
        while True:
            run_once()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        logger.info("停止监听。累计：%s", total)
    return 0


if __name__ == "__main__":
    sys.exit(main())

