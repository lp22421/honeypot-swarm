"""分类指标工具。"""
from __future__ import annotations


def accuracy(pairs: list[tuple[object, object]]) -> float:
    if not pairs:
        return 0.0
    return sum(1 for gold, pred in pairs if gold == pred) / len(pairs)


def confusion(pairs: list[tuple[str, str]]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for gold, pred in pairs:
        out.setdefault(gold, {})
        out[gold][pred] = out[gold].get(pred, 0) + 1
    return out


def per_class(pairs: list[tuple[str, str]]) -> dict[str, dict[str, float]]:
    """每类的 precision / recall / f1。"""
    labels = sorted({g for g, _ in pairs} | {p for _, p in pairs})
    out: dict[str, dict[str, float]] = {}
    for lab in labels:
        tp = sum(1 for g, p in pairs if g == lab and p == lab)
        fp = sum(1 for g, p in pairs if g != lab and p == lab)
        fn = sum(1 for g, p in pairs if g == lab and p != lab)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        out[lab] = {"precision": round(prec, 3), "recall": round(rec, 3),
                    "f1": round(f1, 3), "support": tp + fn}
    return out


def set_metrics(gold_sets: list[set[str]], pred_sets: list[set[str]]) -> dict[str, float]:
    """集合级（每样本一个阶段集合）的 micro P/R/F1 与完全匹配率。"""
    tp = fp = fn = 0
    exact = 0
    for gold, pred in zip(gold_sets, pred_sets):
        tp += len(gold & pred)
        fp += len(pred - gold)
        fn += len(gold - pred)
        if gold == pred:
            exact += 1
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    n = max(1, len(gold_sets))
    return {
        "precision": round(prec, 3),
        "recall": round(rec, 3),
        "f1": round(f1, 3),
        "exact_match": round(exact / n, 3),
        "samples": len(gold_sets),
    }
