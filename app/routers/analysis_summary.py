"""全流量 Agent 分析结果汇总接口。"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from ..db import get_db
from ..services import analysis_summary as svc

router = APIRouter(tags=["analysis"])


@router.get("/analysis-summary", summary="全流量 Agent 分析结果汇总")
def get_analysis_summary(
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    return {"records": svc.traffic_analysis_records(db, limit=limit)}
