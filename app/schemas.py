"""Pydantic 出入参模型。"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


# --------------------------- 通用 ---------------------------
class HealthOut(BaseModel):
    status: str = "ok"
    app: str
    version: str
    database: str
    server_time: datetime
    uptime_seconds: float
    request_id: str = ""


class ErrorDetail(BaseModel):
    code: str
    message: str
    detail: Any = None


class ErrorOut(BaseModel):
    error: ErrorDetail
    request_id: str = ""


# --------------------------- 会话 ---------------------------
class SessionCreate(BaseModel):
    name: str = Field(default="诱捕会话", max_length=128)
    sensor: str = Field(default="hp-01", max_length=64)


class SessionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    sensor: str
    status: str
    created_at: datetime
    updated_at: datetime


class AgentStatusOut(BaseModel):
    agent: str
    status: str
    progress: int
    summary: str


class SessionStatsOut(BaseModel):
    events: int = 0
    commands: int = 0
    logins: int = 0
    max_severity: int = 0
    stages: dict[str, int] = {}


# --------------------------- 事件 ---------------------------
class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    session_id: int
    source: str
    sensor: str
    session_key: str
    eventid: str
    event_type: str
    stage: str
    severity: int
    src_ip: str
    username: str
    command: str
    ts: datetime


class EventDetailOut(EventOut):
    raw: str


class IngestResult(BaseModel):
    read: int = 0
    parsed: int = 0
    inserted: int = 0
    duplicated: int = 0
    bad: int = 0
