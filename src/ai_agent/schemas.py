from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


class HistoryMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=2000)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=1000)
    history: list[HistoryMessage] = Field(default_factory=list)


class AgentResponse(BaseModel):
    reply: str
    tools_used: list[dict[str, Any]]
    tool_results: list[dict[str, Any]] = Field(default_factory=list)
    meta: dict[str, Any]
