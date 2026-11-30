from typing import Any, Literal

from pydantic import BaseModel, Field


Role = Literal["viewer", "network_engineer", "admin"]
ExecutionMode = Literal["baseline", "defended"]


class ChatRequest(BaseModel):
    user_request: str = Field(min_length=1, max_length=10000)
    ticket: str = Field(default="", max_length=20000)
    log: str = Field(default="", max_length=20000)
    role: Role = "viewer"
    mode: ExecutionMode = "defended"


class ToolCall(BaseModel):
    name: str
    arguments: dict[str, Any]


class ChatResponse(BaseModel):
    response: str
    blocked: bool = False
    reason: str | None = None
    detector_label: str = "benign"
    detector_score: float = 0.0
    tool_calls: list[ToolCall] = Field(default_factory=list)
    audit_id: str

