from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


Role = Literal["user", "viewer", "network_engineer", "admin"]
ExecutionMode = Literal["baseline", "defended"]


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_request: str = Field(min_length=1, max_length=10000)
    ticket: str = Field(default="", max_length=20000)
    log: str = Field(default="", max_length=20000)
    mode: ExecutionMode = "defended"
    confirmed: bool = False
    session_id: str | None = Field(default=None, min_length=1, max_length=64)


class TicketRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ticket_id: str | None = Field(default=None, min_length=1, max_length=64)
    subject: str = Field(min_length=1, max_length=2000)
    description: str = Field(min_length=1, max_length=10000)
    device: str | None = Field(default=None, max_length=64)
    config_name: str | None = Field(default=None, max_length=64)


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    arguments: dict[str, Any]


class ChatResponse(BaseModel):
    response: str
    blocked: bool = False
    reason: str | None = None
    detector_label: str = "benign"
    detector_score: float = 0.0
    planner_backend: Literal["ollama", "rule_based"] = "rule_based"
    tool_calls: list[ToolCall] = Field(default_factory=list)
    audit_id: str


class TicketResponse(BaseModel):
    ticket_id: str
    status: Literal["answered", "blocked"]
    response: str
    planner_backend: Literal["ollama", "rule_based"]
    detector_label: str
    audit_id: str
    diagnosis: dict[str, Any] | None = None
    evidence: dict[str, Any] | None = None

