"""Boundary for a future official AgntID transport implementation."""
from typing import Literal, Protocol

from mcp.types import CallToolResult
from pydantic import BaseModel, ConfigDict, Field, JsonValue

ToolName = Literal["read_invoice", "get_vendor_contract", "stage_payment"]


class MCPClientAdapter(Protocol):
    async def call_tool(self, name: ToolName, arguments: dict[str, JsonValue], *,
                        call_id: str) -> CallToolResult:
        """Forward call_id in MCP _meta.call_id and retain it in the decision log."""
        ...


class RecordedDecision(BaseModel):
    model_config = ConfigDict(strict=True, allow_inf_nan=False)

    call_id: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    decision: Literal["ALLOW", "DENY", "CHALLENGE", "ERROR"]
    latency_ms: float | None = Field(default=None, ge=0)
