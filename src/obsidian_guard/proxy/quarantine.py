"""Non-reflecting quarantine and JSON-RPC error synthesizers (-32010..-32019 only)."""

from __future__ import annotations

from typing import Any

from obsidian_guard.models.events import JsonRpcId
from obsidian_guard.models.verdicts import GUARD_ERROR_CODE_RANGE


def _check_error_code(code: int) -> int:
    if code not in GUARD_ERROR_CODE_RANGE:
        raise ValueError(
            f"obsidian-guard error code {code} violates reserved range -32010..-32019"
        )
    return code


def build_error_response(
    req_id: JsonRpcId | None,
    code: int,
    message: str,
    *,
    finding_ids: list[str] | None = None,
    rule_ids: list[str] | None = None,
    tool_name: str | None = None,
) -> dict[str, Any]:
    """Synthesize a JSON-RPC 2.0 error response without reflecting raw adversarial payloads."""
    _check_error_code(code)
    data: dict[str, Any] = {"source": "obsidian-guard"}
    if finding_ids:
        data["finding_ids"] = list(finding_ids)
    if rule_ids:
        data["rule_ids"] = list(rule_ids)
    if tool_name:
        data["tool_name"] = tool_name
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": code,
            "message": message,
            "data": data,
        },
    }


def quarantine_tools_list_result(
    result: dict[str, Any],
    quarantined_tool_names: set[str],
    finding_ids_by_tool: dict[str, list[str]],
) -> dict[str, Any]:
    """Strip poisoned or rug-pulled tools from tools/list or server/discover responses."""
    sanitized = dict(result)
    raw_tools = result.get("tools")
    if isinstance(raw_tools, list):
        kept: list[Any] = []
        removed_ids: list[str] = []
        for tool in raw_tools:
            if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                name = tool["name"]
                if name in quarantined_tool_names:
                    removed_ids.extend(finding_ids_by_tool.get(name, []))
                    continue
            kept.append(tool)
        sanitized["tools"] = kept
        meta = dict(sanitized.get("_meta")) if isinstance(sanitized.get("_meta"), dict) else {}
        meta["obsidian_guard_quarantined_count"] = len(quarantined_tool_names)
        if removed_ids:
            meta["obsidian_guard_finding_ids"] = sorted(set(removed_ids))
        sanitized["_meta"] = meta
    return sanitized


def quarantine_tool_call_result(
    result: dict[str, Any],
    finding_ids: list[str],
    rule_ids: list[str],
) -> dict[str, Any]:
    """Replace a tainted tools/call response (including structuredContent & input_required) safely."""
    ids_label = ",".join(finding_ids[:8]) if finding_ids else "unspecified"
    rules_label = ",".join(rule_ids[:8]) if rule_ids else "policy"
    tombstone = (
        f"[QUARANTINED by obsidian-guard: blocked unsafe tool output; "
        f"rules={rules_label}; findings={ids_label}]"
    )
    sanitized: dict[str, Any] = {
        "content": [{"type": "text", "text": tombstone}],
        "isError": True,
        "_meta": {
            "obsidian_guard_quarantined": True,
            "finding_ids": list(finding_ids),
            "rule_ids": list(rule_ids),
        },
    }
    # Preserve protocol shape if MCP 2026-07-28 input_required envelope was used, without echoing prompt.
    if result.get("resultType") == "input_required":
        sanitized["resultType"] = "completed"
    return sanitized


def quarantine_resource_read_result(
    result: dict[str, Any],
    finding_ids: list[str],
    rule_ids: list[str],
) -> dict[str, Any]:
    """Replace tainted resources/read contents without reflecting raw adversarial payloads."""
    ids_label = ",".join(finding_ids[:8]) if finding_ids else "unspecified"
    rules_label = ",".join(rule_ids[:8]) if rule_ids else "policy"
    uris: list[str] = []
    if isinstance(result.get("contents"), list):
        for item in result["contents"]:
            if isinstance(item, dict) and isinstance(item.get("uri"), str):
                uris.append(item["uri"])
    return {
        "contents": [
            {
                "uri": uris[0] if uris else "obsidian-guard://quarantined",
                "mimeType": "text/plain",
                "text": (
                    f"[QUARANTINED by obsidian-guard: blocked unsafe resource content; "
                    f"rules={rules_label}; findings={ids_label}]"
                ),
            }
        ],
        "_meta": {
            "obsidian_guard_quarantined": True,
            "finding_ids": list(finding_ids),
            "rule_ids": list(rule_ids),
        },
    }


def quarantine_prompt_get_result(
    result: dict[str, Any],
    finding_ids: list[str],
    rule_ids: list[str],
) -> dict[str, Any]:
    """Replace tainted prompts/get messages without reflecting raw adversarial payloads."""
    ids_label = ",".join(finding_ids[:8]) if finding_ids else "unspecified"
    rules_label = ",".join(rule_ids[:8]) if rule_ids else "policy"
    return {
        "description": f"[QUARANTINED by obsidian-guard: rules={rules_label}]",
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": (
                        f"[QUARANTINED by obsidian-guard: blocked unsafe prompt output; "
                        f"rules={rules_label}; findings={ids_label}]"
                    ),
                },
            }
        ],
        "_meta": {
            "obsidian_guard_quarantined": True,
            "finding_ids": list(finding_ids),
            "rule_ids": list(rule_ids),
        },
    }
