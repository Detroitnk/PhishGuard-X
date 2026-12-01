"""Strict JSON request validation schemas and uniform API error formatting."""

from __future__ import annotations

import json
import re
from typing import Any

import jsonschema
from starlette.requests import Request
from starlette.responses import JSONResponse

from evidence import sanitize_text
from features import URL_LENGTH_LIMIT

MAX_REQUEST_BYTES = 8192
SCAN_ID_PATTERN = re.compile(r"^[a-f0-9]{16,64}$")

SCAN_REQUEST_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["url"],
    "properties": {
        "url": {
            "type": "string",
            "minLength": 1,
            "maxLength": URL_LENGTH_LIMIT,
        },
        "use_browser": {
            "type": "boolean",
        },
        "force_rescan": {
            "type": "boolean",
        },
        "idempotency_key": {
            "type": "string",
            "minLength": 1,
            "maxLength": 64,
        },
    },
}

FEEDBACK_REQUEST_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["url", "user_response", "scan_label", "scan_score"],
    "properties": {
        "url": {"type": "string", "minLength": 1, "maxLength": URL_LENGTH_LIMIT},
        "user_response": {
            "type": "string",
            "enum": [
                "legitimate",
                "suspicious",
                "unsure",
                "phishing",
                "appears_legitimate",
                "incorrect_result",
                "incomplete_scan",
                "other",
                "yes, legitimate",
                "yes",
                "no, suspicious",
                "no",
                "i'm not sure",
                "not sure",
            ],
        },
        "issue_category": {
            "type": "string",
            "enum": [
                "phishing",
                "appears_legitimate",
                "incorrect_result",
                "incomplete_scan",
                "other",
                "legitimate",
                "suspicious",
                "unsure",
            ],
        },
        "scan_id": {"type": "string", "pattern": "^[a-f0-9]{16,64}$"},
        "scan_label": {"type": "string", "minLength": 1, "maxLength": 40},
        "scan_score": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "risk_band": {"type": "string", "maxLength": 60},
        "model_version": {"type": "string", "maxLength": 120},
        "scan_mode": {"type": "string", "maxLength": 40},
        "browser_status": {"type": "string", "maxLength": 40},
        "scan_timestamp": {"type": "string", "maxLength": 64},
        "notes": {"type": "string", "maxLength": 300},
    },
}

OPERATOR_REVIEW_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["feedback_id", "decision"],
    "properties": {
        "feedback_id": {"type": "string", "minLength": 3, "maxLength": 64},
        "decision": {
            "type": "string",
            "enum": ["accepted_candidate", "rejected", "duplicate", "reviewed"],
        },
        "verified_label": {"type": ["integer", "null"], "enum": [0, 1, None]},
        "note": {"type": "string", "maxLength": 300},
    },
}

OPERATOR_VERSION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["version_id"],
    "properties": {
        "version_id": {"type": "string", "pattern": "^[A-Za-z0-9._-]{2,64}$"},
    },
}


class ApiValidationError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = sanitize_text(message, limit=300)


def api_error(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        {"error": {"code": code, "message": sanitize_text(message, limit=300)}},
        status_code=status_code,
    )


def validate_scan_id(scan_id: str) -> str:
    cleaned = (scan_id or "").strip().lower()
    if not SCAN_ID_PATTERN.fullmatch(cleaned):
        raise ApiValidationError(400, "invalid_scan_id", "Invalid scan identifier format.")
    return cleaned


async def parse_and_validate_json(request: Request, schema: dict[str, Any]) -> dict[str, Any]:
    raw_len = request.headers.get("content-length")
    if raw_len is not None:
        try:
            if int(raw_len) > MAX_REQUEST_BYTES:
                raise ApiValidationError(413, "payload_too_large", "Request body exceeds maximum size limit.")
        except ValueError:
            raise ApiValidationError(400, "invalid_content_length", "Malformed Content-Length header.")

    body = await request.body()
    if len(body) > MAX_REQUEST_BYTES:
        raise ApiValidationError(413, "payload_too_large", "Request body exceeds maximum size limit.")
    if not body:
        raise ApiValidationError(400, "empty_body", "JSON request body is required.")

    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ApiValidationError(400, "invalid_json", "Request body must be valid UTF-8 JSON.")

    if not isinstance(parsed, dict):
        raise ApiValidationError(422, "validation_error", "JSON body must be an object.")

    try:
        jsonschema.validate(instance=parsed, schema=schema)
    except jsonschema.ValidationError as exc:
        field_path = ".".join(str(part) for part in exc.path) if exc.path else "body"
        raise ApiValidationError(
            422,
            "validation_error",
            f"Validation failed at '{field_path}': {exc.message}",
        ) from exc

    return parsed
