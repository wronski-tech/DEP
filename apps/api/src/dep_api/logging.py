"""Structured JSON logging. Callers pass context through `extra={"ctx": {...}}`; never log secrets."""

import json
import logging
import re
import sys
from datetime import UTC, datetime

_SECRET_PATTERNS = re.compile(r"(sgamp_[A-Za-z0-9_-]+|gh[pousr]_[A-Za-z0-9]+|Bearer\s+\S+)")


def redact(text: str) -> str:
    return _SECRET_PATTERNS.sub("[REDACTED]", text)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": redact(record.getMessage()),
        }
        ctx = getattr(record, "ctx", None)
        if isinstance(ctx, dict):
            entry.update(ctx)
        if record.exc_info:
            entry["exc"] = redact(self.formatException(record.exc_info))
        return json.dumps(entry, default=str)


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
    # httpx logs full request URLs at INFO; keep it quiet.
    logging.getLogger("httpx").setLevel(logging.WARNING)
