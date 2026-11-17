"""Project test and path policy shared by the API, the verifier and the publisher.

The policy hash binds a verification to the exact checks and protected paths it was run against. The
API computes it from the project row when the verifier claims a run, the verifier and publisher recompute
it from what they were sent, and the API compares it with the project's current policy before it accepts
a result or hands out a publication.
"""

import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass

# Bump when the meaning of the policy changes (for example how patterns match or how commands run).
POLICY_VERSION = 1

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
BRANCH_RE = re.compile(r"^dep/task-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$")


@dataclass(frozen=True)
class ProjectPolicy:
    test_commands: tuple[str, ...]
    network_test_commands: tuple[str, ...]
    protected_paths: tuple[str, ...]
    version: int = POLICY_VERSION

    def as_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "test_commands": list(self.test_commands),
            "network_test_commands": list(self.network_test_commands),
            "protected_paths": list(self.protected_paths),
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "ProjectPolicy":
        def strings(key: str) -> tuple[str, ...]:
            value = data.get(key)
            if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
                raise ValueError(f"policy field {key} must be a list of non-empty strings")
            return tuple(value)

        version = data.get("version")
        if version != POLICY_VERSION:
            raise ValueError(f"unsupported policy version {version!r}")
        policy = cls(strings("test_commands"), strings("network_test_commands"), strings("protected_paths"))
        policy.validate()
        return policy

    def validate(self) -> None:
        if not self.test_commands:
            raise ValueError("the project has no test commands; nothing can be verified")
        if len(set(self.test_commands)) != len(self.test_commands):
            raise ValueError("test commands must be unique")
        if not set(self.network_test_commands) <= set(self.test_commands):
            raise ValueError("network test commands must be a subset of the test commands")

    @property
    def hash(self) -> str:
        canonical = json.dumps(self.as_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode()).hexdigest()


def check_id(position: int, command: str) -> str:
    """Stable identifier of a check: its position and a short hash of the exact command."""
    return f"{position + 1:02d}-{hashlib.sha256(command.encode()).hexdigest()[:12]}"


def protected_matches(paths: list[str], patterns: list[str] | tuple[str, ...]) -> list[str]:
    """Paths that match a protected pattern: "dir/" covers the directory, anything else is a glob
    on the full path (fnmatch, so "*" also crosses "/", which errs on the protective side)."""
    hits = []
    for path in paths:
        for pattern in patterns:
            if path.startswith(pattern) if pattern.endswith("/") else fnmatch.fnmatchcase(path, pattern):
                hits.append(path)
                break
    return sorted(set(hits))
