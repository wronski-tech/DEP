"""Local configuration of the DEP verifier, read from DEP_VERIFIER_* variables on the runner host
(/etc/dep-verifier/verifier.env, root:dep-verifier 0640). It names the one project this verifier serves,
where the agent's workspace is, where to fetch the upstream from, and how to build sandboxes. The API
only sends task identifiers and the project's policy; both are checked against this file."""

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from dep_api.policy import REPOSITORY_RE
from dep_api.verifier.sandbox import Limits


class VerifierSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DEP_VERIFIER_", extra="ignore")

    api_url: str
    token: SecretStr = Field(min_length=32)
    worker_id: str = Field(default="dep-verifier", pattern=r"^[A-Za-z0-9._-]{1,64}$")

    project: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")
    repository: str
    default_branch: str = "main"
    # Upstream fetch URL, read-only (an SSH alias with the verifier's own read-only deploy key on the
    # runner host; a file:// URL in tests).
    upstream_url: str
    ssh_key: Path | None = None
    known_hosts: Path | None = None

    agent_workspace: Path
    work_dir: Path
    # Bundles of passed verifications for the publisher (group-readable by dep-publisher only).
    verified_dir: Path

    runtime: str = "podman"
    sandbox_image: str
    sandbox_user: str = Field(default="10001:10001", pattern=r"^[0-9]{1,10}:[0-9]{1,10}$")
    # Lets the export container read the agent's workspace: a numeric GID (Docker) or "keep-groups"
    # (rootless Podman with crun, keeps dep-verifier's membership in the amp-runner group).
    export_group: str | None = Field(default=None, pattern=r"^([0-9]{1,10}|keep-groups)$")

    # Ephemeral PostgreSQL for the checks, on a per-run internal network; None disables it.
    db_image: str | None = None
    db_name: str = Field(default="test", pattern=r"^[a-z_][a-z0-9_]{0,62}$")
    db_url_scheme: Literal["postgresql", "postgresql+psycopg", "postgres"] = "postgresql"
    db_env_vars: list[str] = ["DATABASE_URL"]
    db_user: str = Field(default="999:999", pattern=r"^[0-9]{1,10}:[0-9]{1,10}$")
    # Includes the database files (tmpfs). 512 MB was too little for Photonics' 360 tests (measured).
    db_memory_mb: int = Field(default=1024, ge=256)

    memory_mb: int = Field(default=2048, ge=256)
    cpus: float = Field(default=1.5, gt=0)
    pids: int = Field(default=512, ge=32)
    tmpfs_mb: int = Field(default=256, ge=16)
    command_timeout_s: float = Field(default=1800, gt=0)
    export_timeout_s: float = Field(default=300, gt=0)
    output_bytes: int = Field(default=65536, ge=1024, le=65536)
    max_bundle_mb: int = Field(default=2048, ge=1)

    poll_seconds: float = 10.0
    heartbeat_seconds: float = 30.0
    keep_verified_days: int = 7

    @field_validator("repository")
    @classmethod
    def _repository(cls, value: str) -> str:
        if not REPOSITORY_RE.match(value):
            raise ValueError("must look like OWNER/REPO")
        return value

    @field_validator("api_url")
    @classmethod
    def _https(cls, value: str) -> str:
        if not (value.startswith("https://") or value.startswith(("http://127.0.0.1", "http://localhost"))):
            raise ValueError("must use https (plain http only for localhost)")
        return value.rstrip("/")

    @field_validator("db_env_vars")
    @classmethod
    def _env_names(cls, value: list[str]) -> list[str]:
        for name in value:
            if not name.isidentifier() or not name.isupper():
                raise ValueError(f"invalid variable name {name!r}")
        return value

    def limits(self, timeout_s: float | None = None) -> Limits:
        return Limits(memory_mb=self.memory_mb, cpus=self.cpus, pids=self.pids, tmpfs_mb=self.tmpfs_mb,
                      timeout_s=timeout_s or self.command_timeout_s, output_bytes=self.output_bytes)
