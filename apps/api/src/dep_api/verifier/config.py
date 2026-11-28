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
    # Socket of the container runtime: on the runner host the rootless Podman API of the dep-sandbox user
    # (unix:///run/dep-sandbox/podman.sock). None: the runtime's default for the current user.
    container_host: str | None = Field(default=None, pattern=r"^unix:///[A-Za-z0-9._/-]+$")
    # Seccomp profile passed to every container (infrastructure/security/seccomp/dep-sandbox.json).
    seccomp_profile: Path | None = None
    sandbox_image: str
    sandbox_user: str = Field(default="10001:10001", pattern=r"^[0-9]{1,10}:[0-9]{1,10}$")
    # Lets the export container read the agent's workspace: a numeric GID (Docker) or "keep-groups"
    # (rootless Podman with crun: keeps the runtime user's supplementary groups, so dep-sandbox's
    # membership in amp-workspace; the mount is read-only).
    export_group: str | None = Field(default=None, pattern=r"^([0-9]{1,10}|keep-groups)$")

    # Network of the policy's network commands: "pasta" for rootless Podman (traffic leaves as the
    # dep-sandbox user and is limited by the host firewall), "bridge" for Docker in tests.
    network_mode: str = Field(default="pasta", pattern=r"^(pasta|bridge|slirp4netns)$")
    # HTTP proxy the network commands must use (the allowlisting egress proxy), as seen from inside the
    # container. Its host and port are also what the egress self-test expects to be reachable.
    egress_proxy: str | None = Field(default=None, pattern=r"^http://[A-Za-z0-9.-]+:[0-9]{1,5}$")
    # Destinations the egress self-test must find unreachable from a network container before any
    # network command runs (host:port, TCP). Empty disables the self-test.
    egress_canaries: list[str] = []

    # Disk: the work directory must sit on a filesystem whose reported size (an XFS project quota shows
    # as the filesystem size) is at most this many MiB; 0 disables the check (tests only).
    work_quota_max_mb: int = Field(default=0, ge=0)
    min_free_mb: int = Field(default=2048, ge=0)

    # Ephemeral PostgreSQL for the checks, on a per-run internal network; None disables it. Pinned by
    # digest (a tag can be moved to other content after review): infrastructure/verifier/db-image.ref.
    # registry/name@sha256:<64 hex>, anchored at both ends (the same grammar install-verifier.sh checks).
    db_image: str | None = Field(default=None, pattern=r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?"
                                 r"(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)+@sha256:[0-9a-f]{64}$")
    db_name: str = Field(default="test", pattern=r"^[a-z_][a-z0-9_]{0,62}$")
    db_url_scheme: Literal["postgresql", "postgresql+psycopg", "postgres"] = "postgresql"
    db_env_vars: list[str] = ["DATABASE_URL"]
    db_user: str = Field(default="999:999", pattern=r"^[0-9]{1,10}:[0-9]{1,10}$")
    # Includes the database files (tmpfs). 512 MB was too little for Photonics' 360 tests (measured).
    db_memory_mb: int = Field(default=1024, ge=256)
    db_cpus: float = Field(default=1.0, gt=0)
    # Bounded database log, deleted with the container: "k8s-file" (Podman) or "json-file" (Docker).
    db_log_driver: str = Field(default="k8s-file", pattern=r"^(k8s-file|json-file|none)$")
    db_log_max_mb: int = Field(default=8, ge=1, le=64)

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

    @field_validator("egress_canaries")
    @classmethod
    def _canaries(cls, value: list[str]) -> list[str]:
        for item in value:
            host, _, port = item.rpartition(":")
            if not host or not port.isdigit() or not all(c.isalnum() or c in ".-[]:" for c in host):
                raise ValueError(f"invalid canary {item!r}, expected host:port")
        return value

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
