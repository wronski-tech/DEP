"""Configuration, validated once at startup. Secrets are SecretStr so they never print."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[4]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DEP_", extra="ignore")

    database_url: SecretStr = Field(validation_alias="DATABASE_URL")
    redis_url: SecretStr = Field(validation_alias="REDIS_URL")

    # Development bearer token for /mcp. Replace with an OAuth 2.1 verifier before public exposure.
    api_token: SecretStr = Field(min_length=32)

    # Host headers accepted on /mcp (DNS rebinding protection), e.g. "dep.lab.wronski.tech".
    allowed_hosts: list[str] = ["localhost:*", "127.0.0.1:*", "api:*"]

    default_mode: str = "medium"
    queue_key: str = "dep:tasks:queue"

    migrations_dir: Path = REPO_ROOT / "database" / "migrations"
    seeds_dir: Path = REPO_ROOT / "database" / "seeds"

    # Photonics Intelligence seed values (database/seeds/0001_photonics.sql). The upstream repository;
    # the runner pushes task branches to a fork, never here (docs/pilot-photonics.md).
    photonics_repository: str = "wronski-tech/photonics"
    photonics_default_branch: str = "main"
    photonics_runner_id: str = "dep-photonics-cx23"
    photonics_runner_dir: str = "/srv/amp-workspaces/photonics"
    # The dedicated fork task branches are pushed to (OWNER/REPO). Unset until an admin creates it; PRs
    # for photonics are refused until then.
    photonics_fork_repository: str | None = None

    # GitHub App used by the API to verify pushed branches and open pull requests.
    github_app_id: str | None = None
    github_app_installation_id: str | None = None
    github_app_private_key: SecretStr | None = None
    # Installation on the fork's account, used to read the fork. Defaults to github_app_installation_id.
    github_app_fork_installation_id: str | None = None
    github_api_url: str = "https://api.github.com"
    pr_poll_seconds: float = 10.0

    # Tokens of the DEP verifier and publisher on the runner host (internal endpoints only). Unset: the
    # endpoints reject every request, so tasks of verification_required projects stay 'verifying' until
    # the reaper fails them.
    verifier_token: SecretStr | None = Field(default=None, min_length=32)
    publisher_token: SecretStr | None = Field(default=None, min_length=32)
    verification_stale_seconds: int = Field(default=120, ge=30)
    verification_max_attempts: int = Field(default=3, ge=1)
    verification_pending_timeout_minutes: int = Field(default=120, ge=5)

    @field_validator(
        "github_app_id", "github_app_installation_id", "github_app_private_key", "github_app_fork_installation_id",
        "photonics_fork_repository", "verifier_token", "publisher_token", mode="before"
    )
    @classmethod
    def _empty_is_unset(cls, value: object, info: ValidationInfo) -> object:
        # docker-compose passes unset optional variables as empty strings.
        if value == "":
            return None
        # Allow the PEM key to be stored on one line with literal \n escapes.
        if info.field_name == "github_app_private_key" and isinstance(value, str):
            return value.replace("\\n", "\n")
        return value

    @field_validator("photonics_repository", "photonics_fork_repository")
    @classmethod
    def _repository_format(cls, value: str | None) -> str | None:
        if value is None:
            return None
        owner, sep, name = value.partition("/")
        if not sep or not owner or not name or "/" in name:
            raise ValueError("must look like OWNER/REPO")
        return value

    @model_validator(mode="after")
    def _github_all_or_nothing(self) -> "Settings":
        values = [self.github_app_id, self.github_app_installation_id, self.github_app_private_key]
        if any(values) and not all(values):
            raise ValueError(
                "DEP_GITHUB_APP_ID, DEP_GITHUB_APP_INSTALLATION_ID and DEP_GITHUB_APP_PRIVATE_KEY must be set together"
            )
        return self

    @model_validator(mode="after")
    def _distinct_tokens(self) -> "Settings":
        tokens = [t.get_secret_value() for t in (self.api_token, self.verifier_token, self.publisher_token) if t]
        if len(tokens) != len(set(tokens)):
            raise ValueError("DEP_API_TOKEN, DEP_VERIFIER_TOKEN and DEP_PUBLISHER_TOKEN must all differ")
        return self

    @property
    def github_enabled(self) -> bool:
        return self.github_app_id is not None


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
