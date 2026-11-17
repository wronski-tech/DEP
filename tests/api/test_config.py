import pytest
from pydantic import ValidationError

from dep_api.config import Settings

BASE = {"DATABASE_URL": "postgresql://x", "REDIS_URL": "redis://x", "api_token": "t" * 32}


def test_empty_optional_variables_leave_github_disabled() -> None:
    # docker-compose renders `${DEP_GITHUB_APP_ID:-}` as an empty string.
    settings = Settings(**BASE, github_app_id="", github_app_installation_id="", github_app_private_key="")  # type: ignore[arg-type]
    assert settings.github_enabled is False


def test_rejects_partial_github_config_short_token_and_bad_repository() -> None:
    with pytest.raises(ValidationError, match="must be set together"):
        Settings(**BASE, github_app_id="1")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="api_token"):
        Settings(**{**BASE, "api_token": "short"})  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="OWNER/REPO"):
        Settings(**BASE, photonics_repository="photonics")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="OWNER/REPO"):
        Settings(**BASE, photonics_fork_repository="dep-bot/photonics/extra")  # type: ignore[arg-type]


def test_fork_settings_are_optional() -> None:
    settings = Settings(**BASE, photonics_fork_repository="", github_app_fork_installation_id="")  # type: ignore[arg-type]
    assert settings.photonics_fork_repository is None and settings.github_app_fork_installation_id is None
    assert Settings(**BASE, photonics_fork_repository="dep-bot/photonics").photonics_fork_repository == "dep-bot/photonics"  # type: ignore[arg-type]


def test_secrets_do_not_appear_in_repr() -> None:
    settings = Settings(**BASE)  # type: ignore[arg-type]
    assert "t" * 32 not in repr(settings)
