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


def test_verifier_db_image_must_be_pinned_by_digest() -> None:
    """N7: a tag can be moved to other content after review; only the digest pin is accepted at runtime."""
    from pathlib import Path

    from dep_api.verifier.config import VerifierSettings
    pin = (Path(__file__).resolve().parents[2] / "infrastructure/verifier/db-image.ref").read_text().strip()
    base = {"api_url": "http://127.0.0.1:1", "token": "t" * 32, "sandbox_image": "x@sha256:" + "0" * 64,
            "project": "photonics", "repository": "o/r", "upstream_url": "file:///x", "agent_workspace": "/x",
            "work_dir": "/x", "verified_dir": "/x"}
    assert VerifierSettings(**base, db_image=pin).db_image == pin  # type: ignore[arg-type]
    for bad in ("docker.io/pgvector/pgvector:pg16", pin + "x", pin.replace("@sha256:", ":"), pin[:-1],
                # A8: anchored at the start too: no option, space or empty name in front of the digest.
                "--privileged @sha256:" + "0" * 64, "@sha256:" + "0" * 64, "x y@sha256:" + "0" * 64,
                "Docker.io/x@sha256:" + "0" * 64):
        with pytest.raises(ValidationError, match="db_image"):
            VerifierSettings(**base, db_image=bad)  # type: ignore[arg-type]
