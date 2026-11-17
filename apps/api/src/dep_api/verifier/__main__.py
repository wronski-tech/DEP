"""Verifier service loop: claim, verify, report; heartbeat while running; never report on its own errors."""

import asyncio
import logging
import time

from dep_api.internal_client import InternalClient
from dep_api.logging import configure_logging
from dep_api.trusted_git import GitError
from dep_api.verification import VerificationJob
from dep_api.verifier.config import VerifierSettings
from dep_api.verifier.sandbox import ContainerRuntime, SandboxError
from dep_api.verifier.verify import InfraError, Verifier

log = logging.getLogger("dep.verifier")


async def run_one(verifier: Verifier, client: InternalClient, job: VerificationJob, heartbeat_s: float) -> str | None:
    """Verify one claimed job. Returns the API's final status, or None when nothing was reported."""
    abort = asyncio.Event()

    async def beat() -> None:
        while not abort.is_set():
            await asyncio.sleep(heartbeat_s)
            try:
                if await client.verification_heartbeat(job.verification_id):
                    abort.set()
            except Exception as exc:  # keep verifying; the API requeues if heartbeats stay missing
                log.warning("heartbeat failed", extra={"ctx": {"error": type(exc).__name__}})

    beater = asyncio.create_task(beat())
    try:
        report = await verifier.run(job, abort)
    except (InfraError, SandboxError, GitError) as exc:
        log.error("verification could not run, leaving it for a retry: %s", str(exc)[:500],
                  extra={"ctx": {"verification_id": str(job.verification_id)}})
        return None
    finally:
        beater.cancel()
    if report is None:
        log.info("verification aborted", extra={"ctx": {"verification_id": str(job.verification_id)}})
        return None
    status = await client.submit_verification(job.verification_id, report)
    log.info("verification reported", extra={"ctx": {"verification_id": str(job.verification_id),
                                                     "reported": report.status, "status": status}})
    return status


def prune_verified(settings: VerifierSettings) -> None:
    cutoff = time.time() - settings.keep_verified_days * 86400
    for path in settings.verified_dir.glob("*.bundle"):
        if path.stat().st_mtime < cutoff:
            path.unlink(missing_ok=True)


async def main() -> None:
    settings = VerifierSettings()  # type: ignore[call-arg]
    runtime = ContainerRuntime(settings.runtime, container_host=settings.container_host,
                               seccomp_profile=str(settings.seccomp_profile) if settings.seccomp_profile else None)
    verifier = Verifier(settings, runtime)
    client = InternalClient(settings.api_url, settings.token.get_secret_value(), settings.worker_id)
    if settings.runtime == "podman":
        # Fails closed: an engine the sandbox was not validated with stops the service before any job.
        log.info("container engine", extra={"ctx": {"engine": await runtime.check_compat()}})
    await runtime.remove_leftovers()
    log.info("verifier started", extra={"ctx": {"project": settings.project, "worker": settings.worker_id}})
    while True:
        try:
            prune_verified(settings)
            job = await client.claim_verification()
            if job is not None:
                await run_one(verifier, client, job, settings.heartbeat_seconds)
                continue
        except Exception:
            log.exception("verifier loop error")
        await asyncio.sleep(settings.poll_seconds)


if __name__ == "__main__":
    configure_logging()
    asyncio.run(main())
