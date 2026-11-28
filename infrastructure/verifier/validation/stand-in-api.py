"""Stand-in for DEP's internal verifier API, for the Photonics host validation (docs/phase-2.6-host-
validation.md, Stage 6). It lets the real dep-verifier.service run one complete verification on the
execution host without the Control Plane: it hands out exactly one job (verification ID, branch and commit
chosen by the caller), with the project policy taken from database/seeds/0001_photonics.sql (the policy
the real API would send), accepts heartbeats, judges the submitted report with the real API's rules
(dep_api.verification.judge_report) and stores it, bound to this job. It keeps serving (204 for further
claims) until it is stopped.

    python stand-in-api.py serve --verification-id UUID --branch B --commit SHA --report OUT.json
                                 [--token-file F] [--port 18999]
    python stand-in-api.py check-report OUT.json --verification-id UUID --commit SHA

`check-report` accepts a stored report only when it belongs to exactly this job (verification ID, commit
and policy hash) and judges it again with the API's rules: exit 0 passed; 1 judged but not passed;
3 missing, malformed or bound to another job (never a pass).

Listens on 127.0.0.1 only; under run-photonics-validation.sh it is socket-activated (systemd holds
127.0.0.1:18999 for dep-validation-api.socket for the whole run, so no other local user can take the port,
also not after this process died). Requests are authenticated before their body is read; a body needs one
plain Content-Length within a fixed limit (no chunked encoding); each connection gets 5 s per read and
20 s in total, enforced by one watchdog thread. Connections are served by at most 12 threads at once
(Phase 2.6.7, N2): idle connections of a local client no longer queue a valid request behind them, and a
connection beyond the limit gets 503 from one of at most 4 short-lived threads, which read its headers first
(Phase 2.6.9, B-F2: unread data made the kernel turn the 503 into a reset); more than that are closed. The
verifier retries 503, and heartbeats also on an unknown outcome. The token is a throwaway one written by run-photonics-validation.sh (never the
verifier's real DEP_VERIFIER_TOKEN), passed as a systemd credential named "token" ($CREDENTIALS_DIRECTORY)
or with --token-file. Requests without it get 401; another verification ID gets 404; a second result 409.
It never contacts anything itself.
"""

import argparse
import hmac
import json
import os
import re
import socket
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from dep_api.policy import ProjectPolicy
from dep_api.sd_listen import inherited_socket
from dep_api.verification import VerificationReport, judge_report

SEED = Path(__file__).resolve().parents[3] / "database/seeds/0001_photonics.sql"
ARRAY_COLUMNS = ("allowed_modes", "test_commands", "protected_paths", "agent_rules", "network_test_commands")
SHA_RE = r"[0-9a-f]{40}"
# Request limits (Phase 2.6.5, B2). Bodies: a result for the 11 Photonics checks is at most
# 11 x 2 x 64 KiB of output, x6 for worst-case JSON escaping, about 8.6 MB; everything else is tiny.
MAX_RESULT_BYTES = 16 * 1024 * 1024
MAX_OTHER_BYTES = 64 * 1024
IO_TIMEOUT_S = 5         # each read or write on a connection
REQUEST_DEADLINE_S = 20  # a whole connection, headers included (slow clients are cut off)
MAX_CONNECTIONS = 12     # handler threads at once; the unit's TasksMax=32 leaves room for main and watchdog
MAX_REJECTORS = 4        # threads that answer 503 beyond MAX_CONNECTIONS (Phase 2.6.9, B-F2)
REJECT_DEADLINE_S = 2    # how long one of them reads the request it refuses


class BoundedServer(ThreadingHTTPServer):
    """A thread per connection, at most MAX_CONNECTIONS at once. Beyond that a connection gets 503 from one of
    MAX_REJECTORS short-lived threads, which first read the request's headers (at most REJECT_DEADLINE_S):
    closing a socket with unread data makes the kernel send a reset, which discards the 503, and the client
    then sees a broken connection instead of "retry later" (Phase 2.6.9, B-F2, found with the real httpx
    client). Only when those threads are busy too is a connection closed at once. One watchdog thread shuts
    down every connection older than REQUEST_DEADLINE_S, which ends any blocked read or write (a trickling
    client cannot extend its time)."""

    daemon_threads = True
    block_on_close = False

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.rejectors = threading.BoundedSemaphore(MAX_REJECTORS)
        self.deadlines: dict[socket.socket, float] = {}
        self.deadlines_lock = threading.Lock()
        threading.Thread(target=self._watchdog, daemon=True).start()

    def _watchdog(self) -> None:
        while True:
            time.sleep(0.5)
            now = time.monotonic()
            with self.deadlines_lock:
                late = [c for c, d in self.deadlines.items() if now > d]
            for c in late:
                try:
                    c.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self.slots.acquire(blocking=False):
            if self.rejectors.acquire(blocking=False):
                threading.Thread(target=self._reject, args=(request,), daemon=True).start()
            else:
                self.shutdown_request(request)
            return
        with self.deadlines_lock:
            self.deadlines[request] = time.monotonic() + REQUEST_DEADLINE_S
        try:
            super().process_request(request, client_address)
        except Exception:
            self._release(request)
            raise

    def _reject(self, request: socket.socket) -> None:
        try:
            deadline = time.monotonic() + REJECT_DEADLINE_S
            seen = b""
            while b"\r\n\r\n" not in seen and len(seen) < MAX_OTHER_BYTES:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                request.settimeout(left)
                chunk = request.recv(4096)
                if not chunk:
                    break
                seen += chunk
            request.settimeout(REJECT_DEADLINE_S)
            request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            request.shutdown(socket.SHUT_WR)
            request.settimeout(0.5)
            while request.recv(4096):   # the body the client may still send; then the client closes
                pass
        except OSError:
            pass
        finally:
            request.close()
            self.rejectors.release()

    def _release(self, request: Any) -> None:
        with self.deadlines_lock:
            self.deadlines.pop(request, None)
        self.slots.release()

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(request)


def seed_policy(seed: str) -> ProjectPolicy:
    """The ARRAY[...] values of the seed, matched to the INSERT's array columns in order."""
    columns = re.search(r"INSERT INTO projects \((.*?)\)", seed, re.DOTALL)
    assert columns, "no INSERT INTO projects in the seed"
    names = [c.strip() for c in columns.group(1).split(",")]
    arrays = [re.findall(r"'((?:[^']|'')*)'", a) for a in re.findall(r"ARRAY\[(.*?)\]", seed, re.DOTALL)]
    if [n for n in names if n in ARRAY_COLUMNS] != list(ARRAY_COLUMNS) or len(arrays) != len(ARRAY_COLUMNS):
        raise ValueError("the seed's array columns changed; update stand-in-api.py")
    values = {name: tuple(v.replace("''", "'") for v in arr) for name, arr in zip(ARRAY_COLUMNS, arrays, strict=True)}
    policy = ProjectPolicy(values["test_commands"], values["network_test_commands"], values["protected_paths"])
    policy.validate()
    return policy


def check_report(path: Path, verification_id: str, commit_sha: str, policy: ProjectPolicy) -> tuple[int, str]:
    """(exit code, message) for a stored report: 0 passed, 1 judged and not passed, 3 not usable."""
    try:
        data = json.loads(path.read_text())
        binding, report = data["binding"], VerificationReport.model_validate(data["report"])
    except FileNotFoundError:
        return 3, f"no report at {path}"
    except (ValueError, KeyError, TypeError, ValidationError) as exc:
        return 3, f"malformed report {path}: {type(exc).__name__}"
    expected = {"verification_id": verification_id, "commit_sha": commit_sha, "policy_hash": policy.hash}
    if not isinstance(binding, dict) or {k: binding.get(k) for k in expected} != expected:
        return 3, f"the report belongs to another job: {binding!r}, expected {expected!r}"
    status, reason = judge_report(report, policy, commit_sha, policy.hash)
    if status == "passed":
        return 0, "passed (judged with the API's rules)"
    return 1, f"{status}: {reason}"


def serve(args: argparse.Namespace) -> int:
    token = args.token_file.read_text().strip()
    if len(token) < 32:
        sys.exit("the token file must hold at least 32 characters")
    policy = seed_policy(SEED.read_text())
    vid = str(uuid.UUID(args.verification_id))
    job = {"verification_id": vid, "task_id": str(uuid.uuid4()), "project_id": str(uuid.uuid4()),
           "project": "photonics", "repository": args.repository, "default_branch": "main",
           "branch": args.branch, "commit_sha": args.commit, "policy": policy.as_dict(), "policy_hash": policy.hash}
    state: dict[str, Any] = {"claimed": False, "beats": 0, "done": False}
    lock = threading.Lock()   # handler threads run concurrently: claim, heartbeat and result are atomic

    class Handler(BaseHTTPRequestHandler):
        timeout = IO_TIMEOUT_S

        def setup(self) -> None:
            super().setup()
            self._deadline = time.monotonic() + REQUEST_DEADLINE_S

        def finish(self) -> None:
            try:
                super().finish()
            except OSError:
                pass

        def read_body(self, limit: int) -> bytes | None:
            """The body by its single, plain Content-Length within `limit`, read with the deadline; None after
            an error reply (nothing beyond the headers is buffered for a refused request)."""
            if self.headers.get_all("Transfer-Encoding"):
                self.reply(400, {"detail": "Transfer-Encoding is not accepted"})
                return None
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0].strip()):
                self.reply(411, {"detail": "exactly one numeric Content-Length is required"})
                return None
            size = int(lengths[0])
            if size > limit:
                self.reply(413, {"detail": f"body larger than {limit} bytes"})
                return None
            chunks, left = [], size
            while left:
                if time.monotonic() > self._deadline:
                    return None
                chunk = self.rfile.read(min(left, 65536))
                if not chunk:
                    return None
                chunks.append(chunk)
                left -= len(chunk)
            return b"".join(chunks)

        def log_message(self, fmt: str, *a: object) -> None:
            # Also called for a connection that timed out before its request line (no command, no path).
            command, path = getattr(self, "command", None) or "-", getattr(self, "path", None) or "-"
            print(f"request: {command} {path.split('?')[0]} -> {a[1] if len(a) > 1 else fmt % a if a else fmt}",
                  flush=True)

        def reply(self, code: int, body: object = None) -> None:
            data = json.dumps(body).encode() if body is not None else b""
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            self.close_connection = True
            # Authenticate on the headers alone: an unauthenticated client never gets its body read.
            auth = self.headers.get_all("Authorization") or []
            if len(auth) != 1 or not hmac.compare_digest(auth[0].encode(), f"Bearer {token}".encode()):
                return self.reply(401, {"detail": "unauthorized"})
            path = self.path.split("?")[0]
            body = self.read_body(MAX_RESULT_BYTES if path == f"/internal/verifications/{vid}/result" else MAX_OTHER_BYTES)
            if body is None:
                return None
            with lock:
                code, reply = self.dispatch(path, body)
            return self.reply(code, reply)

        def dispatch(self, path: str, body: bytes) -> tuple[int, object]:
            """The reply to one authenticated request, decided under the lock; sent after it is released."""
            if path == "/internal/verifications/claim":
                if state["claimed"]:
                    return 204, None
                state["claimed"] = True
                return 200, job
            if path == f"/internal/verifications/{vid}/heartbeat":
                state["beats"] += 1
                return 200, {"abort": state["done"]}
            if path == f"/internal/verifications/{vid}/result":
                if state["done"]:
                    return 409, {"detail": "verification is not running"}
                try:
                    report = VerificationReport.model_validate_json(body)  # the real API's schema
                except ValidationError:
                    return 422, {"detail": "invalid report"}
                status, reason = judge_report(report, policy, args.commit, policy.hash)
                out = {"binding": {"verification_id": vid, "commit_sha": args.commit, "policy_hash": policy.hash},
                       "api": {"status": status, "reason": reason}, "heartbeats": state["beats"], "job": job,
                       "report": report.model_dump(mode="json")}
                # Written completely under a temporary name, then published with link(2): the report
                # appears at once (never half-written) and an existing file is never replaced.
                tmp = args.report.with_name(f".{args.report.name}.{uuid.uuid4().hex}")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                try:
                    with os.fdopen(fd, "w") as f:
                        json.dump(out, f, indent=1)
                        f.flush()
                        os.fsync(f.fileno())
                    os.link(tmp, args.report)
                finally:
                    os.unlink(tmp)
                state["done"] = True
                print(f"report stored: {args.report} (judged {status})", flush=True)
                return 200, {"status": status}
            return 404, {"detail": "not found"}

    sock = inherited_socket("127.0.0.1", args.port)
    server: HTTPServer
    if sock is None:
        server = BoundedServer(("127.0.0.1", args.port), Handler)
    else:  # socket-activated: serve the socket systemd holds, never bind by ourselves
        server = BoundedServer(("127.0.0.1", args.port), Handler, bind_and_activate=False)
        server.socket.close()
        server.socket = sock
        server.server_address = sock.getsockname()[:2]
    print(f"stand-in API on 127.0.0.1:{args.port}{' (socket from systemd)' if sock else ''}: verification {vid}, "
          f"{len(policy.test_commands)} checks ({len(policy.network_test_commands)} with network)", flush=True)
    server.serve_forever()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    creds = os.environ.get("CREDENTIALS_DIRECTORY")
    s.add_argument("--token-file", type=Path, default=Path(creds) / "token" if creds else None, required=not creds)
    s.add_argument("--verification-id", required=True)
    s.add_argument("--branch", required=True)
    s.add_argument("--commit", required=True)
    s.add_argument("--report", required=True, type=Path)
    s.add_argument("--port", type=int, default=18999)
    s.add_argument("--repository", default="wronski-tech/photonics")
    c = sub.add_parser("check-report")
    c.add_argument("report", type=Path)
    c.add_argument("--verification-id", required=True)
    c.add_argument("--commit", required=True)
    args = ap.parse_args()
    if not re.fullmatch(SHA_RE, args.commit):
        sys.exit("--commit must be a full 40-character SHA")
    if args.cmd == "serve":
        return serve(args)
    code, message = check_report(args.report, args.verification_id, args.commit, seed_policy(SEED.read_text()))
    print(message)
    return code


if __name__ == "__main__":
    sys.exit(main())
