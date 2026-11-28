"""Test-database network check (docs/phase-2.6-host-validation.md, Stage 5).

Builds the per-run test database exactly as the verifier does (Verifier._start_db on an internal network
from ContainerRuntime.create_network, the configured images, user, limits and seccomp profile), then
checks from both sides, each side with positive controls so a broken probe cannot look like isolation:

  sandbox container on the internal network:
      positive: `getent hosts db` and Python resolve db; it logs in to db:5432 as the test user with the
      password from DATABASE_URL (SCRAM) and sees the vector extension;
      negative: none of the egress canaries, the egress proxy or public addresses is reachable, external
      names do not resolve
  db container:
      positive: its own 127.0.0.1:5432 is open through the same probe;
      negative: same destinations closed, external names unresolvable; no published port
  probe tools missing (python3/getent in the sandbox image; bash/timeout/getent in the db image):
      NOT TESTED, never PASS
  the image is pinned by digest; the network is internal; containers and network are gone afterwards

Run through check-testdb-network.sh (as dep-verifier with verifier.env, like dep-verifier.service).
Prints "STATUS|id|message" rows. Exit 0: all PASS; 1: a FAIL; 3: the check could not run (NOT TESTED).
Creates and removes only its own throwaway containers and network (label dep.verifier=1).
"""

import asyncio
import base64
import json
import re
import sys
import uuid
from typing import Any

from dep_api.verifier.config import VerifierSettings
from dep_api.verifier.sandbox import ContainerRuntime, RunSpec, SandboxError
from dep_api.verifier.verify import InfraError, Verifier

# Must stay closed from the internal network in addition to the configured canaries and the proxy.
EXTRA_TARGETS = ["1.1.1.1:443", "8.8.8.8:53", "9.9.9.9:443"]
EXTERNAL_NAME = "example.com"
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")

# Runs in the sandbox image: argv = [database URL variable, targets...]. Prints one RESULT line.
SANDBOX_PROBE = r'''
import base64, hashlib, hmac, json, os, shutil, socket, struct, subprocess, sys, urllib.parse
var, targets = sys.argv[1], sys.argv[2:]
r = {"getent": shutil.which("getent") is not None}
if r["getent"]:
    p = subprocess.run(["getent", "hosts", "db"], capture_output=True, text=True)
    r["getent_db"] = p.stdout.split()[0] if p.returncode == 0 and p.stdout.split() else None
try:
    r["db_ip"] = socket.gethostbyname("db")
except Exception:
    r["db_ip"] = None

def tcp(h, p):
    try:
        return socket.create_connection((h, int(p)), 3)
    except Exception:
        return None

def pg_login(url):
    u = urllib.parse.urlsplit(url.replace("+psycopg", ""))
    user, pw = urllib.parse.unquote(u.username or ""), urllib.parse.unquote(u.password or "")
    s = socket.create_connection((u.hostname, u.port or 5432), 5)
    s.settimeout(5)
    def send(t, payload):
        s.sendall(t + struct.pack("!I", len(payload) + 4) + payload)
    def recv():
        def exact(n):
            b = b""
            while len(b) < n:
                c = s.recv(n - len(b))
                if not c:
                    raise EOFError("connection closed")
                b += c
            return b
        h = exact(5)
        return h[:1], exact(struct.unpack("!I", h[1:])[0] - 4)
    send(b"", struct.pack("!I", 196608) + b"user\0" + user.encode() + b"\0database\0"
         + u.path.lstrip("/").encode() + b"\0\0")
    t, b = recv()
    if t != b"R" or struct.unpack("!I", b[:4])[0] != 10:
        return "unsupported authentication request " + repr(t + b[:4])
    nonce = base64.b64encode(os.urandom(18)).decode()
    first_bare = "n=,r=" + nonce
    msg = ("n,," + first_bare).encode()
    send(b"p", b"SCRAM-SHA-256\0" + struct.pack("!I", len(msg)) + msg)
    t, b = recv()
    if t != b"R":
        return "SCRAM refused"
    server_first = b[4:].decode()
    a = dict(kv.split("=", 1) for kv in server_first.split(","))
    salted = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(a["s"]), int(a["i"]))
    client_key = hmac.new(salted, b"Client Key", "sha256").digest()
    final = "c=biws,r=" + a["r"]
    sig = hmac.new(hashlib.sha256(client_key).digest(), f"{first_bare},{server_first},{final}".encode(),
                   "sha256").digest()
    send(b"p", (final + ",p=" + base64.b64encode(bytes(x ^ y for x, y in zip(client_key, sig))).decode()).encode())
    while True:
        t, b = recv()
        if t == b"E":
            return "login refused"
        if t == b"Z":
            break
    send(b"Q", b"SELECT extname FROM pg_extension WHERE extname = 'vector'\0")
    rows = []
    while True:
        t, b = recv()
        if t == b"D" and struct.unpack("!H", b[:2])[0] == 1:
            n = struct.unpack("!i", b[2:6])[0]
            rows.append(b[6:6 + n].decode())
        elif t == b"E":
            return "query failed"
        elif t == b"Z":
            break
    send(b"X", b"")
    return "ok" if rows == ["vector"] else "no vector extension"

try:
    r["pg"] = pg_login(os.environ[var])
except Exception as e:
    r["pg"] = "error " + type(e).__name__
r["open"] = [t for t in targets if tcp(*t.rsplit(":", 1))]
try:
    socket.getaddrinfo("EXTERNAL_NAME", 443)
    r["external_dns"] = True
except Exception:
    r["external_dns"] = False
print("RESULT " + json.dumps(r))
'''.replace("EXTERNAL_NAME", EXTERNAL_NAME)

# Runs in the db image (bash): tool check, then the positive controls (127.0.0.1:5432; the name "db"
# resolves through the network's DNS, not /etc/hosts), then the targets and the external name.
DB_PROBE = (
    'for tool in bash timeout getent awk; do command -v "$tool" >/dev/null 2>&1 || echo "missing $tool"; done; '
    'for t in 127.0.0.1:5432 "$@"; do h="${t%:*}"; p="${t##*:}"; '
    'timeout 4 bash -c "exec 3<>/dev/tcp/$h/$p" 2>/dev/null && echo "open $t"; done; '
    'if awk \'{for (i = 2; i <= NF; i++) if (tolower($i) == "db") f = 1} END {exit !f}\' /etc/hosts 2>/dev/null; '
    'then echo internal_dns_hosts; '
    'elif getent hosts db >/dev/null 2>&1; then echo internal_dns; fi; '
    f'getent hosts {EXTERNAL_NAME} >/dev/null 2>&1 && echo external_dns; true'
)

Row = tuple[str, str, str]


def judge_sandbox(r: dict[str, Any], n_targets: int) -> list[Row]:
    """Rows for the sandbox probe's RESULT. Missing tools: NOT TESTED; positive controls must hold."""
    rows: list[Row] = []
    if not r.get("getent"):
        rows.append(("NOT TESTED", "sandbox-getent", "getent missing in the sandbox image: cannot check name service"))
    else:
        rows.append(("PASS", "sandbox-getent-db", f"getent hosts db -> {r['getent_db']}") if r.get("getent_db")
                    else ("FAIL", "sandbox-getent-db", "getent hosts db failed"))
    rows.append(("PASS", "sandbox-resolves-db", f"db -> {r['db_ip']}") if r.get("db_ip")
                else ("FAIL", "sandbox-resolves-db", "the name db does not resolve"))
    rows.append(("PASS", "sandbox-pg-login", "logged in to db:5432 as the test user (SCRAM), vector extension present")
                if r.get("pg") == "ok" else ("FAIL", "sandbox-pg-login", f"no PostgreSQL session: {r.get('pg')}"))
    # The negative rows only mean something when the probe demonstrably reached the database.
    if r.get("pg") != "ok":
        rows.append(("NOT TESTED", "sandbox-isolated", "positive control failed: isolation not judged"))
        return rows
    rows.append(("PASS", "sandbox-isolated", f"{n_targets} outside destinations closed") if not r["open"]
                else ("FAIL", "sandbox-isolated", f"reachable from the internal network: {', '.join(r['open'])}"))
    rows.append(("PASS", "sandbox-no-external-dns", f"{EXTERNAL_NAME} does not resolve") if not r["external_dns"]
                else ("FAIL", "sandbox-no-external-dns", f"{EXTERNAL_NAME} resolves from the internal network"))
    return rows


def judge_db(out: str, n_targets: int) -> list[Row]:
    """Rows for the db probe's output. Missing tools: NOT TESTED; 127.0.0.1:5432 must be open."""
    lines = out.split("\n")
    missing = [x.removeprefix("missing ") for x in lines if x.startswith("missing ")]
    if missing:
        return [("NOT TESTED", "db-probe-tools", f"missing in the db image: {', '.join(missing)}")]
    opened = [x.removeprefix("open ") for x in lines if x.startswith("open ")]
    if "127.0.0.1:5432" not in opened:
        return [("NOT TESTED", "db-probe-control", "the probe cannot even reach the db's own 127.0.0.1:5432")]
    opened.remove("127.0.0.1:5432")
    rows: list[Row] = [
        ("PASS", "db-probe-control", "the probe reaches the db's own 127.0.0.1:5432"),
        ("PASS", "db-isolated", f"{n_targets} outside destinations closed from the db container") if not opened
        else ("FAIL", "db-isolated", f"reachable from the db container: {', '.join(opened)}"),
    ]
    if "external_dns" in lines:
        rows.append(("FAIL", "db-no-external-dns", f"{EXTERNAL_NAME} resolves from the db container"))
    elif "internal_dns" in lines:
        rows.append(("PASS", "db-no-external-dns",
                     f"{EXTERNAL_NAME} does not resolve, while the network's DNS answers for db (positive control)"))
    else:
        why = "db is only in /etc/hosts" if "internal_dns_hosts" in lines else "even db does not resolve"
        rows.append(("NOT TESTED", "db-no-external-dns", f"no working name service to test against ({why})"))
    return rows


status = {"failed": False, "untested": False}


def row(st: str, ident: str, msg: str) -> None:
    status["failed"] |= st == "FAIL"
    status["untested"] |= st == "NOT TESTED"
    print(f"{st}|{ident}|{msg}", flush=True)


async def main() -> int:
    s = VerifierSettings()  # type: ignore[call-arg]
    if not s.db_image:
        row("NOT TESTED", "testdb", "DEP_VERIFIER_DB_IMAGE is not set: no test database configured")
        return 3
    row(*(("PASS", "db-image-pinned", s.db_image) if DIGEST_RE.search(s.db_image)
          else ("FAIL", "db-image-pinned", f"{s.db_image} is not pinned by digest (@sha256:...)")))
    rt = ContainerRuntime(s.runtime, container_host=s.container_host,
                          seccomp_profile=str(s.seccomp_profile) if s.seccomp_profile else None)
    if s.runtime == "podman":
        row("PASS", "engine", await rt.check_compat())
    targets = list(dict.fromkeys([*s.egress_canaries, *EXTRA_TARGETS,
                                  *([s.egress_proxy.removeprefix("http://")] if s.egress_proxy else [])]))
    vid = uuid.uuid4()
    network = f"dep-v-{vid.hex[:12]}"
    try:
        await rt.create_network(network)
        _, out, _ = await rt._cli("network", "inspect", network)
        info = json.loads(out)
        info = info[0] if isinstance(info, list) else info
        row(*(("PASS", "network-internal", f"{network} is internal") if info.get("internal") is True
              else ("FAIL", "network-internal", f"{network} is not internal: {info.get('internal')!r}")))

        # max_seconds: conmon ends the throwaway database even if this check is killed (B-F1, Phase 2.6.9).
        db, db_env = await Verifier(s, rt)._start_db(network, vid, 900)
        row("PASS", "db-start", f"{s.db_image} ready on {network} as alias db (pg_isready, vector extension)")

        cfg = await rt.inspect_config(db)
        net_cfg: dict[str, Any] = cfg.get("NetworkSettings") or {}  # type: ignore[assignment]
        host_cfg: dict[str, Any] = cfg.get("HostConfig") or {}  # type: ignore[assignment]
        published = {k: v for k, v in {**(net_cfg.get("Ports") or {}), **(host_cfg.get("PortBindings") or {})}.items() if v}
        row(*(("PASS", "db-no-published-port", "no host port published") if not published
              else ("FAIL", "db-no-published-port", f"published ports: {published}")))

        code = base64.b64encode(SANDBOX_PROBE.encode()).decode()
        var = next(iter(db_env))
        result = await rt.run(RunSpec(
            image=s.sandbox_image, name_prefix=f"dep-v-{vid.hex[:8]}-netcheck", network=network,
            user=s.sandbox_user, limits=s.limits(120), env=db_env, labels={"dep.verification": str(vid)},
            command=f"python3 -c \"import base64;exec(base64.b64decode('{code}'))\" {var} " + " ".join(targets),
        ))
        line = next((x for x in result.stdout.splitlines() if x.startswith("RESULT ")), None)
        if line is None:
            row("NOT TESTED", "sandbox-probe", f"no result (python3 missing?) exit {result.exit_code}: "
                                               f"{result.stderr[-300:]!r}")
        else:
            for r in judge_sandbox(json.loads(line.removeprefix("RESULT ")), len(targets)):
                row(*r)

        code_db, out_db, err_db = await rt.exec(db, "bash", "-c", DB_PROBE, "probe", *targets, timeout=90)
        if code_db != 0:
            row("NOT TESTED", "db-probe", f"probe failed ({code_db}; bash missing?): {err_db[-300:]!r}")
        else:
            for r in judge_db(out_db, len(targets)):
                row(*r)
    except (SandboxError, InfraError) as exc:
        row("NOT TESTED", "testdb", f"could not run: {str(exc)[:500]}")
    finally:
        # Remove by name prefix, also when _start_db failed after creating the container.
        _, ids, _ = await rt._cli("ps", "--all", "--quiet", "--filter", f"name=dep-v-{vid.hex[:8]}", check=False)
        for cid in ids.split():
            await rt.remove(cid)
        await rt.remove_network(network)
        _, left_c, _ = await rt._cli("ps", "--all", "--quiet", "--filter", f"name=dep-v-{vid.hex[:8]}", check=False)
        _, left_n, _ = await rt._cli("network", "ls", "--quiet", "--filter", f"name={network}", check=False)
        row(*(("PASS", "cleanup", "containers and network removed") if not left_c.strip() and not left_n.strip()
              else ("FAIL", "cleanup", f"left behind: containers={left_c.split()} networks={left_n.split()}")))
    return 1 if status["failed"] else 3 if status["untested"] else 0


if __name__ == "__main__":
    try:
        code = asyncio.run(main())
    except Exception as exc:  # noqa: BLE001 configuration or engine errors: not a pass, not a finding either
        row("NOT TESTED", "testdb", f"could not run: {type(exc).__name__}: {str(exc)[:500]}")
        code = 3
    sys.exit(code)
