# PoC status: test evidence, limitations, resources

> Since the Photonics pilot configuration (docs/pilot-photonics.md) the active project is `photonics` on
> runner `dep-photonics-cx23`. The evidence under "Acceptance tests" was recorded for the earlier
> CookieOnce placeholder configuration and is kept unchanged as history. Phases 2.5 (host compatibility
> and network hardening), 2.4 (execution plane hardening) and 2.3 (independent verification) are
> summarised in the next sections.

## Phase 2.5: host compatibility and network security hardening (2026-11-17)

Nothing was deployed; no Hetzner server, cloud firewall, DNS, GitHub resource or secret was touched.
Two environments, never to be confused with the target host:

- **orb**: Debian 13, kernel 6.1, Podman 5.4.2, crun 1.21, pasta 2025-05-03, nftables 1.1.3, systemd 257,
  no AppArmor;
- **Ubuntu container**: a disposable privileged `ubuntu:24.04` (24.04.5) container on the orb with
  Ubuntu's packages (Podman 4.9.3, crun 1.14.1, pasta 2024-02-20, netavark 1.4.0, nftables 1.0.9), on the
  orb's kernel, without systemd as PID 1 and without AppArmor. Package behaviour only, not host behaviour.

| Item | Result |
| --- | --- |
| Egress proxy exposure (Phase 2.4: `0.0.0.0:3128`) | ✅ fixed: listens on 127.0.0.1 only (other listen addresses refused at start, non-loopback peers 403); nftables drops 3128 on every interface but `lo` and from every local user but dep-sandbox; Hetzner Cloud Firewall documented as required. External IPv4 and IPv6 clients (network-namespace fixture) blocked with the rule counter rising, in the orb and the Ubuntu container |
| Proxy path that works on Podman 4.9 and 5.x | ✅ `pasta_options = ["--map-gw"]`, proxy at the default gateway (Ubuntu's pasta has no `169.254.1.2` mapping: the Phase 2.4 address would not have worked on Ubuntu) |
| Ubuntu 24.04 package gaps found by running them | ✅ fixed in install-verifier.sh: catatonit (every `--init` container failed), netavark + aardvark-dns (silent CNI fallback), slirp4netns (Podman 4.9 internal networks), uv's Python outside root's home (the proxy could not start), Podman API restart after a config change |
| Container engine check, fail closed | ✅ `check-podman-compat.sh` (fresh Ubuntu with only `podman`: 6 FAIL, exit 1); the verifier refuses Podman < 4.9, non-crun, CNI, rootful, cgroup v1 |
| AppArmor | ⚠️ not executable here (no AppArmor in either environment). Rootless Podman rejects named profiles (source, reproduced in the Ubuntu container), so containers cannot be confined through Podman. Policy `required` by default: preflight FAILs on the host until an Admin records `accept-unconfined` (then WARN, never PASS) |
| Preflight | ✅ read-only (proved: no files changed, no service started, ruleset unchanged); PASS/WARN/FAIL/NOT TESTED; exit 3 for an untested critical control |
| Network checks | ✅ verdicts need the expected rule's counter to rise; unreachable targets are INCONCLUSIVE (negative control without the firewall: 18 FAIL and 11 INCONCLUSIVE, no false PASS) |
| Photonics, installed `dep-verifier.service`, Podman 5.4.2, proxy at the gateway | ✅ 11/11 passed twice, 416 s and 418 s (orb); verifier peak 81 MiB, proxy 48 MiB |
| Ubuntu container, Podman 4.9.3: seccomp profile, keep_original_groups, tmpfs `U`, k8s-file size limit, `rm -f -t 0`, remote API, nft template | ✅ |
| Ubuntu container, Podman 4.9.3: internal network for the test database | ⏳ not validated: rootless netns setup fails inside the nested container; host validation required |
| Ubuntu container: cgroup limits | ⏳ not enforceable there (no systemd delegation); host validation required |

```
(cd apps/api && uv run pytest -q)                 214 passed, 0 failed, 0 skipped (47 new: proxy, host checks, engine check)
mypy --strict apps/api/src/dep_api                no issues (23 files)
(cd apps/dispatcher && npx tsc --noEmit && npm test)   ok · 40 passed
bash tests/runner/pre-push.test.sh                6/6 ok
shellcheck -S warning -e SC2319,SC2054            clean (security, nftables, verifier, runner scripts)
systemd-analyze verify (dep-verifier, dep-publisher, dep-egress)   ok
check-podman-compat.sh                            orb 0 missing · Ubuntu container 0 missing · bare Ubuntu + podman: 6 FAIL
check-host.sh (orb)                               89 PASS, 4 WARN, 0 FAIL, 2 NOT TESTED (AppArmor) → exit 3
check-sandbox.sh (orb)                            47 PASS, AppArmor NOT TESTED
check-network.sh (orb)                            45 PASS, 0 FAIL, 3 INCONCLUSIVE (no IPv6 route) → exit 3
check-network.sh (orb, firewall removed)          18 FAIL, 11 INCONCLUSIVE (negative control)
check-network.sh (Ubuntu container)               39 PASS, 1 FAIL (internal network, nested), 4 INCONCLUSIVE
```

Details: docs/execution-plane.md sections 7, 10, 16 and 17.

## Phase 2.4: execution plane hardening (2026-11-17)

Recorded in an Amp orb (Debian 13, kernel 6.1, systemd 257, Podman 5.4.2, crun 1.21, nftables 1.1.3,
loop-mounted XFS). **Not** the target Ubuntu 24.04 host; nothing was deployed and no real server,
firewall, GitHub resource or secret was touched. Details: docs/execution-plane.md.

| Control | How it was verified (orb) | Result |
| --- | --- | --- |
| Rootless Podman as dep-sandbox, driven through its socket | install scripts run for real (runner, sandbox FS, verifier) in order, twice | ✅ installs, second run changes nothing |
| cgroup v2 limits | host cgroup values of a container; OOM at 64 MiB; fork loop at 32 PIDs; CPU usage under `--cpus 0.5` | ✅ memory.max/swap 0/cpu.max/pids.max as set, OOM 137, throttled to 0.5 CPU |
| Network isolation | `check-network.sh`: 32 probes (host loopback and pasta mapping, host IPs, gateway, metadata ×5, RFC 1918, CGNAT, ULA, link-local, Control Plane stand-in, Docker PostgreSQL, internet, other containers, proxy allow/deny, DNS) | ✅ 32/32; control run without the firewall: 7 fail |
| Fail-closed egress | verifier self-test with and without the firewall; flow test with Docker's bridge | ✅ refuses when any canary is reachable |
| Seccomp | real syscalls in a container with the runtime default and with `dep-sandbox.json` | ✅ unshare, mount, setns, keyctl, ptrace denied; fork/exec, Photonics fine |
| AppArmor | – | ⚠️ not testable (no AppArmor in the orb kernel); not applied by rootless Podman |
| Disk quota | XFS project quota; container fills workspace; verifier refuses without quota | ✅ ENOSPC at the quota, root untouched |
| PostgreSQL sandbox, bounded logs | rootless run; flow test with a failing check | ✅ log tail without credentials |
| Host preflight (read-only) | `check-host.sh` on the installed orb | ✅ 61 PASS, 0 FAIL, 4 WARN |
| Sandbox smoke test | `check-sandbox.sh` | ✅ 47/47 |
| Full Photonics verification, target layout | installed `dep-verifier.service` against a stand-in API | ✅ 11/11 passed |

```
(cd apps/api && uv run pytest -q)                 167 passed, 0 failed, 0 skipped
mypy --strict apps/api/src/dep_api                no issues (23 files)
(cd apps/dispatcher && npx tsc --noEmit && npm test)   ok · 40 passed
bash tests/runner/pre-push.test.sh                6/6 ok
shellcheck -S warning (new and changed scripts)   clean (SC2319, SC2054 excluded: intended)
systemd-analyze verify (4 units)                  ok
```

## Phase 2.3: trusted verifier, sandbox and publisher (2026-11-17)

Recorded in an Amp orb with Docker. Nothing was deployed; no GitHub resource was created or used.

| Area | How it was verified | Result |
| --- | --- | --- |
| Verification state machine, internal API, tokens, policy hash, reaper, cancel, MCP read tool | `tests/api/test_verification_api.py` against real PostgreSQL | ✅ |
| End to end: agent commit → verifier → publisher → PR gate | `tests/api/test_verification_flow.py`: real verifier and publisher code, local git repositories (upstream, fork as bare repos), Docker sandboxes, mocked GitHub API for the PR | ✅ local · ⏳ real GitHub |
| Hardened git, `-z` diff parser, protected paths, submodules, hostile `.git/config` and hooks | `tests/verifier/test_trusted_git.py` | ✅ |
| Sandbox flags, no credentials in the container, limits, OOM, timeout, abort, cleanup | `tests/verifier/test_sandbox.py` against rootful Docker | ✅ Docker · ⏳ rootless Podman |
| Dispatcher: `changes_committed` → `verifying` with a verification row; no push instructions | `tests/dispatcher/worker.test.ts` | ✅ |
| Users, keys, file permissions of install-runner.sh + install-verifier.sh | Ubuntu 24.04 container, Podman/uv/apt stubbed | ✅ layout · ⏳ real host |
| All 11 Photonics checks in the sandbox | real verifier on a local Photonics copy (docs/pilot-photonics.md) | ✅ passed, 449 s |

```
(cd apps/api && uv run pytest -q)                 126 passed, 0 failed, 0 skipped
mypy --strict apps/api/src/dep_api                no issues (22 files)
(cd apps/dispatcher && npx tsc --noEmit && npm test)   ok · 40 passed
bash tests/runner/pre-push.test.sh                6/6 ok
docker compose -f infrastructure/docker/docker-compose.yml config -q   ok
```

Not verified: rootless Podman, cgroup delegation and nftables egress rules on cx23; seccomp (the orb's
Docker has none); real GitHub fork pushes and PRs. cx23's memory is insufficient for agent, verifier and
staging together (docs/pilot-photonics.md, "Resources on cx23").

Recorded 2026-11-16. "Live" means real services were used; "mocked" means a test double stood in.

## Environment used for verification

Hetzner servers were deliberately **not** touched (per the brief). Verification ran in an Amp orb:

- PostgreSQL 17 and Redis 7.4 from `infrastructure/docker/docker-compose.dev.yml`.
- API (uvicorn) and dispatcher (Node 24, `@ampcode/sdk` 0.1.0-20261112185908-g97703e7 with the pinned
  CLI) as local processes, plus the full production Compose stack built from the Dockerfiles.
- A **real Amp runner** started with the official command
  `amp --no-tui --runner-id dep-orb-it --dir /tmp/ws/cookieonce --no-serve-cwd`, standing in for
  `dep-cookieonce-cx23`. Its workspace was a clone of a small Node fixture repository whose `origin` was a
  local bare git repository (not GitHub), with the DEP `pre-push` hook installed.

## Amp SDK facts established before building

Verified with the real SDK and real Amp threads, not assumed:

1. `execute()` with `executor: "runner"`, `runnerId`, `runnerDir` runs the agent on the runner (it ran
   `pwd` in the runner directory).
2. Threads created by `execute()` are **archived when it finishes**, and an archived thread cannot be
   continued (`This thread is archived and cannot be continued`). DEP always sets
   `noArchiveAfterExecute: true`.
3. Stream messages carry `session_id`; in every run it equalled the ID in the front matter of
   `threads.markdown({ threadId })`. DEP still verifies this per thread before allowing continuation.
4. `execute({ continue: id, executor: "runner", runnerId })` continues the thread with its context.
5. Aborting `execute()` (AbortSignal) stops only the local CLI stream. **The runner turn keeps running**
   (`sleep 300` stayed alive). The SDK has no cancel API. A message sent with `continue` is queued until the
   in-flight turn ends; DEP uses that as a stop handshake.

## Acceptance tests

| # | Test | How it was verified | Result |
| --- | --- | --- | --- |
| 1 | API health checks | `tests/api` against real PostgreSQL/Redis; Compose healthchecks of the built images | ✅ |
| 2 | MCP tool discovery | Official MCP Python client over Streamable HTTP lists exactly the seven tools; raw JSON-RPC in the Compose network | ✅ |
| 3 | Authentication | Missing, wrong, and non-Bearer credentials get 401 (`tests/api`, and in the Compose network) | ✅ |
| 4 | Task creation | Through MCP: row, event, and Redis wake-up written; invalid inputs rejected | ✅ |
| 5 | Queue processing | Dispatcher tests with real PostgreSQL + Redis (a Redis push wakes the blocked loop); live runs; in the Compose stack the containerised dispatcher claimed a task on wake-up | ✅ |
| 6 | Amp SDK connection | Live: SDK `execute()` against Amp from the orb. In the container, the pinned CLI ran and reached Amp (rejected the placeholder key, then DEP scheduled a retry). A container with a real key was not run | ✅ live from orb · container up to auth |
| 7 | Remote runner execution | Live on the orb runner `dep-orb-it` (official runner command). **Not on hetzner-cx23** | ✅ orb runner · ⏳ cx23 |
| 8 | Amp result persistence | Live: result, tests, branch, SHA, thread, messages, events stored; dispatcher tests cover all outcomes | ✅ |
| 9 | Thread continuation | Live: same thread ID, same branch, new commit, and the agent recalled its previous turn | ✅ |
| 10 | Failure recovery | Dispatcher tests (requeue, adopt, retry with backoff, lost ownership, timeout). Live: dispatcher SIGKILLed mid-run; the restarted dispatcher adopted the task after 60 s, Amp confirmed the runner turn stopped, task failed as `dispatcher_interrupted` without re-running | ✅ |
| 11 | Duplicate task prevention | API tests (derived and explicit keys, conflicting reuse); six concurrent dispatchers claim once; DB index rejects a second active task; live retried tool call returned the same task | ✅ |
| 12 | Git branch creation | Live: Amp created `dep/task-<id>`, ran the tests, committed, pushed; `git ls-remote` on the bare origin matched the reported SHA. Push guard hook tested with real git (main, other branches, delete, force all rejected). Against GitHub: not run | ✅ local git remote · ⏳ GitHub |
| 13 | Pull request creation | PR worker against a mocked GitHub API: JWT signed and checked, branch/SHA/diff verification, existing PR reuse, no PR on failed verification, transient retry, no merge calls | ✅ mocked · ❌ live (blocked, see below) |
| 14 | Cancellation | Dispatcher tests. Live: task cancelled while Amp ran `sleep 90`; stayed `cancelling` until the stop handshake confirmed the turn ended (100–120 s), then `cancelled` | ✅ |

Commands and last results:

```
(cd apps/api && uv run pytest)                       21 passed
mypy --strict apps/api/src/dep_api                   no issues (11 files)
(cd apps/dispatcher && npx tsc --noEmit)             ok (strict)
(cd apps/dispatcher && npm test)                     31 passed
bash tests/runner/pre-push.test.sh                   6/6 ok
tests/integration (live, orb runner, local origin)   3 passed in 196.66s
install-runner.sh in ubuntu:24.04                    user/dirs/permissions/CLI/deploy key ok; refuses docker group; unit passes systemd-analyze verify
docker compose build/up (production file)            4 services healthy; MCP and auth checked inside the network
```

## Blockers

- **GitHub App and CookieOnce repository.** No GitHub App credentials were available and the CookieOnce
  repository is not visible to the GitHub account connected to this environment, so branch push to GitHub
  and PR creation were not run live. Needed: the repository (`OWNER/COOKIEONCE`), the App ID,
  installation ID and private key (runbook 1.2), and the deploy key added (runbook 1.3). Then run
  runbook step 5 with `DEP_IT_CREATE_PR=true`.
- **Hetzner deployment.** Prepared, not executed, by instruction (runbook steps 2–4).
- **Execution host validation (Phase 2.5).** Ubuntu 24.04 behaviour is known only from a container on a
  Debian kernel: AppArmor, cgroup delegation, systemd units, Podman 4.9's internal network for the test
  database, the 6.8 kernel and IPv6 must be validated on the real host (docs/execution-plane.md, section 4).
- **AppArmor policy decision (Admin).** `required` blocks deployment; `accept-unconfined` must be recorded
  explicitly (docs/execution-plane.md, section 10).
- **Amp access tokens** for the dispatcher container and the runner (runbook step 0).

## Known limitations

- **Cancellation latency.** The SDK cannot interrupt a runner turn, so a running task becomes `cancelled`
  only when the current turn ends (as long as the command Amp is running). The stop handshake costs one
  short Amp turn. If the runner never confirms (offline), the task is cancelled with a warning and the
  slot is freed.
- **One active task, one workspace.** Enforced by a database index across the platform; raising the limit
  needs a per-runner index and isolated workspaces (for example git worktrees per task). Tasks share
  `/srv/amp-workspaces/cookieonce`; isolation relies on one task at a time plus the clean-workspace check
  Amp performs first.
- **Static bearer token.** OAuth 2.1 is prepared for (verifier interface) but not implemented. ChatGPT's
  connector may require OAuth before it can connect.
- **Runner credentials are visible to the agent** (runner Amp token and deploy key). Mitigated by
  dedicated revocable credentials, single-repository scope, and the branch ruleset.
- **Structured result is required.** A turn that ends without a valid `<dep-result>` block fails with
  `invalid_result` even if Amp pushed work; the reviewer can continue the thread to fix it.
- **Derived idempotency keys** make an identical request return the earlier task forever; send a new
  `idempotency_key` to run the same prompt again.
- **Progress** is reported as turns, tool calls, last tool, and last activity time, not a percentage.
  Event text is truncated to 1,000 characters and reports to 20,000.
- **Dispatcher restarts** during a run leave the task `running` until its heartbeat is 60 s stale; then it
  is adopted and stopped, never re-run automatically.
- The Amp SDK passes the dispatcher's whole environment to its local CLI subprocess (including the
  database URL); it stays inside the dispatcher container.
- `zod` advisory via `@ampcode/sdk` (see docs/security.md).

## Resource requirements

Measured in the orb:

| Component | Idle | During an Amp run |
| --- | --- | --- |
| api container | 98 MiB | unchanged (requests are short) |
| dispatcher container | 54 MiB | ~280–300 MB RSS including the Amp CLI subprocess (measured as processes) |
| postgres container | 36 MiB | — |
| redis container | 3 MiB | — |
| Amp runner process (cx23) | ~170 MB RSS | plus whatever CookieOnce's tests use |

Estimates for production:

- **cx33 control plane:** about 200 MiB idle and under 600 MiB during a run; Compose limits cap DEP at
  1.8 GiB. CPU is negligible except image builds. Database growth is small: 8 tasks with 101 events used
  8 MB including the empty schema; budget well under 1 GB per year at PoC volumes.
- **cx23 runner:** the runner process (~170 MB) plus the project's build and test processes; the systemd
  unit caps the runner at 2 GiB and 1.5 CPUs to protect staging apps. Disk: one CookieOnce clone plus
  dependencies.
- **Network:** outbound HTTPS to ampcode.com from the dispatcher and the runner; SSH or HTTPS to
  GitHub from the runner; HTTPS to api.github.com from the API.
- **Amp usage** is billed per thread; each cancellation adds one short stop turn.
