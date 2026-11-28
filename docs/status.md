# PoC status: test evidence, limitations, resources

> Since the Photonics pilot configuration (docs/pilot-photonics.md) the active project is `photonics` on
> runner `dep-photonics-cx23`. The evidence under "Acceptance tests" was recorded for the earlier
> CookieOnce placeholder configuration and is kept unchanged as history. Phases 2.5 (host compatibility
> and network hardening), 2.4 (execution plane hardening) and 2.3 (independent verification) are
> summarised in the next sections.

## Phase 2.6: dedicated Ubuntu host validation, preparation (2026-11-17)

**No real host was used.** No Hetzner server, cloud firewall, DNS, GitHub resource or secret was touched;
nothing was pushed or deployed. The runbook is docs/phase-2.6-host-validation.md; the tools below were
exercised in the orb (Debian 13, Podman 5.4.2, no AppArmor), which says nothing about Ubuntu 24.04 with
Podman 4.9.3. Decision: **READY FOR FURTHER VALIDATION** (all Stage 2 to 7 evidence must come from the host).

| Item | Result (orb) |
| --- | --- |
| Read-only inventory `host-diagnostics.sh` | ✅ runs before and after installation, with and without root; environment files only through a key allowlist; redaction filter (tokens, bearer headers, private keys, secret assignments, URL passwords) tested with planted secrets; report 0600 |
| Fail-closed verifier start (`ExecStartPre`: Podman API, then `check-host.sh`) | ✅ blocked with exit 3 (AppArmor unsupported, policy `required`), retried 3 times then failed for good; blocked with exit 1 when a non-loopback listener appeared on 3128 (**that run used a temporary, hand-written, orb-only `DEP_APPARMOR_POLICY=accept-unconfined` file, deleted right after**; under `required` AppArmor blocks first); `check-host.sh` FAILs a verifier unit without the gate (Phase 2.6.1 found this row could be fooled by a `-` prefix: F6, fixed in 2.6.2) |
| `check-network.sh` | ✅ NOT TESTED now exits 3 (without `--control-plane`: 45 PASS, 1 NOT TESTED → exit 3); with it: 46 PASS, 0 FAIL, 3 N/A (IPv6 targets, no IPv6 route: `no-route`) → exit 0; new DNS-rebinding row PASS (allowlisted name resolving to loopback → 403 "non-public address") |
| Test-database network `check-testdb-network.sh` (verifier's own code path) | ✅ 12/12 PASS on Podman 5.4.2; negative control with reachable canaries: 2 FAIL, exit 1. ⏳ Podman 4.9.3 on a host: Stage 5 |
| Photonics through `dep-verifier.service` with `run-photonics-validation.sh` | ✅ 11/11 passed, 461 s (pytest 339 s); verifier peak 85 MiB; dep-sandbox memory max 2.8 GiB (containers, Podman API, page cache); dep-sandbox CPU 445 s; 0 OOM kills; work quota peak 1.5 GiB; containers, network and work directory removed; drop-in and throwaway token removed (also after Ctrl-C). **This run did not pass the real preflight gate**: an orb-only runtime drop-in replaced it with the Podman API start alone, because the orb has no AppArmor and the real gate can never open there |
| Gate path of `run-photonics-validation.sh` (real gate) | ✅ gate blocked → exit 3, nothing left behind |
| Phase 2.6.1 review | ⚠️ found a false PASS in the run script (F1: a stale report from an earlier run accepted), false-PASS-prone db probe (F2), root execution of an unchecked checkout (F3) and more; remediated in 2.6.2 (below) |

```
(cd apps/api && uv run pytest -q)                 218 passed (4 new: diagnostics redaction, stand-in API)
mypy --strict (dep_api + the two new Python tools)   no issues (25 files)
ruff (new files)                                  clean (29 pre-existing findings elsewhere unchanged)
(cd apps/dispatcher && npx tsc --noEmit && npm test)   ok · 40 passed
bash tests/runner/pre-push.test.sh                6/6 ok
shellcheck -S warning -e SC2319,SC2054            clean
systemd-analyze verify dep-verifier.service       ok
```

## Phase 2.6.19: remediation of the Phase 2.6.18 review (2026-11-19)

**No real host was used**; orb only (Debian 13, kernel 6.1, systemd 257, nftables 1.1.3). Uncommitted, nothing
pushed, no host validation, the orb's active firewall and DEP units untouched, D5 unsigned. 2.6.18: FAIL (A: two P2,
C18-1 and C18-2; B: CONDITIONAL PASS with the fail-open C18-3). Report: `.amp/in/orb-backup/phase-2.6.19-report.md`;
design: `.amp/in/orb-backup/phase-2.6.19-design.md`.

| Finding | Change | Evidence (real kernel, nft, conntrack and cgroup v2 in namespaces; systemd is a stub) |
| --- | --- | --- |
| C18-1 / A18-F1 P2: a uid+pid hopper outside user@ survived cleanups that exited 0; rollback deleted the table | containment boundary is the cgroup `user-<uid>.slice` (cgroup.kill, kernel `populated`); a sandbox process outside it is a violation (exit 3); no teardown succeeds while a setuid path exists (new scanner, `check-host.sh` row `sandbox-setuid`, critical); root-started sandbox commands run in the slice; the second per-uid pass is gone | `test_a_uid_and_pid_hopper_never_ends_in_a_successful_teardown[outside, inside]`, `test_nothing_started_in_the_containment_cgroup_can_leave_it` (13 escape attempts refused), `test_containment_failures_never_end_in_success`; on 2.6.17: rc=0 with the hopper alive, rollback deleted the table |
| C18-2 / A18-F2 P2: the 4-bit generation wrapped; an old admitted UDP entry was admitted again | every kill (so every apply) revokes every conntrack admission over ctnetlink, before and after the kill, and fails closed if one remains; proxy accept needs `meta skuid` (A18-F12) | `test_no_admission_survives_an_apply_however_many_follow[default-timeouts, short-timeouts]` (17 applies), `test_a_conntrack_step_that_fails_fails_the_teardown`; on 2.6.17: reply from the removed resolver at apply 16 |
| C18-3 / B18-F1 P3 fail-open: a plain rollback kept the maintenance marker | `--remove-firewall` removes the marker under the lock before deleting the table | `test_whatever_removes_the_firewall_ends_maintenance`; on 2.6.17: marker kept, manager gate passed, manager started |
| C18-4 / A18-F3, F4: scan coverage | one scanner: every superblock, nosuid ones too for retiring; mount roots bound non-recursively (hidden directories); covered mounts, unreadable directories and an unreadable mount table refuse | `test_retiring_refuses_whenever_a_file_or_process_of_the_range_may_remain` (cases A–F, M); on 2.6.17: every case retired the range |
| C18-5 / A18-F5: old primary gid not retired | added to `retired_gids` (retired gids are checked only against other owners' `/etc/subgid`) | `test_an_old_primary_gid_is_retired_and_searched` |
| C18-6 / A18-F6: data queued between `nft -f` and the kill left after it | the conntrack step marks every flow of a sandbox socket touched (sock_diag) before the kill; an untracked sandbox socket is destroyed or the run fails | `test_data_queued_before_the_kill_never_leaves_after_it`; on 2.6.17: 11 markers written after the load received, with FIN |
| C18-7 / A18-F11, B18-F2: per-uid kill bound ignored process count | bound 10 s + uids × (processes + 64) × 0.5 µs; teardown budget 270 s < TimeoutStopSec 300; a kill that cannot fit fails closed at once | `test_a_per_uid_kill_that_cannot_fit_the_budget_fails_closed_at_once` (201 501 uids × ~2 900 processes), `test_a_frozen_per_uid_kill_ends_in_its_bound_and_fails_closed` |
| C18-8/9: host-validation rows, overstated docs | rows 4.15(b), 4.18(a)/(b) rewritten, rows 4.20–4.22 added; runbook, security, execution-plane corrected | review |
| C18-10: surviving mutants | M01, M02, M04, N29 reintroduced and detected; M03 (second per-uid pass) removed with the code | 25 mutants, all detected (2 after test additions) |

New host requirement: no filesystem the sandbox can write or own files on may be mounted without `nosuid` (on Ubuntu:
`/tmp`, `/var/tmp`, `/var/crash` and dep-sandbox's home). Until the host meets it, the verifier does not start and no
teardown succeeds (fail closed).

## Phase 2.6.17: remediation of the Phase 2.6.16 review (2026-11-19)

**No real host was used**; orb only (Debian 13, kernel 6.1, systemd 257, nftables 1.1.3). Uncommitted, nothing
pushed, no host validation, the orb's active firewall untouched, D5 unsigned. 2.6.16: FAIL (A: two P2; B:
CONDITIONAL PASS; coordinator FAIL). Report: `.amp/in/orb-backup/phase-2.6.17-report.md`.

| 2.6.16 finding | Fix | Behavioural test (`tests/verifier/test_sandbox_lifecycle.py`); 2.6.15 control |
| --- | --- | --- |
| C16-1 / A16-F6 P2: a reinstall killed only the new identity; a removed range kept unfiltered egress and could be re-entered through a setuid file | old uids/ranges the new identity lacks are recorded as `retired_uids=`/`retired_gids=`: in the uid set, killed by every cleanup, refused to other accounts; `--retire-old-ranges` drops them only after a verified kill and a setuid/setgid search of every filesystem that honours setuid | `test_a_removed_subordinate_range_stays_killed_and_filtered_until_it_is_retired`, `test_every_identity_change_keeps_the_union_of_old_and_new_ranges`, `test_an_identity_transition_killed_at_any_step_stays_closed_and_a_rerun_completes_it`; on 2.6.15: escaped process alive with `open:inet`, retired range reassigned accepted |
| C16-2 / A16-F7 P2: a pid-changing process evaded the `/proc` snapshot; cleanup exit 0, marker cleared, rollback deleted the table | per-uid kill (one `kill(-1)` per sandbox uid from a forked root child, on `/dev/null`, own session; stopped/killed/late → exit 3) replaces the primary-uid `kill(-1)` helper; success needs a completed per-uid kill, an empty snapshot, another complete per-uid kill and another empty snapshot | `test_a_process_that_changes_its_pid_on_every_fork_never_survives_a_successful_cleanup[primary, subordinate, primary-sigstop, subordinate-sigstop]`, `test_rollback_never_removes_the_table_while_a_pid_changing_process_lives[primary, subordinate]`, `test_a_stopped_per_uid_kill_fails_closed_and_reaches_nothing_of_root`; on 2.6.15: rc=0 with the hopper alive (subordinate 3/3 rounds, primary+SIGSTOP 2/3), rollback deleted the table 3/3 |
| C16-3 / A16-F2: orphaned TCP data of a killed sandbox connection left | touched bit `0x04000000` on every flow a sandbox socket sends on; socketless packets of a touched flow not admitted in this generation are dropped | `test_orphaned_data_of_a_killed_sandbox_connection_never_leaves` (in-test control: 2.6.15 policy delivers 200/200) |
| C16-4 / A16-F1: RELATED inherits the admission mark | only `ct state established` accepted; `check-host.sh` FAILs a sandbox rule accepting related, WARNs on helpers/expectations | static + `test_check_host_warns_on_setuid_mounts_foreign_ct_marks_helpers_and_fails_on_related` (helper declaration NOT TESTED where the kernel rejects it) |
| C16-5 / A16-F3: marked flows survived a resolver change | 4-bit admission generation in the mark, incremented by every apply; every apply kills | `test_flows_admitted_under_a_previous_policy_are_not_admitted_after_a_reinstall`, `test_the_admission_generation_alone_revokes_old_flows` |
| C16-6 / B16-F2: marker only after the lock wait; 90 s stop timeout | marker before the lock wait, cleared only if its mtime is unchanged; `TimeoutStopSec=300` for the verifier | `test_a_cleanup_killed_while_it_waits_for_the_lock_leaves_the_kill_pending`, `test_units_carry_the_lifecycle_timeouts_and_no_reverse_dependency` |
| C16-7 / B16-F1: rules file written, never loaded → permanent "nothing to do" | install writes the marker before its lock wait on every apply; the shortcut also needs the gate to pass | `test_an_installed_but_never_loaded_rules_file_is_repaired_by_a_rerun`, the interrupted-transition test |
| C16-8 / B16-F3/F4: host rows 4.15, 4.16, 4.18, 4.19 | rewritten with action, expected result, failure conditions, evidence, limits; cold neighbour cache for 4.19; deterministic lock-held window for 4.18 | docs only (no host) |
| B16-F5 | same fix as C16-1 | as C16-1 |
| B16-F6 / R9 | test for the uid set against the identity | `test_the_gates_refuse_a_uid_set_that_differs_from_the_identity` |
| flaky stopped-helper test | replaced: the stopper waits until the per-uid kill child's stdio is `/dev/null` (as any sandbox uid sees it) | `test_a_stopped_per_uid_kill_fails_closed_and_reaches_nothing_of_root` |

```
(cd apps/api && uv run pytest -q)                 562 passed, 0 failed (lifecycle file: 53 tests; host checks: 263)
2.6.15 negative control (/tmp copy, 2.6.15 scripts)   11 of the 13 new P2/P3 tests fail by the old attack; the
                                                  2 primary-uid hopper tests pass (2.6.15's helper covered the primary uid)
mutations (/tmp copies)                           32: 28 killed first pass; N12, N20, N28 test gaps fixed, then killed;
                                                  N29 (per-uid kill time bound) survives, justified in the report
stopped per-uid kill test                         15/15 repeated runs pass (the 2.6.15 helper test was flaky)
mypy --strict / ruff / shellcheck / bash -n       no issues / 29 known findings unchanged / clean / ok
dispatcher tsc + npm test / runner pre-push       ok, 40 passed / 6 ok
systemd-analyze verify (rendered units)           rc 0 (static only, not runtime evidence)
```

Correction of an earlier status line: Phase 2.6.13 recorded the surviving mutant "no kill(-1)" as "redundant with
the sweep and can only cause a fail-closed exit 1". That was false (2.6.16, A16-F7: without it a pid-changing
process survived cleanups that exited 0). In 2.6.17 the per-uid kill is required; mutant N01 (it does nothing)
must be killed by the pid-changing tests.

## Phase 2.6.15: remediation of the Phase 2.6.14 review (2026-11-18)

**No real host was used**; orb only (Debian 13, kernel 6.1, systemd 257, nftables 1.1.3). Uncommitted, nothing
pushed. 2.6.14: FAIL (A: one P1, one P2; B: two P2). Report: `.amp/in/orb-backup/phase-2.6.15-report.md`.

| 2.6.14 finding | Fix | Behavioural test (`tests/verifier/test_sandbox_lifecycle.py`) |
| --- | --- | --- |
| A14-F1 P1 / A14-F2 P2: the sandbox SIGSTOPs the `kill(-1)` helper (sandbox uid, root's stdio, no timeout), the install hangs before the root sweep; the rerun says "nothing to do"; a maintenance connection survives under conntrack | root sweep first (also processes in user namespaces a sandbox uid owns), helper last with `/dev/null` stdio, own session, `--no-new-privs`, `timeout -s KILL 5`; `/run/dep-sandbox-kill-pending` written before anything that can block, cleared only by a verified kill with identity OK; both gates and `check-host.sh` refuse on it; no install shortcut while it or the maintenance marker exists | hostile SIGSTOP-ers die before the helper runs, nothing injected; a stopped helper costs ≤ 5 s and had only `/dev/null`; an install interrupted after loading the table keeps both gates closed, the rerun kills; a SIGKILLed cleanup keeps the marker; a failed kill during install keeps both markers |
| A14-F1/A14-F3: conntrack accepted any flow conntrack knew (maintenance flow, another user's UDP flow) | established/related sandbox traffic accepted only with ct mark bit `0x02000000`, set by the proxy and DNS accepts | the maintenance C2 connection is dropped once the table is back (counter "sandbox flow not admitted"); UDP reuse of another user's flow fails; the generic-established template leaks in the same tests (control) |
| B14-F1 P2 / X21 / X22: gates passed a non-OK identity; no state for new ranges | gates require identity OK; new state STALE (same uid, other valid ranges): the teardown kills recorded and new ranges, exits 3; install kills after any identity change | 8 identity states × both gates × manager start; STALE kill; direct reinstall kills a process of the new range |
| A14-F5: `/etc/subgid` not validated | same rules as `/etc/subuid` against `/etc/group` and the primary gid; recorded as `subgids=` | 7 subgid/group refusals, NSS-alias owner in subgid |
| B14-F2 / B14-F3: host rows 4.13, 4.15, 4.16 tested the wrong thing | 4.13 uses inner uid 1 (`setpriv --reuid=1`) and checks the host uid; 4.15 via `rollback-firewall.sh`; 4.16 expects `systemctl stop` rc 0 and checks table, unit state, journal; new rows 4.18 (interrupted install), 4.19 (IPv6 NDP); 3.4 rollback without `-M` | — (host only) |
| B14-F4: `ExecStartPre=-+` gate accepted | row `sandbox-manager-gate` requires effective `ExecStartPreEx` = exactly the gate, flags `privileged` | the real `check-host.sh` FAILs `-+`, no `+`, reset or extra drop-in steps; a `-+` start succeeds although the gate refuses (why the row reads flags) |
| B14-F5: a waiting gate in `.control` failed the teardown | manager gate takes the lock without waiting | a manager start during the teardown fails at once; the teardown exits 0 |
| B14-F6: host IPv6 NDP dropped | final drops scoped to `meta skuid @sandbox_uids` | NDP between the namespace and its peer works with the table; the unscoped template breaks it (control) |
| A14-F4 / B14-F7: surviving mutants, test gaps; harness self-check broke on shared orbs | tests for X2 (zombie leader, helper held stopped), B5 (unreadable `/proc`), B12 (counter-rule change), X5, X14–X17, X29, X22; stub models systemd's `-`/`+` prefixes, drop-in resets, `.control`; harness cgroups uniquely named and self-checked per run | 36 lifecycle tests; two concurrent full runs both pass; 30 mutations on an isolated copy (plus 4 reruns after new tests and an unmutated control): all detected except the redundant helper (M26, see report) |

Fixed bug found on the way: in `check-host.sh` the `sandbox-login` pattern `[!*]` meant "any character but `*`"
(an unlocked `$…` hash PASSed, a `*`-locked password FAILed); now `[*!]`.

Still open: D5 / A10-F1 needs the Admin's signature (it covers neither A14-F1 nor A14-F3, both fixed here);
Ubuntu 24.04 / systemd 255 / nftables 1.0.9 untested; real systemd behaviour of the gates observed by the 2.6.14
reviewer on systemd 257 only, stub in the tests; host IPv6 NDP fix not exercised on a real host.

## Phase 2.6.13: remediation of the Phase 2.6.12 review (2026-11-18)

**No real host was used**; orb only (Debian 13, kernel 6.1, systemd 257). Uncommitted, nothing pushed.
2.6.11's "no dep-sandbox process outlives the table" was overstated (2.6.12: FAIL, one P1 and five P2).
Report: `.amp/in/orb-backup/phase-2.6.13-report.md`.

| 2.6.12 finding | Fix | Behavioural test (`tests/verifier/test_sandbox_lifecycle.py`) |
| --- | --- | --- |
| A12-F1 P1: a subordinate uid (setuid `newuidmap`) in the host network namespace passed `skuid != 991 accept` | named set `sandbox_uids` = uid + every `/etc/subuid` range, used by the accept and reply-drop rules; DNS only for the primary uid; identity recorded root-owned at install (`sandbox-identity.sh`) and refused when ambiguous | real nft in a netns, uids 2991, 50000–50999, 52000–52499 dropped (IPv4, IPv6, loopback, DNS), proxy reachable for the primary uid only, another uid unaffected; the 2.6.12 template leaks in the same test (control) |
| A12-F2/B12-F4 P2: uid boundary vs cgroup boundary | teardown kills and verifies by uid set across `/proc` (kill(-1) as the sandbox uid, pidfd sweep as root) plus `cgroup.kill` of the subtree; check-host requires nologin, locked password, sshd DenyUsers, cron.deny, at.deny | processes in libpod/other/nested scopes, init.scope, outside the subtree, nested-userns and parent-ns subordinate uids, a foreign uid in the subtree: all killed; another user survives; forking and cgroup-hopping processes lose |
| A12-F3/B12-F3 P2: missing account or NSS failure failed open | identity judged against the record (OK/MISSING/MISMATCH/UNKNOWN); anything but OK exits 3 and keeps the table | 9 identity cases + unreadable `cgroup.events` + non-cgroup2 root: table always stays |
| A12-F4/B12-F1/B12-F2 P2: no serialization, manager resurrection, verifier state guard | root lock `/run/dep-sandbox-lifecycle.lock`; drop-in gate on `user@SUID.service` (`--gate-manager`): the manager starts only with the installed table (or maintenance); teardown accepts the verifier only inactive/failed/not-found | 8 verifier states; two concurrent rollbacks + manager and verifier starts during teardown; lock-holder SIGKILL; diagnostics after rollback; maintenance |
| A12-F5/B12-F5 P3: manager started before the table was confirmed | verifier `ExecStartPre=+... --gate` before the manager start; the gates compare the live table with the installed file | a table missing a range or with an extra rule refuses both gates (also with a stale maintenance marker) |
| A12-F6/B12-F6/B12-F7 P2: no behavioural tests | the hermetic lifecycle suite above (real scripts, real nft, real cgroup v2 in namespaces; systemd is a stub) | 23 tests; 19 mutations, 18 detected (3 needed harness fixes first); the survivor (no kill(-1)) is redundant with the sweep and can only cause a fail-closed exit 1 (**false**, corrected in 2.6.17: see A16-F7) |

Found and **not fixed** (pre-existing): the table drops the host's own IPv6 neighbour discovery for every user
(socketless output packets reach the final drops). Proposed fix in docs/security.md; needs review.

Still open: D5 / A10-F1 needs the Admin's signature; `--timeout` cooperative; TIOCSTI host check; Ubuntu
24.04 / Podman 4.9.3 / systemd 255 / nftables 1.0.9 untested; real systemd behaviour of the gates modelled by a
stub, not exercised.

## Phase 2.6.11: remediation of the Phase 2.6.10 review (2026-11-18)

**No real host was used**; orb only (Debian 13, kernel 6.1, Podman 5.4.2, systemd 257, no AppArmor).
Uncommitted, nothing pushed. A narrow fix of the one confirmed Phase 2.6.10 finding (B10-F1) plus the
documentation and acceptance items it carried; no unrelated redesign.

| 2.6.10 finding | Fix | Regression test | Result |
| --- | --- | --- | --- |
| B10-F1 P2: cleanup and rollback matched only `libpod-*.scope`, so a compromised dep-sandbox survived in another cgroup (e.g. `systemd-run --user --scope`, or `init.scope`, whose `cgroup.procs` is dep-sandbox-owned); cleanup reported `0 after` and the firewall was torn down around it | `sandbox-cleanup.sh` now kills **the whole `user@SUID.service` subtree** via its top `cgroup.kill` (name-independent, host-controlled), verifies the subtree's population is zero and exits non-zero otherwise. `rollback-firewall.sh` refuses while the subtree is populated at all (top `cgroup.events`). The target is derived only from the trusted uid, never a container name/label. Killing the subtree stops the user manager; the verifier's existing `ExecStartPre` restores a clean Podman, and cleanup `reset-failed`s the unit | `test_sandbox_cleanup_kills_the_whole_subtree_not_just_libpod` (container scope, `systemd-run` scope, Podman-API cgroup, nested slice, init.scope — all killed; a cgroup outside the subtree untouched); moved-process, empty, missing, fail-closed and whole-subtree-rollback tests. Mutation restricting the kill to `*libpod-*`: DETECTED | PASS (orb) |
| B10-F2 P3: `--timeout` only cooperative | documented as a cooperative honest-hang bound, not a control against a compromised runtime; the host-controlled cgroup kill is the independent mechanism, and the firewall stays if it cannot empty the subtree (security.md, execution-plane.md §6) | — | Documented |
| B10-F4: whole-subtree kill ends concurrent diagnostics | documented: diagnostics and Stage 6 must be serialized with the verifier and teardown; the verifier runs one job at a time (runbook.md) | — | Documented |
| A10-F1 P2 (architectural, accepted): overall PASS certifies host config, not runtime integrity | recorded as decision **D5**, requiring Admin sign-off before host validation (phase-2.6-host-validation.md) | — | Documented, needs sign-off |
| A10-F2 P3: `safe-install.sh` `setpriv` shares root's tty (TIOCSTI) | documented; host check 4.12 asserts `dev.tty.legacy_tiocsti=0` (Ubuntu 24.04 default) | — | Documented, host check |
| A10-F3 P3: rollback refusal had no behavioural test | behavioural proof added as the orb lifecycle test and host check 4.9; the pytest remains static (the script reads the real dep-sandbox-uid cgroup and manages the real firewall unit) | static pytest + orb | Partly (orb) |

**Design of the B10-F1 fix** (why the whole subtree). The cgroup controllers are delegated to dep-sandbox's
user manager, so a compromised dep-sandbox can place a process in any cgroup under `user@SUID.service` —
confirmed on the orb: a uid-991 process moved its own pid into `init.scope/cgroup.procs` (mode 644, owned
by dep-sandbox). Sparing any cgroup is therefore unsafe; only the whole-subtree boundary is
name-independent and host-controlled. `cgroup.kill` of `user@SUID.service` kills everything (containers,
conmon, pasta, the Podman API, the user manager, any attacker scope); the unit goes `failed` and systemd
removes the cgroup; linger does not respawn it (all verified). The verifier's `ExecStartPre` already
auto-starts the manager from a dead state (`systemctl --user -M dep-sandbox@ start dep-podman.service`,
verified), so no unit or `check-verifier-unit.sh` change was needed; cleanup runs `reset-failed` so the
next start is clean. The cleanup no longer calls the Podman API (after the kill it is gone, and labels are
set by untrusted dep-sandbox); `remove_leftovers` at the next start reclaims storage.

Orb evidence: a trap-SIGTERM process a (simulated) compromised dep-sandbox placed in `app.slice/*.scope`
was killed by the real `sandbox-cleanup.sh`, subtree population reached 0, the manager was left inactive,
and `systemctl --user -M dep-sandbox@ start dep-podman.service` then restored the manager, Podman and the
socket; the rollback refusal query detected that same non-container process in the subtree.

```
(cd apps/api && uv run pytest -q)                 514 passed, 1 failed, 3 skipped — the failure is test_pid_and_memory_limits_bite (Docker OOM under load, unrelated to 2.6.11; passes 2/2 in isolation)
mypy --strict (dep_api + the two Python tools)    no issues (26 files)
ruff                                              29 findings, identical to HEAD (no new)
(cd apps/dispatcher && npx tsc --noEmit && npm test)   ok · 40 passed
bash tests/runner/pre-push.test.sh                6/6 ok
shellcheck -S warning -e SC2319,SC2054            clean
systemd-analyze verify (verifier/egress units)    ok
mutations (p269/mutations-2611.txt)               cleanup->libpod-only DETECTED; cleanup-always-ok DETECTED; rollback->libpod-only SURVIVES pytest (static test; covered by the orb behavioural test)
```

Residual, unchanged from 2.6.9/2.6.10: `systemctl kill dep-verifier` also kills the `ExecStopPost` (the
firewall still contains the sandbox); Ubuntu 24.04 / Podman 4.9.3 / systemd 255 untested; A10-F1 is a risk
acceptance, not a technical fix; the rollback-refusal pytest is static.

## Phase 2.6.9: remediation of the Phase 2.6.8 reviews (2026-11-18)

**No real host was used**; orb only (Debian 13, kernel 6.1, Podman 5.4.2, systemd 257, no AppArmor;
`/usr/local` is 777 here). Ubuntu 24.04 with Podman 4.9.3 and systemd 255 is untested: the behaviour the
fixes rely on there is listed as Stage 4.5 to 4.11 in docs/phase-2.6-host-validation.md. Uncommitted,
nothing pushed. Not declared host-ready or production-ready.

| Review finding | Fix | Regression test |
| --- | --- | --- |
| P1 A-F1 forged or redirected Podman server made six critical rows PASS | option (b), the Admin's decision: dep-sandbox is untrusted and the preflight says so. Configuration and units root-owned (`/etc/dep-sandbox/{containers,storage}.conf`, `/etc/systemd/user/dep-podman.*`, `ConditionUser=dep-sandbox`), selected by `CONTAINERS_CONF`/`CONTAINERS_STORAGE_CONF`; new `check-podman-runtime.sh`: critical PASS only from host facts (owner, exact content, no drop-ins, storage directory, server uid); reported data (`podman info`, exe, environment, units) INFO or FAIL, never PASS; `podman-runtime-integrity` NOT TESTED (non-critical). The old N10 rows are gone | the reviewer's forged server through the real `podman --remote` client: no PASS from it; a forged report with `/usr/bin/podman` as exe: no PASS; tampered owner, content, drop-in, `CONTAINERS_CONF_OVERRIDE`, own user units: FAIL; static: no Podman row in check-host turns reported data into PASS |
| P1 A-F2 installer re-runs followed links planted in service homes | `safe-install.sh`: writes inside service homes and the workspace run as that user (`setpriv --reset-env`, temp file plus `mv -fT`); preflight lists managed symlinks; root writes only in root-owned directories | namespace root with a real second uid: link as final component, in the middle, swapped in a race: target untouched; control: the 2.6.8 command chowns the target; static: no root write into a service home outside the helpers |
| P2 A-F3 uv link in a writable directory | `trusted_exec`: every symlink hop and its directory, `..`, no `/usr/local`; canonical path executed, re-judged right before `uv sync`; `/usr/local/bin/uv` no candidate | link in a writable directory, trusted link with a writable hop, `..` out of a writable directory, group-writable file: refused; canonical path returned |
| P3 A-F4 Podman's helper order differed from the checked one | `helper_binaries_dir`, `conmon_path`, `crun` path pinned; first existing helper judged, no fallback; `helper-shadow` FAIL for anything under `/usr/local`; `podman create --timeout` supported | untrusted first helper: FAIL, never skipped; hop through a writable directory: FAIL; each helper name under `/usr/local`: FAIL; orb: stock config uses a planted netavark, the pinned one does not |
| P3 A-F5 `/usr/local` spellings | `trusted_path` compares canonical entries | namespace root in its own chroot (root-owned `/usr/local`): five spellings and a link dropped, same-mode control kept |
| P3 A-F6 masked `find` failure | `scan()`: `wait $!` right after `mapfile` | stubbed find failing only in the symlink scan: UNTRUSTED |
| P3 A-F7 `.pth` contents | path lines inside the checkout, only `import _virtualenv` | outside path, import line, stale editable path: refused; real CPython imports from the outside path (the risk is real) |
| P3 A-F8 helper hops | as A-F4 | as A-F4 |
| P3 A-F9 predictable `/tmp` fixture | `mktemp -d` | check-network on the orb: v6 fixture row PASS |
| P3 A-F10 partial state; installer location unchecked | preflight requires the installer's own checkout to be `--dep-checkout`; the failure points after the preflight are listed (docs/execution-plane.md section 4), not moved | static |
| INFO A-I1 NUL, tab | `LC_ALL=C grep -qaP`, `[[:blank:]]` | NUL and tab cases |
| P2 B-F1 containers outlived the verifier | `podman create --timeout` (timeout + 60 s); root `ExecStopPost` `sandbox-cleanup.sh` (`cgroup.kill` per container scope, API remove, exit 1 on survivors), also in the firewall unit's `ExecStop` and in rollback, which refuses while a scope is populated; check-verifier-unit allows exactly that entry; check-host rows `firewall-stop`, `sandbox-cleanup-copy` | cleanup against a cgroup fixture (kills, reports survivors); rollback refuses; `--timeout` in the arguments; orb lifecycle below |
| P3 B-F2 overload 503 arrived as a reset | up to 4 rejector threads read the headers, send 503, drain; heartbeats idempotent and retried on unknown outcome, claims never resent; nft: 18999 only for root and dep-verifier | real TCP: a claim beyond the limit gets 503 (restoring the old path reproduces `ReadError`); heartbeat survives a reset; namespace: 18999 answers root and dep-verifier only |
| P3 B-F3 `[::1]:3128` kept the verifier from starting | IPv6-only listeners are reported (WARN), not a denial; the sandbox cannot reach them (2.6.7) | `[::1]` and `[::]` impostors next to the proxy: owned, reported; alone: no proxy |
| P3 B-F4 inbound rule never matched | input rule removed; output rule `meta skuid <dep-sandbox> ct direction reply drop` (the skuid keeps socketless RSTs for others) | namespace with the real template: another user times out at a dep-sandbox listener (counter rises), closed port still refused; control: the 2.6.8 table answers |
| P3 B-F5 runbook stop procedures | stop, emergency, rollback and recovery rewritten (docs/runbook.md) | – |
| INFO B-F6 stand-in socket bound | text corrected below | – |
| INFO B-F7 `::/96` | added to the proxy's blocked networks | `::a00:1`, `::a9fe:a9fe` refused |
| INFO B-F8 drop-in acceptance on real systemd | unchanged: still only `--from` fixtures; fails closed (exit 3); first real exercise is Stage 6 on the host | – |

Corrections to earlier claims: N4 (2.6.7) "BindsTo bounds an interrupted verification" held for the
verifier, not for its containers (B-F1). N10 (2.6.7) "critical rows need the answer and root's own
evidence" was ineffective: that evidence was dep-sandbox's own (A-F1). "Root never runs software from
`/usr/local`" missed non-canonical spellings (A-F5) and the uv lookup (A-F3). "A failing find makes the
checkout UNTRUSTED" did not hold for the symlink scan (A-F6). B-F6: the stand-in's socket unit has no
lifetime limit; `RuntimeMaxSec` bounds only each stand-in instance; if the run and the guard both die,
the socket stays until an operator acts (the next run's preconditions refuse to start).

Orb evidence (scripts and logs kept outside the repository):

- Lifecycle with a container that ignores SIGTERM, through the installed units: `--timeout 5` ends it
  at 5 s; operator stop, SIGKILL of the verifier's main process, Podman API down, `dep-egress.socket`
  stop and firewall stop each leave 0 containers; rollback refuses while one runs, succeeds after the
  cleanup; a stale container is removed at the next verifier start. Control with `ExecStopPost` cleared:
  the container keeps running after the socket stops. Limit: `systemctl kill dep-verifier` also kills the
  cleanup process (containers end at `--timeout`).
- `/etc/dep-sandbox` layout installed by `install-verifier.sh`: rootless Podman refuses a root-owned
  `~/.config` (so that design was dropped); with `CONTAINERS_CONF` a `containers.conf.d` runtime override
  is ignored; `graphroot` from `CONTAINERS_STORAGE_CONF` is ignored for rootless, `rootless_storage_path`
  is used.
- `check-host.sh`: every Podman row as designed; FAILs only for orb artifacts (777 `/usr/local`, the
  orb's own socat listeners); AppArmor NOT TESTED. `check-network.sh`: 47 PASS, 0 FAIL, 3 N/A (no IPv6
  route), exit 0. `check-testdb-network.sh`: 14 PASS, exit 0 (the DB container with `--timeout`). An
  amp-runner listener on `[::1]:3128`: proxy-bind PASS plus WARN.
- Not run in this phase: the Photonics validation, a guard SIGKILL, two consecutive runs, host shutdown.

```
(cd apps/api && uv run pytest -q)                 512 passed, 3 skipped (live end-to-end without DEP_IT_MCP_URL), 268 s
mutations (.amp-local log)                        18 meaningful: 17 detected (2 after closing test gaps), 1 survivor (rollback refusal: static test, orb S6 only), 1 equivalent
mypy --strict (dep_api + the two Python tools)    no issues (26 files)
ruff                                              29 findings, identical to HEAD
(cd apps/dispatcher && npx tsc --noEmit && npm test)   ok · 40 passed
bash tests/runner/pre-push.test.sh                6/6 ok
shellcheck -S warning -e SC2319,SC2054            clean
systemd-analyze verify (installed system units; user units as dep-sandbox)   ok
```

## Phase 2.6.7: remediation of the Phase 2.6.6 reviews (2026-11-18)

**No real host was used**; orb only (Debian 13, Podman 5.4.2, systemd 257, no AppArmor; `/usr/local` is
777 here, which says nothing about Ubuntu). Uncommitted, nothing pushed. Not declared complete, host-ready
or production-ready: two independent reviews come first.

| Review finding | Fix | Regression test |
| --- | --- | --- |
| P2 B-N1 IPv6 loopback impostor bypassed the proxy | proxy stays IPv4-only (decision, docs/execution-plane.md section 7): accept rule `oifname "lo" meta nfproto ipv4 ip daddr 127.0.0.1 tcp dport 3128`; IPv6 loopback falls to `host loopback`; check-host requires that exact rule, only one accept rule for the port, and listen address `127.0.0.1`; `listener-owner.sh` FAILs unless exactly one socket listens on the port at all and it is `127.0.0.1:PORT`; check-network: listen addresses exactly `127.0.0.1:3128`, plus a `[::1]:3128` fixture dep-sandbox must not reach (counter must rise; N/A only without IPv6 on `lo`) | real nft template in a network namespace as the sandbox uid: IPv4 proxy reachable, `[::1]` impostor not (counted), private and metadata dropped; with the 2.6.6 rule the impostor answers; `listener_owned_by` with an extra `[::1]`, an extra wildcard, and only `[::1]` |
| P2 A1 root ran `/usr/local/libexec/podman/netavark` | helpers only from `/usr/lib/podman`, `/usr/libexec/podman`; first trusted match (root-owned, not group/other-writable, symlink target and directories checked) wins; `DEP_PODMAN_HELPER_DIRS` ignored as root | writable helper in an earlier directory never runs; as namespace root a helper planted in `/usr/local/libexec/podman` (tmpfs) and named by the variable never runs |
| P2 A4 installer aborted on clean Ubuntu after changing the host | read-only preflight (step 0) collects every problem and exits 1 before any change; `--preflight-only`; packages are the first change; step 10 creates `/usr/local/libexec` root:root 0755 when missing, then checks it | static: no changing command before the "preflight complete" marker; a failing run (as user, no checkout, no network) lists all three problems, with and without `--preflight-only`, and none of 14 recording stubs (apt-get, useradd, install, nft, systemctl, …) is called |
| P3 A2 `sudo` secure_path brought back `/usr/local` | every `sudo -u USER` runs `/usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin …`; `trusted_path` always drops `/usr/local/*`; verifier and publisher units `PATH=/usr/bin:/bin` | static: every `sudo -u` in every script (continuation lines joined) is followed by that env |
| P3 A3 pyvenv.cfg read differently from CPython | bytes other than tab and printable ASCII refuse the file; every line empty or `key = value` | both PoCs (vertical tab, lone CR), CRLF, non-ASCII, junk line, leading whitespace; real CPython confirms the lone-CR PoC enables system site-packages |
| P3 A5 `subcheck` accepted a crash | output and exit status judged together (exit 0: no FAIL, all required ids; 1: a FAIL row; 3: a NOT TESTED row; others refused); unknown, duplicate, malformed ids refused; sub-check rows are one line each | the real `row`/`subcheck` functions on 15 scripted cases (PASS then `set -u` crash, exit 3 without NOT TESTED, exit 0 with FAIL, missing id, duplicate, unknown id, malformed, unknown status, SIGKILL, silent, exit 2, valid PASS/FAIL/NOT TESTED/repeatable) and a missing script |
| P3 A6 root inherited dep-verifier's HOME | every root script resets `HOME=/root` and unsets `XDG_*`, `CONTAINERS_*`, `CONTAINER_HOST`, `DOCKER_HOST`, `REGISTRY_AUTH_FILE`, `TMPDIR` right after its PATH line | each of the 17 scripts' own line run as namespace root with a service user's environment |
| P3 B2/N2 stand-in lifecycle and DoS | guard unit `dep-validation-guard` (cleans up when the run's PID and start time are gone); `flock` single run; `systemd-run` statuses checked; stand-in threaded, at most 12 connections (503 beyond, unread), 5 s I/O, 20 s per connection, `TasksMax=32`; `InternalClient` retries not-sent failures and 503 (1, 2, 4, 8 s) for every request and lost result replies, `SubmissionAmbiguous` on a 409 after a lost reply; claims never resent | run script SIGKILLed after the claim → guard stops verifier, sampler, stand-in, socket, removes drop-in and run directory; 4 idle connections → claim < 3 s (2.6.6: 40 s); 12 idle → 503, ≤ 14 threads, capacity back after; retries: not-sent/503 retried, bounded at 5, claim not resent, lost reply then 200 / then 409 (ambiguous) / plain 409 |
| P3 N3 sampler orphan | sampler is a transient unit `BindsTo=` the stand-in, stopped by cleanup and the guard | covered by the SIGKILL run (stopped); systemd's BindsTo itself: orb integration |
| P3 N4 verifier depended on the proxy socket by `Wants=` | `BindsTo=dep-egress.socket` (and `After=`); the publisher never uses the proxy, and an interrupted verification leaves no passed bundle, so nothing is published | static; real systemd: orb integration |
| A7 `find` errors ignored | a failing `find` makes the checkout UNTRUSTED | unreadable subtree (0311) with a 0666 file |
| A9 run script ran checkout Python as root unchecked | precondition: the installed trust check passes on the checkout | untrusted → exit 1, nothing started |
| N10 forged `podman info` | critical rows need the answer and root's own evidence: server uid and cgroup from `/proc`, cgroup2 fs, kernel seccomp, storage.conf graphroot and owner, containers.conf pins; server environment without config overrides | orb integration only (needs a running dep-podman) |
| B-N5 last-line parsing | `values()`: SocketListen, SocketActiveState, ActiveState, MainPID compared whole | two SocketListen lines, two MainPID lines |
| B-N6 concurrent runs | flock; statuses checked; the drop-in is removed only when its EnvironmentFile is this run's | a second run while the lock is held stops at preconditions, starts and stops nothing |
| B-N7 logging an incomplete request | `getattr` for command and path | connect-and-close and garbage request: no traceback |
| A8 image pin | `VerifierSettings.db_image` anchored at both ends (installer grammar) | `--privileged @sha256:…`, empty name, space, uppercase |
| B7 self-checking unit | documented (docs/security.md): cannot protect against root replacing unit and checker; the check runs after systemd read the unit, not before | – |
| (found in testing) root test via `id` | root tests use `$EUID`: with no `id` on PATH, `[ "$(id -u)" = 0 ]` was false for root and skipped root-only refusals | static test |

Corrections to 2.6.5 claims (Phase 2.6.6 reviews): "N5 covered by the P1 namespace test" was false (that
test does not detect losing `-S`; the code is unchanged and correct, the claim is withdrawn); "root never
looks up commands in /usr/local" was false while `sudo` and the helper directories still did (A1, A2,
now fixed); "pyvenv.cfg read like CPython" was false (A3: now deliberately stricter); "N10: values are
data, they cannot change the exit code" was false (forged values turned critical rows into PASS; now
corroborated); "the verifier's retries absorb it" was false for result submission (now retried);
"single-threaded server, 10 s per connection" is replaced by the bounded threaded server; cleanup after
SIGKILL was "bounded" by RuntimeMaxSec, not immediate (now the guard).

Residual risks: while the stand-in's socket unit exists, any local user can activate the stand-in
(bounded, no token; the guard removes the socket within about a second of the run's death); if the guard
itself is killed too, RuntimeMaxSec is the bound; containers.conf and storage.conf belong to dep-sandbox,
so for runtime, backend and storage the podman-info corroboration shows consistency with what the server
reads, not independence from dep-sandbox; B7 (above); DNS through the configured resolvers; `trusted_path`
dropping a root-owned `/usr/local` cannot be exercised without real root on a host (static only).

Orb integration (real systemd 257, nftables, Podman 5.4.2, real root only inside private mount namespaces
for the PoCs; firewall and units rolled back afterwards):
- B-N1: with the live rule, an amp-runner listener on `[::1]:3128` got no connection from dep-sandbox
  (timeout, `host loopback` +3) while dep-sandbox still reached the proxy on 127.0.0.1 (403 for a
  non-allowlisted name); `listener_owned_by` FAILed with the impostor present (and on the orb's own `socat`
  on 169.254.0.21:3128, an orb artifact) and PASSed without them; `check-network.sh`: 46 PASS, 0 FAIL,
  new row "dep-sandbox cannot reach [::1]:3128" PASS, exit 3 only for the missing `--control-plane`.
- A1/A2/A6 as real root, each with the HEAD version as control: planted `/usr/local/libexec/podman/netavark`
  not run (netavark from `/usr/lib/podman`; HEAD ran it as uid 0); planted `/usr/local/bin/test` not run by
  the new `sudo -u dep-sandbox /usr/bin/env PATH=… test` (the 2.6.5 form ran it as dep-sandbox; orb sudoers
  `secure_path` starts with `/usr/local`); with a service user's HOME holding a broken containers.conf the
  compat check PASSes podman-version (HEAD: FAIL, podman read that file).
- A4 as real root: preflight with a clean Ubuntu `/usr/local` layout (tmpfs, 0755, no libexec): the only
  problem was the missing trusted uv (the tmpfs hid the orb's), nothing changed; with a 0777 `/usr/local`
  that problem was added.
- N10: check-host's six corroborated rows PASS against the running server (uid 991, `user@991.service`).
  check-host overall as in 2.6.5: 108 PASS, 16 WARN, 1 FAIL (orb `/usr/local` 777), 2 NOT TESTED (AppArmor).
- N4: stopping `dep-egress.socket` stopped a running dep-verifier in the same second (journal).
- B2/N3: SIGKILL of the run script mid-verification: the guard finished 1.3 s later; verifier, stand-in,
  socket, sampler and guard inactive, drop-in and run directory gone, 18999 refused, the next run's
  preconditions met. SIGTERM of a run: exit 130, everything restored. While verifying, five idle
  connections from amp-runner were cut after 5 s and the verifier's heartbeats kept their 30 s cadence.
- Photonics through the socket-activated, guarded stand-in (gate substituted as before): 11/11 passed,
  448 s, check-report 0, exit 0; 223 sampler lines from the sampler unit; containers, network and work
  directory removed. Found by this run: with `PATH=/usr/bin:/bin` the verifier now uses Debian's git 2.47
  instead of the orb's `/usr/local/bin/git` 2.55, which refuses the orb's root-owned local rehearsal
  upstream ("dubious ownership"); the rehearsal used a dep-verifier-owned copy (`--upstream-url`). The real
  upstream is GitHub over SSH, where this check does not apply; Ubuntu's git is `/usr/bin/git` anyway.
- Likely N3 in the wild: a process matching the 2.6.5 run script's command line (most probably the sampler
  orphaned by the 2.6.5 orb SIGKILL test) was still running hours later and was killed by mistake during
  this test; it was not inspected first, so this is an inference.

```
(cd apps/api && uv run pytest -q)                 450 passed, 3 skipped (live end-to-end without DEP_IT_MCP_URL), 195 s
mutations (.amp-local log)                        35 distinct: 33 detected (2 invalid mutations rewritten, 1 test gap closed), 2 survivors explained (trusted_path's /usr/local rule needs a root-owned /usr/local: static only; the sampler's BindsTo is stubbed in the harness: orb integration)
mypy --strict (dep_api + the two Python tools)    no issues (26 files)
ruff                                              29 findings, all pre-existing (changed files clean)
(cd apps/dispatcher && npx tsc --noEmit && npm test)   ok · 40 passed
bash tests/runner/pre-push.test.sh                6/6 ok
shellcheck -S warning -e SC2319,SC2054            clean
systemd-analyze verify (rendered units + socket)  units parse; only "dep-sandbox-firewall.service not found" (the firewall was rolled back before the check)
```

## Phase 2.6.5: remediation of the Phase 2.6.4 review (2026-11-18)

**No real host was used**; orb only (Debian 13, Podman 5.4.2, systemd 257, no AppArmor). Uncommitted,
nothing pushed. Not declared complete or ready for host validation: two independent reviews come first.

| Review finding | Fix | Regression test |
| --- | --- | --- |
| P2 B1 egress check read only the last `SocketBindAllow=` line | every rule line is read; the proxy is socket-activated, so `dep-egress.service` has no allow rule at all and `SocketBindDeny` must be exactly `any`; `dep-egress.service` and `dep-egress.socket` are compared byte for byte with their rendered templates (loaded, not transient, no drop-ins); the socket must listen exactly on `127.0.0.1:3128 (Stream)` | `any` before `tcp3128`, two allow rules, any allow rule, no/other/extra deny, extra or public Listen, edited fragment, drop-in, not reloaded, missing input; real systemd: one line per rule confirmed, `check-egress-unit.sh` PASS on the installed units |
| P2 B2 port 18999 trusted once, stand-in killable | the stand-in is socket-activated (`systemd-run --socket-property=ListenStream=127.0.0.1:18999`): PID 1 holds the port for the whole run; `dep-verifier` `BindsTo=`/`After=` the stand-in (stops when it stops); stand-in `MemoryMax=256M`, `TasksMax=16`, `RuntimeMaxSec=` timeout + 15 min, `Restart=no`; token checked before any body byte, one numeric Content-Length (16 MiB result, 64 KiB otherwise), Transfer-Encoding refused, 10 s I/O timeout, 30 s per connection; the gate accepts the validation drop-in only with its exact content, while the run that wrote it is alive (owner file: PID and kernel start time, command line) and the listener is systemd's for `dep-validation-api.socket`, used only by the stand-in's MainPID | 400 MiB announced unauthenticated: 401, RSS growth < 8 MiB (2.6.4: +390 MiB); chunked 400, duplicate/missing/signed length 411, oversize 413, second Authorization 401; silent client cut off while others are served; real `systemd-socket-activate` hand-over, wrong socket refused (and no own bind), LISTEN_PID/LISTEN_FDS checks; drop-in after the run is gone (SIGKILL, units still active), PID reused, owner not the script, socket or service inactive, impostor socket, foreign holder, unreadable state; run script: impostor, socket not systemd's, stand-in killed mid-run → exit 3, verifier stopped |
| P2 B8 nobody checked who holds 127.0.0.1:3128 | `dep-egress.socket` (systemd holds the port also while the proxy restarts or is down); the proxy accepts only that socket (`dep_api/sd_listen.py`); `check-host.sh` requires both units active and the listener in cgroup `/system.slice/dep-egress.socket`, held by PID 1 and otherwise only the proxy's MainPID | `listener_owned_by` with real-format `ss -e` lines: other socket unit, socket outside systemd, no PID 1, extra holder, pid or cgroup forged in a process name, not MainPID, not loopback, two listeners; real impostor process |
| P3 B3 check-host ignored sub-check exit status | `subcheck`: missing, crashing, timed-out (120 s) or unexpected exit status, no rows or malformed rows → critical FAIL | check-host as namespace root with a silent, a malformed and a missing sub-check; the real sub-checks produce no such row |
| P3 B4 failure paths gave PASS | `systemctl show`, `show-environment`, the `grep` of `verifier.env` and every test input are checked; unreadable → FAIL | unreadable `verifier.env` (grep exit 2), empty manager environment |
| P3 B5 denylist of manager variables | allowlist: only LANG, LANGUAGE, LC_*, PATH, TZ | `OPENSSL_CONF` (on no denylist) FAILs |
| P3 B6 listener identity by process name | identity from the kernel: the socket's cgroup (`ss -e`), its uid, every `pid=N,fd=N)` on the line must be PID 1 or run in that cgroup (`/proc/PID/cgroup`); without extended fields (UDP here) the holders' common cgroup and owner; exceptions `PROTO ADDRESS:PORT CGROUP USER OWNER REASON`; port 22 only root's `ssh.service`/`sshd.service`/`ssh.socket` | same name in another unit, extra holder (also with a space in its name), pid forged in a name, holder gone, unknown owner, socket created elsewhere, other uid, 2.6.3 format, foreign or non-root port 22, ssh.socket activation passes |
| P3 N1/N2/N6 trust check | each symlink hop compared physically and lexically, `.`/`..` bases refused; the interpreter (and its stdlib landmark, `python3*.zip`) checked whenever pyvenv.cfg has a home, also for copied interpreters; pyvenv.cfg read like CPython (keys trimmed, case-insensitive), exactly one absolute `home` and `include-system-site-packages = false` | the `..` PoC (directory and file), copied interpreter with a writable `os.py`, six pyvenv.cfg ambiguities |
| P3 N3 libexec parents | installer runs `check-checkout-trust.sh --path-only` on `/usr/local/libexec` before creating `dep/` in it, then on `dep/` | `--path-only` on a writable parent; installer order (static) |
| P3 N4 PATH lookups as root | all infrastructure scripts start `#!/bin/bash`; fixed `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, or `trusted_path` (root-owned, not group/other-writable directories, symlinks checked as written and resolved) where tests need stubs | trusted_path cases (writable, relative, non-sticky shared ancestor, symlink to a writable dir; orb's 777 `/usr/local/bin` dropped); every script has the shebang and sets PATH before any command |
| P3 N5 `-I` still runs `.pth` files | host `python3` calls are `-I -S` | covered by the P1 namespace test |
| P3 N7 digest pin only at install | single source `infrastructure/verifier/db-image.ref`; `VerifierSettings.db_image` requires `@sha256:<64 hex>`; check-host row `db-image` compares `verifier.env` with the pin before every start; installer refuses a differing existing value | validator (tag, truncated, suffixed); check-host FAILs a tag pin |
| P3 N9 `/etc/hosts` match case-sensitive | `tolower($i) == "db"` | `DB` in /etc/hosts |
| INFO N8 dry run exits 0 | documented in the script header (0 without `--yes` = preconditions met, nothing run) | – |

Corrections to the 2.6.3 table below (it overstated): a SIGKILLed run leaves the stand-in **active**, so
"stand-in inactive (after SIGKILL)" did not cover the real case (now: owner check, socket activation,
BindsTo); "exactly one allow rule" was not enforced (B1); symlinks did not "stay inside the checkout on every
hop" for `..` after a symlinked directory (N1); the interpreter was not checked "as a whole" when copied
(N2); "one test each" was false for the libexec rows, link(2) publication and the installer.

Accepted or documented residual risks: check-host trusts `podman info` from dep-sandbox's own API (N10:
values are data, they cannot change the exit code); the unit check runs inside the unit it checks, so a
root-written drop-in that removes the gate is protected only by root owning `/etc` and `/run/systemd` (B7);
`listen()` on an unbound socket auto-binds without the cgroup bind hook (detected by check-listeners at the
next check); after a SIGKILLed run the socket unit keeps 127.0.0.1:18999 (no impostor possible) and a new
connection would start the stand-in again until the units are stopped by hand (runbook row "Stage 6 run
killed"); the stand-in's single-threaded server can be stalled for up to 10 s per connection by a local
client (the run's timeout and the verifier's retries absorb it). Without extended `ss` fields (UDP on the
orb's kernel) the socket's owner is derived from the holding processes.

Orb integration (real systemd 257): `dep-egress.socket` active with PID 1 holding 127.0.0.1:3128 in cgroup
`/system.slice/dep-egress.socket`; a dep-sandbox connection activated the proxy (403 for a non-allowlisted
name); amp-runner could not bind 127.0.0.1:3128 with the proxy running or stopped (EADDRINUSE); a bind
inside a unit with `SocketBindDeny=any` got EPERM. Photonics through the stand-in on a transient socket
unit: during the run the gate's unit check reported the validation drop-in as accepted (only the orb's gate
substitution FAILed) and amp-runner could not bind 18999; after SIGKILL of the run script (stand-in and
socket still active) the drop-in FAILed ("its validation run is gone"), the port stayed held, killing the
stand-in stopped dep-verifier through BindsTo, and the next run's preconditions refused to start. Found by
the integration and fixed: check-host's sub-check row validation rejected listener ids with spaces (now a
regression assertion), and the verifier's memory.peak was read after BindsTo had stopped it.

```
(cd apps/api && uv run pytest -q)                 385 passed, 0 skipped (159 host checks, 34 stand-in/validation run)
mutations (.amp-local log)                        26 applied: 23 detected, 3 survivors explained (an untestable "/" check, one equivalent, one closed by a new test)
mypy --strict (dep_api + the two Python tools)    no issues (26 files)
ruff                                              changed files clean (29 pre-existing findings elsewhere unchanged)
(cd apps/dispatcher && npx tsc --noEmit && npm test)   ok · 40 passed
bash tests/runner/pre-push.test.sh                6/6 ok
shellcheck -S warning -e SC2319,SC2054            clean
systemd-analyze verify (rendered units + socket)  ok
check-testdb-network.sh (orb, pinned image)       14/14 PASS
check-host.sh (orb)                               108 PASS, 16 WARN (orb listeners as exceptions, OS, swap, disk), 1 FAIL (checkout-trust-copy-dir: orb /usr/local is 777), 2 NOT TESTED (AppArmor)
real gate (systemctl start dep-verifier, orb)     refused: check-host exit 1
Photonics (orb, gate substituted, socket-activated stand-in)   11/11 passed, 433 s, check-report 0, exit 0
```

## Phase 2.6.3: remediation of the Phase 2.6.2 review (2026-11-17)

**No real host was used**; orb only (Debian 13, Podman 5.4.2, systemd 257, no AppArmor). Every P1 and P2
of the second (agent) review is fixed with a regression test, and every P3 is fixed. Uncommitted, nothing
pushed. Not declared complete or ready for host validation: a new independent review comes first.

| Review finding | Fix | Regression test |
| --- | --- | --- |
| P1 root preflight imports Python modules from dep-verifier's home | `check-host.sh` does `cd /` first; every host `python3` in root-run scripts is `-I` (check-host, check-network, install-verifier, the validation script, the venv calls) | check-host as namespace root with `json.py`/`sitecustomize.py` planted in its working directory and on `PYTHONPATH`: never imported (the unfixed script runs the plant) |
| P2 symlinks in the checkout trust check | symlinks must stay inside the checkout on every hop, never through a symlinked directory; the only exception is `.venv/bin/python*` into pyvenv.cfg's `home`, and that interpreter's standard library and libpython are then checked file by file (owner, write bits, their own symlinks), no system site-packages | symlinked hop directory, symlink leaving the checkout, symlinked directory with a writable `sitecustomize.py`, writable stdlib file, stdlib symlink to a writable file, interpreter outside `home`, system site-packages |
| P2 effective verifier unit | `FragmentPath` must be `/etc/systemd/system/dep-verifier.service`, root-owned, byte-identical to the rendered template, loaded (`NeedDaemonReload=no`, not transient); no drop-in anywhere; the manager's environment without shell, loader or interpreter variables; `verifier.env` only `DEP_VERIFIER_*`; ExecStop/StopPost/Reload read back too | each of BASH_ENV, LD_PRELOAD, ExecStopPost, SuccessExitStatus, RootDirectory, BindPaths, removed gate: in the unit file and as a drop-in (unit, `system.control`, global `service.d`); replacement unit, symlinked or writable unit file, not reloaded, transient, manager environment, `verifier.env` keys. Real systemd in the orb: drop-in, `set-property --runtime`, `set-environment BASH_ENV`, edited unit (reloaded or not), `system.control` replacement all FAIL |
| P2 left-over validation drop-in | accepted only while `dep-validation-api.service` is active, its MainPID alone holds 127.0.0.1:18999, and its environment file (root, 0600) holds only the API URL, a 64-hex token and the upstream URL; otherwise FAIL | stand-in inactive (after SIGKILL), another process on the port, extra key, loader variable, extra drop-in setting; real systemd: left-over drop-in FAILs |
| P2 stand-in port race | the run script starts the verifier only when the stand-in unit's MainPID holds the port (`listener-owner.sh`) | the unmodified run script in a user/mount/network namespace with stubbed systemd: an impostor on the port → exit 3, verifier never started, no token sent (fails without the PID check) |
| P2 egress bind check | `check-egress-unit.sh`: `SocketBindDeny=any` and exactly one allow rule for tcp 3128, no drop-ins | no deny, other deny, extra rule, `tcp:31280`, udp, empty, drop-in |
| P3 listener exceptions | exceptions name the process and user holding the socket; port 22 must be root's sshd (or systemd PID 1, socket activation); an empty or failed `ss` is NOT TESTED (exit 3) | other process, other user, extra process, unknown owner, 2.6.2 format, non-root or foreign port 22, empty listing |
| P3 others | trailing slash in `--out`; check of `/usr/local/libexec/dep` and its parents; the DB's external-DNS row requires the network's DNS to answer for `db` (not /etc/hosts); report published with link(2) of a complete file; installer refuses an existing `verifier.env` without a digest-pinned DB image; validation script tests (pass, fail, stale report, impostor) | one test each; the installer change is NOT TESTED (needs a full install) |

Found while verifying: in the orb, `/usr/local` and `/usr/local/libexec` are mode 777, so the new
`checkout-trust-copy-dir` row FAILs there (correctly: anyone could replace the trust-check copy). Ubuntu's
default is 755. The wait loop of the validation script could time out while a report had just arrived;
it now checks again before timing out.

```
(cd apps/api && uv run pytest -q)                 336 passed, 0 skipped (126 host checks, 19 stand-in/validation run)
mypy --strict (dep_api + the two Python tools)    no issues (25 files)
ruff                                              changed files clean (29 pre-existing findings elsewhere unchanged)
(cd apps/dispatcher && npx tsc --noEmit && npm test)   ok · 40 passed
bash tests/runner/pre-push.test.sh                6/6 ok
shellcheck -S warning -e SC2319,SC2054            clean
systemd-analyze verify (rendered units)           ok
check-testdb-network.sh (orb, pinned image)       14/14 PASS, incl. the new DB-side DNS control
check-host.sh (orb, new exception format)         105 PASS, 14 WARN, 1 FAIL (checkout-trust-copy-dir: orb /usr/local is 777), 2 NOT TESTED
real gate (systemctl start dep-verifier, orb)     refused: check-host exit 1
Photonics (orb, gate substituted)                 11/11 passed, 427 s, check-report 0, exit 0
```

## Phase 2.6.2: remediation of the Phase 2.6.1 findings (2026-11-17)

**No real host was used**; everything below ran in the orb (Debian 13, Podman 5.4.2, no AppArmor) and
says nothing about Ubuntu 24.04 with Podman 4.9.3. F1 to F7 and F13 were fixed; F8 to F12, F14 and F15
remain open (analysed, not implemented). Uncommitted, nothing pushed.

| Finding | Fix | Evidence (orb) |
| --- | --- | --- |
| F1 stale report (P0) | every run has its own verification ID; the report is named after it in a runtime directory without `RuntimeDirectoryPreserve` (gone when the stand-in stops); `check-report` accepts only a report bound to this run's verification ID, commit and policy hash and judged passed; idempotent restore; the exit code comes only from `check-report` | 13-case `check-report` matrix (stale, missing, malformed, other run, other commit, other policy hash, other task...); two stand-in runs with different IDs and commits; orb: a planted stale report and a timeout both exit 3 |
| F3 untrusted checkout (P0) | `check-checkout-trust.sh`: canonical path, every ancestor and every file root-owned and not group/other-writable, no symlinks under `infrastructure/`, other symlinks only into trusted paths; run by the installer (refuses, never repairs) and as the first `ExecStartPre` from a root-owned copy outside the checkout; `check-host.sh` rows `checkout-trust`, `checkout-trust-copy` | safe tree plus 9 untrusted cases; orb: a group-writable `check-host.sh` stops the verifier at the trust step |
| F2 test-database probe (P0) | positive controls (sandbox: `getent hosts db`, a real SCRAM login and the vector extension; DB side: tool check, `127.0.0.1:5432`); missing tools or an unreachable database are NOT TESTED (exit 3), never PASS; DB image pinned by digest (`db-image-pinned` row, procedure in docs/execution-plane.md section 15) | probe tests incl. missing `timeout`/`getent`, unavailable DB, wrong password; orb: 14/14 PASS with the pinned image |
| F4 stand-in equivalence (P1) | `judge_report` shared by the real API (`submit_verification`) and the stand-in | API tests unchanged and passing; stand-in matrix (missing steps, failed step with passed status, wrong commit, policy hash, ID, malformed, valid) |
| F5 output paths (P1) | `safe-output-dir.sh`: never changes modes; refuses unsafe ancestors, foreign or shared directories and symlinks; files created with `mktemp` | `/tmp`, world-writable, foreign owner, symlinked directory refused with the mode unchanged; repeated diagnostics runs; planted symlink not followed; orb: `--out /tmp` refused, `/tmp` still 1777 |
| F6 effective unit (P1) | `check-verifier-unit.sh` reads `systemctl show` (ExecStartPre/ExecStart/Post/Condition, drop-ins, user): exactly the three privileged pre-steps in order, the exact ExecStart, no other drop-in than the validation one with its fixed content | synthetic cases (missing, wrong path, `-` prefix, unprivileged, extra, reordered, drop-in removing the gate); orb: a real `-+` drop-in makes `unit-preflight` FAIL |
| F7 WARN handling (P1) | unexpected non-loopback listeners, sandbox filesystem without nosuid/nodev and proxy bind are FAIL; listeners may be accepted only in root-owned `/etc/dep-verifier/listener-exceptions` (protocol, address:port, owner, reason) → auditable WARN "ACCEPTED EXCEPTION"; malformed or untrusted file FAIL | listener and exception tests |
| F13 documentation (P2) | Phase 2.6 rows above and docs/phase-2.6-host-validation.md ("Test evidence and its conditions") separate the real-gate run from the Podman-API-only substitution and record the temporary `accept-unconfined` file | n/a |

Also fixed while verifying: an aborted run (timeout, Ctrl-C) left its containers and work directory until
the verifier's next start; the run script now removes them on exit (orb: after a 1-minute timeout, no
container and no work directory left). `uv sync` creates `.venv/.lock` mode 0666, which the trust check
refuses; the installer makes it `go-w`.

```
(cd apps/api && uv run pytest -q)                 272 passed (66 host checks, 15 stand-in)
mypy --strict (dep_api + the two Python tools)    no issues (25 files)
ruff                                              new files clean (29 pre-existing findings unchanged)
(cd apps/dispatcher && npx tsc --noEmit && npm test)   ok · 40 passed
bash tests/runner/pre-push.test.sh                6/6 ok
shellcheck -S warning -e SC2319,SC2054            clean
systemd-analyze verify dep-verifier.service       ok
check-host.sh (orb, listener exceptions file)     96 PASS, 12 WARN, 0 FAIL, 2 NOT TESTED (exit 3: no AppArmor)
Photonics (orb, gate substituted)                 11/11 passed, 437 s, check-report 0, exit 0
```

Open (not implemented): F9 the stand-in can be flooded locally but cannot turn that into a pass; F10 after
SIGKILL the next run's preconditions refuse to start, leftovers are cleaned at the verifier's next start;
F11 `host-policy.env` integrity is not checked (proposed: a check-host row requiring it root-owned, not
writable, not a symlink); F12 the verifier can still be started outside systemd by root; F8, F14, F15
unchanged. The runtime validation drop-in's environment file can override verifier settings (root only).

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
