# Sandbox seccomp profile

`dep-sandbox.json` is passed to every DEP sandbox container (`DEP_VERIFIER_SECCOMP_PROFILE`, installed to
`/etc/dep-verifier/seccomp.json`). It is the container runtime's maintained default profile with a short
list of additional denials; see `derive.py` for the exact changes and docs/execution-plane.md, "Seccomp",
for the reasons and test results.

Base: `/usr/share/containers/seccomp.json` from `containers-common` 0.62.2 (Debian 13 package
`golang-github-containers-common` 0.62.2+ds1-2), sha256
`a37993729fdc03beeb0f00c5e31954a1a4412f7624d4672258ac6f5bd44a0ccb`. Ubuntu 24.04 ships an older
containers-common; the derived profile only removes permissions relative to its base, so using it there
is at least as strict for the listed syscalls, but must still be validated with `check-sandbox.sh` and a
Photonics verification on the target.

Regenerate (after a containers-common upgrade, on the target host):

    python3 derive.py /usr/share/containers/seccomp.json dep-sandbox.json
    git diff dep-sandbox.json      # review: only the DEP rules at the end and removed names may change
