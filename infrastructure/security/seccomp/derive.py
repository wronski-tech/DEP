"""Derive infrastructure/security/seccomp/dep-sandbox.json from the runtime's maintained default profile.

The default profile is copied unchanged except:
  1. syscalls that create or enter namespaces or mount filesystems are removed from every allow rule
     (unshare, setns, mount, umount, umount2, pivot_root, fsopen, fsconfig, fsmount, fspick, move_mount,
     open_tree, mount_setattr) and denied with EPERM;
  2. clone and clone3 are allowed only without namespace flags: clone with a mask on its flags argument;
     clone3 (flags are inside a struct seccomp cannot read) returns ENOSYS, so libc falls back to clone;
  3. the kernel keyring (keyctl, add_key, request_key) is denied with EPERM;
  4. ptrace, process_vm_readv and process_vm_writev are denied with EPERM.
Everything else, including the default action, stays exactly as the runtime ships it.
"""
import hashlib
import json
import sys

src, dst = sys.argv[1], sys.argv[2]
raw = open(src, "rb").read()
p = json.loads(raw)
NS = ["unshare", "setns", "mount", "umount", "umount2", "pivot_root", "fsopen", "fsconfig", "fsmount", "fspick",
      "move_mount", "open_tree", "mount_setattr"]
KEYS = ["keyctl", "add_key", "request_key"]
TRACE = ["ptrace", "process_vm_readv", "process_vm_writev"]
removed = set(NS + KEYS + TRACE + ["clone", "clone3"])
rules = []
for r in p["syscalls"]:
    if r.get("action") == "SCMP_ACT_ALLOW":
        names = [n for n in r["names"] if n not in removed]
        if not names:
            continue
        r = {**r, "names": names}
    rules.append(r)
CLONE_NS = 0x7E020000  # NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET
rules += [
    {"names": ["clone"], "action": "SCMP_ACT_ALLOW",
     "args": [{"index": 0, "value": CLONE_NS, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}],
     "comment": "DEP: clone only without namespace flags"},
    {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38,
     "comment": "DEP: ENOSYS, libc falls back to clone, whose flags seccomp can check"},
    {"names": NS, "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "comment": "DEP: no namespaces or mounts"},
    {"names": KEYS, "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "comment": "DEP: no kernel keyring"},
    {"names": TRACE, "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "comment": "DEP: no tracing of other processes"},
]
p["syscalls"] = rules
out = json.dumps(p, indent=1, sort_keys=False)
open(dst, "w").write(out + "\n")
print("base sha256", hashlib.sha256(raw).hexdigest())
