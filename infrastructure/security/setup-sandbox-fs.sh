#!/bin/bash
# Prepares the dedicated sandbox filesystem with XFS project quotas (docs/execution-plane.md, "Disk").
# Run as root on the execution host before install-verifier.sh. Dry run unless --apply is given.
#
#   sudo ./setup-sandbox-fs.sh --device /dev/sdb [--format] --apply          # a Hetzner Volume or disk
#   sudo ./setup-sandbox-fs.sh --image /var/lib/dep-sandbox.xfs --size 60G --apply   # preallocated file
#
# Layout under /srv/dep-sandbox (mount point), each directory a separate XFS project with a hard limit:
#   work     (project 2001, --work-quota, default 20G)    verifier work directory: trusted repository,
#            export, the sandbox workspace every check writes to (bind mount). One run at a time, so
#            this is the per-run allocation.
#   storage  (project 2002, --storage-quota, default 30G) rootless Podman storage of dep-sandbox:
#            images and container layers (containers run with read-only root filesystems).
# /tmp in containers is tmpfs (size and memory limited) and the test database lives in tmpfs, so they
# use no disk. Anything that fills a project gets ENOSPC; the root filesystem is unaffected.
#
# Never formats an existing filesystem without --format, never touches another mount, and writes
# /etc/fstab, /etc/projects and /etc/projid idempotently (one line each, replaced when changed).
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

DEVICE="" IMAGE="" SIZE="" FORMAT=0 APPLY=0
MOUNT=/srv/dep-sandbox
WORK_QUOTA=20G
STORAGE_QUOTA=30G
while [ $# -gt 0 ]; do
	case "$1" in
	--device) DEVICE="$2"; shift 2 ;;
	--image) IMAGE="$2"; shift 2 ;;
	--size) SIZE="$2"; shift 2 ;;
	--format) FORMAT=1; shift ;;
	--work-quota) WORK_QUOTA="$2"; shift 2 ;;
	--storage-quota) STORAGE_QUOTA="$2"; shift 2 ;;
	--mount) MOUNT="$2"; shift 2 ;;
	--apply) APPLY=1; shift ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
done
fail() { echo "ERROR: $*" >&2; exit 1; }
run() { if [ "$APPLY" = 1 ]; then echo "+ $*"; "$@"; else echo "would run: $*"; fi; }
[ "$EUID" = 0 ] || fail "run as root"
{ [ -n "$DEVICE" ] && [ -z "$IMAGE" ]; } || { [ -z "$DEVICE" ] && [ -n "$IMAGE" ]; } || fail "give exactly one of --device or --image"
for q in "$WORK_QUOTA" "$STORAGE_QUOTA" ${SIZE:+"$SIZE"}; do [[ "$q" =~ ^[0-9]+[MGT]$ ]] || fail "invalid size $q (use e.g. 20G)"; done
[[ "$MOUNT" =~ ^/srv/[a-z0-9-]+$ ]] || fail "--mount must be /srv/<name>"
for tool in mkfs.xfs xfs_quota xfs_info findmnt blkid; do command -v "$tool" >/dev/null || fail "$tool missing (apt-get install xfsprogs util-linux)"; done
id dep-sandbox >/dev/null 2>&1 || echo "note: user dep-sandbox does not exist yet; ownership is set by install-verifier.sh"

to_mb() { local n="${1%?}"; case "$1" in *M) echo "$n" ;; *G) echo $((n * 1024)) ;; *T) echo $((n * 1024 * 1024)) ;; esac; }
need_mb=$(( $(to_mb "$WORK_QUOTA") + $(to_mb "$STORAGE_QUOTA") ))

# --- the block device ---------------------------------------------------------------------------
if [ -n "$IMAGE" ]; then
	[ -n "$SIZE" ] || fail "--image needs --size"
	[[ "$IMAGE" =~ ^/var/lib/[A-Za-z0-9._-]+$ ]] || fail "--image must be a file directly under /var/lib"
	[ "$(to_mb "$SIZE")" -ge "$need_mb" ] || fail "--size $SIZE is smaller than the quotas ($need_mb MiB)"
	free_mb=$(( $(df --output=avail -k "$(dirname "$IMAGE")" | tail -1) / 1024 ))
	if [ ! -e "$IMAGE" ]; then
		[ "$free_mb" -gt $(( $(to_mb "$SIZE") + 10240 )) ] || fail "not enough free space for $SIZE plus 10 GiB headroom on $(dirname "$IMAGE")"
		# fallocate reserves every block now, so the image can never grow into the root filesystem.
		run fallocate -l "$SIZE" "$IMAGE"
		run chmod 0600 "$IMAGE"
	fi
	SOURCE="$IMAGE"
	FSTAB_OPTS="loop,prjquota,nodev,nosuid,noatime"
else
	[ -b "$DEVICE" ] || fail "$DEVICE is not a block device"
	findmnt -rno TARGET -S "$DEVICE" | grep -qv "^$MOUNT$" && fail "$DEVICE is mounted elsewhere"
	SOURCE="$DEVICE"
	FSTAB_OPTS="prjquota,nodev,nosuid,noatime"
fi

existing="$(blkid -o value -s TYPE "$SOURCE" 2>/dev/null || true)"
if [ -z "$existing" ] || { [ ! -e "$SOURCE" ] && [ "$APPLY" != 1 ]; }; then
	run mkfs.xfs -q -L dep-sandbox "$SOURCE"
elif [ "$existing" = xfs ]; then
	echo "$SOURCE already has XFS; keeping it"
elif [ "$FORMAT" = 1 ]; then
	run mkfs.xfs -q -f -L dep-sandbox "$SOURCE"
else
	fail "$SOURCE has a $existing filesystem; pass --format to replace it (destroys its data)"
fi

# --- fstab and mount ------------------------------------------------------------------------------
if [ -n "$IMAGE" ]; then spec="$IMAGE"; else spec="UUID=$(blkid -o value -s UUID "$SOURCE" 2>/dev/null || echo NEW)"; fi
line="$spec $MOUNT xfs $FSTAB_OPTS 0 2"
if grep -qE "^[^#]*[[:space:]]${MOUNT}[[:space:]]" /etc/fstab; then
	grep -qxF "$line" /etc/fstab || { echo "replacing the fstab line for $MOUNT"; run sed -i "\\#[[:space:]]${MOUNT}[[:space:]]#d" /etc/fstab; run sh -c "echo '$line' >> /etc/fstab"; }
else
	run sh -c "echo '$line' >> /etc/fstab"
fi
run install -d -m 0755 "$MOUNT"
if ! findmnt -rno TARGET "$MOUNT" >/dev/null; then
	run mount "$MOUNT"
fi
if [ "$APPLY" = 1 ]; then
	findmnt -rno FSTYPE,OPTIONS "$MOUNT" | grep -q '^xfs .*prjquota' || fail "$MOUNT is not mounted as XFS with prjquota"
fi

# --- projects and limits --------------------------------------------------------------------------
set_line() { # file key line
	if [ -f "$1" ] && grep -q "^$2:" "$1"; then
		grep -qxF "$3" "$1" || run sed -i "s#^$2:.*#$3#" "$1"
	else
		run sh -c "echo '$3' >> '$1'"
	fi
}
for entry in "2001 work $WORK_QUOTA" "2002 storage $STORAGE_QUOTA"; do
	read -r id name quota <<<"$entry"
	run install -d -m 0750 "$MOUNT/$name"
	set_line /etc/projects "$id" "$id:$MOUNT/$name"
	set_line /etc/projid "dep-sandbox-$name" "dep-sandbox-$name:$id"
	# -s sets the project ID and the inherit flag on the tree, so new files count against it and
	# statvfs() inside reports the quota as the filesystem size (the verifier checks that).
	run xfs_quota -x -c "project -s -p $MOUNT/$name $id" "$MOUNT"
	run xfs_quota -x -c "limit -p bhard=$quota bsoft=$quota $id" "$MOUNT"
done
if id dep-sandbox >/dev/null 2>&1 && id dep-verifier >/dev/null 2>&1; then
	# work: written by the verifier, bind-mounted into containers that dep-sandbox starts (group).
	run chown dep-verifier:dep-sandbox "$MOUNT/work"
	run chmod 2750 "$MOUNT/work"
	run chown dep-sandbox:dep-sandbox "$MOUNT/storage"
	run chmod 0700 "$MOUNT/storage"
fi

if [ "$APPLY" = 1 ]; then
	xfs_quota -x -c "report -p -h" "$MOUNT"
	df -h "$MOUNT/work" "$MOUNT/storage"
else
	echo "dry run: nothing changed. Re-run with --apply."
fi
