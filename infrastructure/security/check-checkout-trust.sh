#!/bin/bash
# Is the DEP checkout safe to execute as root? (Phase 2.6.2, F3.) dep-verifier.service runs code from the
# checkout with full privileges before every start (check-host.sh), so a checkout that a less privileged
# user can change is a root escalation. Fails closed; never repairs anything (fix ownership yourself).
#
#   check-checkout-trust.sh CHECKOUT
#   check-checkout-trust.sh --path-only DIR   # only DIR and every directory above it (install targets)
#
# Trusted means:
#   - CHECKOUT is an absolute, canonical path: no symlink in any component, no "..";
#   - every directory from / down to CHECKOUT is owned by root and not writable by group or others;
#   - every file and directory inside CHECKOUT is owned by root and not writable by group or others;
#   - no symlink under infrastructure/ (the scripts root executes); every other symlink must stay inside
#     CHECKOUT on every hop, without passing through a symlinked directory;
#   - the only symlinks allowed to leave CHECKOUT are the venv's interpreter links
#     (apps/api/.venv/bin/python, python3, python3.N), and only into the interpreter directory named by
#     the venv's pyvenv.cfg ("home"). That interpreter is then checked as a whole: its directory and the
#     standard library (PREFIX/lib/python3.*, PREFIX/lib/libpython3*) must be trusted file by file, their
#     own symlinks may only lead to trusted files, and the venv must not include system site-packages;
#   - every .pth file of the venv only adds directories inside CHECKOUT, and imports nothing except
#     virtualenv's own "import _virtualenv" (Phase 2.6.9, A-F7);
#   - every scan read the whole tree: a failing find is UNTRUSTED (A7; A-F6).
# Exit 0: trusted; 1: untrusted (one line per problem, at most 20); 2: usage error or missing checkout.
#
# Tests only (refused when run as root): --trusted-uid UID treats UID like root, --test-base DIR skips the
# components above and including DIR in the path walk (the test tree lives under /tmp).
set -uo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin   # fixed: root never looks up commands in /usr/local or the caller's PATH
[ "$EUID" != 0 ] || { export HOME=/root; unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR CONTAINERS_CONF CONTAINERS_STORAGE_CONF CONTAINERS_REGISTRIES_CONF CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST REGISTRY_AUTH_FILE TMPDIR; }   # A6: root never reads a service user's HOME/XDG/containers config

TRUSTED_UID=0 TEST_BASE="" PATH_ONLY=0
while [ $# -gt 1 ]; do
	case "$1" in
	--path-only) PATH_ONLY=1; shift ;;
	--trusted-uid) TRUSTED_UID="$2"; shift 2 ;;
	--test-base) TEST_BASE="$2"; shift 2 ;;
	*) break ;;
	esac
done
[ $# -eq 1 ] || { echo "usage: $0 CHECKOUT" >&2; exit 2; }
if [ "$EUID" = 0 ] && { [ "$TRUSTED_UID" != 0 ] || [ -n "$TEST_BASE" ]; }; then
	echo "--trusted-uid and --test-base are for unprivileged tests only" >&2; exit 2
fi
CHECKOUT="$1"
case "$CHECKOUT" in /*) ;; *) echo "UNTRUSTED: $CHECKOUT is not an absolute path"; exit 1 ;; esac
[ -e "$CHECKOUT" ] || [ -L "$CHECKOUT" ] || { echo "UNTRUSTED: $CHECKOUT does not exist" >&2; exit 2; }

PROBLEMS=0
problem() { PROBLEMS=$((PROBLEMS + 1)); [ "$PROBLEMS" -le 20 ] && echo "UNTRUSTED: $*"; }
# scan ARRAY find-args...: find's NUL-separated output into ARRAY, and find's own exit status (A7; A-F6,
# Phase 2.6.9). The status is collected right after the list is read, before any other process
# substitution can replace $! (a nested `< <(find ...)` in the loop body used to hide a failed scan).
scan() {
	local -n _scan_out="$1"; shift
	mapfile -d '' -t _scan_out < <(find "$@" -print0 2>/dev/null)
	wait "$!"
}
unreadable() { problem "could not read all of $1 (find failed: an unreadable directory or a filesystem error): refused, not TRUSTED"; }

# One path component: a real directory or file, trusted owner, no group/other write.
trusted_node() { # path what
	local st
	if [ -L "$1" ]; then problem "$2 $1 is a symlink"; return 1; fi
	st="$(stat -c '%u %a' -- "$1" 2>/dev/null)" || { problem "$2 $1 cannot be inspected"; return 1; }
	set -- "$1" "$2" ${st}
	[ "$3" = "$TRUSTED_UID" ] || [ "$3" = 0 ] || { problem "$2 $1 is owned by uid $3"; return 1; }
	(( 8#$4 & 8#022 )) && { problem "$2 $1 is writable by group or others (mode $4)"; return 1; }
	return 0
}

# Every component from / to PATH (PATH itself included).
trusted_chain() { # path what
	local p="" part rest="${1#/}" ok=0 skipping=0
	[ -n "$TEST_BASE" ] && case "$1" in "$TEST_BASE" | "$TEST_BASE"/*) skipping=1 ;; esac
	[ "$skipping" = 1 ] || trusted_node / "$2 ancestor" || ok=1
	IFS=/ read -ra parts <<<"$rest"
	for part in "${parts[@]}"; do
		[ -n "$part" ] || continue
		[ "$part" = ".." ] || [ "$part" = "." ] && { problem "$2 $1 is not canonical"; return 1; }
		p="$p/$part"
		if [ "$skipping" = 1 ]; then [ "$p" = "$TEST_BASE" ] && skipping=0; continue; fi
		trusted_node "$p" "$2 path component" || ok=1
	done
	return "$ok"
}

# Follows symlink $1 hop by hop. Every hop's directory must be canonical (no symlinked directory on the
# way, which could be retargeted later). Sets FINAL (canonical target) and OUTSIDE (hop directories and
# the target that are not under ROOT $2). Returns 1 (problem reported) for a dangling link, a loop, or a
# hop through a symlinked directory.
follow() { # link root
	local cur="$1" next base raw dir phys hops=0
	FINAL="" OUTSIDE=()
	while [ -L "$cur" ]; do
		hops=$((hops + 1)); [ "$hops" -le 40 ] || { problem "symlink loop at $1"; return 1; }
		next="$(readlink -- "$cur")"
		case "$next" in /*) ;; *) next="$(dirname -- "$cur")/$next" ;; esac
		base="${next##*/}" raw="${next%/*}"
		case "$base" in '' | . | ..) problem "symlink $1 ends in '$base'"; return 1 ;; esac
		# The hop's directory as written (with any "..") must resolve physically to the same place as
		# lexically: otherwise it passes through a symlinked directory, or a ".." undoes one (N1).
		dir="$(realpath -s -m -- "${raw:-/}")"
		phys="$(readlink -e -- "${raw:-/}")" || { problem "dangling symlink $1"; return 1; }
		[ "$phys" = "$dir" ] || { problem "symlink $1 passes through a symlinked directory (${raw:-/} is $phys, not $dir)"; return 1; }
		case "$dir/" in "$2"/*) ;; *) OUTSIDE+=("$dir") ;; esac
		cur="$dir/$base"
	done
	[ -e "$cur" ] || { problem "dangling symlink $1"; return 1; }
	FINAL="$cur"
	case "$FINAL/" in "$2"/*) ;; *) OUTSIDE+=("$FINAL") ;; esac
	return 0
}

# The venv's interpreter outside the checkout: its directory and standard library, file by file.
trusted_interpreter() {
	local prefix lib n=0 f d
	trusted_chain "$PY_HOME" "interpreter directory" || return 0
	prefix="$(dirname -- "$PY_HOME")"
	compgen -G "$prefix/lib/python3.*/os.py" >/dev/null \
		|| problem "no standard library (lib/python3.*/os.py) next to the interpreter in $PY_HOME"
	for f in "$prefix"/lib/python3*.zip; do [ -e "$f" ] && { trusted_chain "$f" "standard library zip" || true; }; done
	for lib in "$prefix"/lib/python3.*; do
		[ -d "$lib" ] && [ ! -L "$lib" ] || continue
		n=$((n + 1))
		trusted_chain "$lib" "standard library" || continue
		local -a bad links
		scan bad "$lib" ! -type l \( \( ! -uid 0 ! -uid "$TRUSTED_UID" \) -o -perm /022 \) || unreadable "$lib"
		for f in "${bad[@]}"; do
			problem "$f (interpreter) is owned by uid $(stat -c %u -- "$f") with mode $(stat -c %a -- "$f")"
		done
		scan links "$lib" -type l || unreadable "$lib"
		for f in "${links[@]}"; do
			follow "$f" "$lib" || continue
			[ "${#OUTSIDE[@]}" = 0 ] && continue
			[ -f "$FINAL" ] || { problem "symlink $f (interpreter) leads to the non-file $FINAL"; continue; }
			for d in "${OUTSIDE[@]}"; do trusted_chain "$d" "target of $f:" || true; done
		done
	done
	[ "$n" -gt 0 ] || problem "no standard library under $prefix/lib for the interpreter in $PY_HOME"
	for f in "$prefix"/lib/libpython3*; do
		[ -e "$f" ] || [ -L "$f" ] || continue
		if [ -L "$f" ]; then
			follow "$f" "$prefix/lib" || continue
			for d in "${OUTSIDE[@]}" "$FINAL"; do trusted_chain "$d" "libpython $f:" || true; done
		else
			trusted_chain "$f" "libpython" || true
		fi
	done
	return 0
}

trusted_chain "$CHECKOUT" checkout
if [ "$PATH_ONLY" = 1 ]; then   # only the path: every component from / to it (for a directory to install into)
	[ "$PROBLEMS" = 0 ] && { echo "TRUSTED PATH: $CHECKOUT"; exit 0; }
	echo "path $CHECKOUT is not safe to install root-run files into; nothing was changed"; exit 1
fi
[ -d "$CHECKOUT" ] && [ ! -L "$CHECKOUT" ] || { problem "$CHECKOUT is not a directory"; }

# pyvenv.cfg as CPython reads it (key = value, keys stripped and case-insensitive; N6). Ambiguity is
# refused: one "home", absolute; "include-system-site-packages" present and false (site.py includes the
# system site-packages when the key is missing).
VENV="$CHECKOUT/apps/api/.venv" PY_HOME="" PY_CHECKED=0
cfg() { awk -v k="$1" -F= 'NF > 1 { key = $1; gsub(/^[ \t]+|[ \t]+$/, "", key)
	if (tolower(key) == k) { v = substr($0, index($0, "=") + 1); gsub(/^[ \t]+|[ \t\r]+$/, "", v); print v } }' "$VENV/pyvenv.cfg"; }
if [ "$PROBLEMS" = 0 ] && { [ -e "$VENV" ] || [ -L "$VENV" ]; }; then
	if [ ! -f "$VENV/pyvenv.cfg" ] || [ -L "$VENV/pyvenv.cfg" ]; then
		problem "$VENV has no regular pyvenv.cfg: its interpreter cannot be identified"
	else
		# Grammar first (A3, Phase 2.6.7): printable ASCII and tab only, lines separated by LF, every line
		# empty or KEY = VALUE with the key at the start of the line. CR (alone or in CRLF), vertical tab,
		# form feed, other control bytes and non-ASCII bytes are refused: CPython's str.strip(), universal
		# newlines and splitlines() treat them differently from this parser, so a file containing them
		# could mean one thing here and another to the interpreter.
		# -a (A-I1, Phase 2.6.9): without it grep treats a file with NUL as binary and NUL as a line end.
		if LC_ALL=C grep -qaP '[^\x09\x20-\x7e]' "$VENV/pyvenv.cfg"; then
			problem "$VENV/pyvenv.cfg contains a control or non-ASCII byte (NUL, CR, vertical tab, form feed, ...): refused as ambiguous"
		elif LC_ALL=C grep -qavE '^([A-Za-z_][A-Za-z0-9_.-]*[[:blank:]]*=.*)?$' "$VENV/pyvenv.cfg"; then
			problem "$VENV/pyvenv.cfg has a line that is not KEY = VALUE: refused as ambiguous"
		fi
		homes="$(cfg home)" sysp="$(cfg include-system-site-packages)"
		if [ "$(grep -c . <<<"$homes")" != 1 ] || [[ ! "$homes" =~ ^/ ]]; then
			problem "$VENV/pyvenv.cfg must name exactly one absolute home (got: $(tr '\n' ' ' <<<"$homes"))"
		else
			PY_HOME="${homes%/}"
		fi
		[ "$(grep -c . <<<"$sysp")" = 1 ] && [ "${sysp,,}" = false ] \
			|| problem "$VENV/pyvenv.cfg must say include-system-site-packages = false exactly once (system site-packages are not checked)"
	fi
fi
if [ "$PROBLEMS" = 0 ]; then
	# Files and directories: owner and write bits (symlinks are checked below; their own mode is always 777).
	scan BAD "$CHECKOUT" ! -type l \( \( ! -uid 0 ! -uid "$TRUSTED_UID" \) -o -perm /022 \) || unreadable "$CHECKOUT"
	for f in "${BAD[@]}"; do
		problem "$f is owned by uid $(stat -c %u -- "$f") with mode $(stat -c %a -- "$f")"
	done
	scan LINKS "$CHECKOUT" -type l || unreadable "$CHECKOUT"
	for l in "${LINKS[@]}"; do
		case "$l" in "$CHECKOUT"/infrastructure/*) problem "symlink under infrastructure/: $l"; continue ;; esac
		follow "$l" "$CHECKOUT" || continue
		[ "${#OUTSIDE[@]}" = 0 ] && continue   # stays inside: the scan above covers every hop and the target
		case "$l" in
		"$VENV"/bin/python | "$VENV"/bin/python3 | "$VENV"/bin/python3.[0-9]*) ;;
		*) problem "symlink $l leaves the checkout (-> $FINAL)"; continue ;;
		esac
		if [ -z "$PY_HOME" ] || [ "$(dirname -- "$FINAL")" != "$PY_HOME" ] || [ ! -f "$FINAL" ]; then
			problem "interpreter link $l -> $FINAL is not a file in the venv's interpreter directory (pyvenv.cfg home: ${PY_HOME:-none})"
			continue
		fi
		for d in "${OUTSIDE[@]}"; do
			[ "$d" = "$PY_HOME" ] || [ "$d" = "$FINAL" ] || { problem "interpreter link $l passes through $d"; continue 2; }
		done
		trusted_chain "$FINAL" "interpreter $FINAL:" || true
		[ "$PY_CHECKED" = 1 ] || { PY_CHECKED=1; trusted_interpreter; }
	done
	# A copied (non-symlink) venv interpreter still loads the standard library next to pyvenv.cfg's home (N2).
	[ -n "$PY_HOME" ] && [ "$PY_CHECKED" = 0 ] && { PY_CHECKED=1; trusted_interpreter; }
	# .pth files of the venv (A-F7, Phase 2.6.9). site.py adds every path line to sys.path of every service
	# (verifier, publisher, egress) and executes every line starting with "import". Path lines must resolve
	# inside the checkout (uv's editable install writes one absolute path; a checkout moved after `uv sync`
	# keeps the old one); the only import line allowed is virtualenv's "import _virtualenv", in
	# _virtualenv.pth next to its _virtualenv.py (both covered by the scan above). Bytes as for pyvenv.cfg.
	if [ -d "$VENV/lib" ]; then
		scan PTH "$VENV/lib" -mindepth 3 -maxdepth 3 -path "$VENV/lib/python3*/site-packages/*.pth" || unreadable "$VENV/lib"
		for f in "${PTH[@]}"; do
			sp="$(dirname -- "$f")"
			if [ -L "$f" ] || [ ! -f "$f" ]; then problem ".pth $f is not a regular file"; continue; fi
			if LC_ALL=C grep -qaP '[^\x09\x20-\x7e]' "$f"; then problem ".pth $f contains a control or non-ASCII byte: refused as ambiguous"; continue; fi
			while IFS= read -r line || [ -n "$line" ]; do
				case "$line" in '#'* | '') continue ;; esac
				line="${line%"${line##*[![:space:]]}"}"   # rstrip, as site.py does
				[ -n "$line" ] || continue
				case "$line" in
				"import "* | "import	"*)
					[ "$line" = "import _virtualenv" ] && [ "${f##*/}" = _virtualenv.pth ] && [ -f "$sp/_virtualenv.py" ] && [ ! -L "$sp/_virtualenv.py" ] \
						|| problem ".pth $f executes code at every interpreter start: '$line' (only virtualenv's 'import _virtualenv' is allowed)" ;;
				*)
					case "$line" in /*) p="$line" ;; *) p="$sp/$line" ;; esac
					p="$(realpath -m -- "$p")"
					case "$p/" in "$CHECKOUT"/*) ;; *) problem ".pth $f adds $p to sys.path, outside the checkout (stale editable install? rerun uv sync in this checkout)" ;; esac ;;
				esac
			done <"$f"
		done
	fi
fi

if [ "$PROBLEMS" -gt 0 ]; then
	[ "$PROBLEMS" -gt 20 ] && echo "UNTRUSTED: ... $((PROBLEMS - 20)) more"
	echo "checkout $CHECKOUT is not safe to run as root: make it root-owned and not group/other-writable (chown -R root:root, chmod -R go-w), or move it; nothing was changed"
	exit 1
fi
echo "TRUSTED: $CHECKOUT"
