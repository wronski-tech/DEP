# shellcheck shell=bash
# Sourced helper (Phase 2.6.5, N4): a PATH of trusted directories only, for scripts that run as root.
#
#   PATH="$(trusted_path "$PATH:/usr/sbin:/sbin")"
#
# Keeps, in order, the absolute entries that are directories owned by root (or by the caller) and not
# writable by group/others, whose every ancestor is owned by root or the caller and is not writable by
# group/others unless sticky; a symlinked entry (for example /bin -> usr/bin on merged-/usr systems) must
# satisfy this both as written and resolved. Entries under /usr/local are always dropped, even when
# root-owned (Phase 2.6.7): software installed there is outside the package manager and the scripts never
# need it. Entries are compared and returned canonicalised (realpath), so no spelling or symlink reaches /usr/local
# (Phase 2.6.9, A-F5). Everything else is dropped silently. Uses absolute tool paths only (it runs before
# PATH is trusted).

_tp_dir_ok() { # path: every component trusted (ancestors may be sticky), the path itself not writable
	local p="" part st owner mode me
	me="$(/usr/bin/id -u)"
	local -a parts
	IFS=/ read -ra parts <<<"${1#/}"
	local n=${#parts[@]} i=0
	st="$(/usr/bin/stat -c '%u %a' -- /)" || return 1
	owner="${st% *}" mode="${st#* }"
	{ [ "$owner" = 0 ] || [ "$owner" = "$me" ]; } && ! (( 8#$mode & 8#022 )) || return 1
	for part in "${parts[@]}"; do
		i=$((i + 1))
		[ -n "$part" ] || continue
		[ "$part" != . ] && [ "$part" != .. ] || return 1
		p="$p/$part"
		st="$(/usr/bin/stat -L -c '%u %a' -- "$p" 2>/dev/null)" || return 1   # a symlinked component: its target
		owner="${st% *}" mode="${st#* }"
		{ [ "$owner" = 0 ] || [ "$owner" = "$me" ]; } || return 1
		if (( 8#$mode & 8#022 )); then
			[ "$i" -lt "$n" ] && (( 8#$mode & 8#1000 )) || return 1   # only a sticky ancestor may be shared
		fi
		if [ -L "$p" ]; then   # the link itself must be root's (or the caller's), and so must its target chain
			st="$(/usr/bin/stat -c '%u' -- "$p" 2>/dev/null)" || return 1
			[ "$st" = 0 ] || [ "$st" = "$me" ] || return 1
			_tp_dir_ok "$(/usr/bin/readlink -e -- "$p")" || return 1
		fi
	done
	[ -d "$1" ]
}

trusted_path() { # candidate PATH
	local out="" e c seen=":"
	local -a entries
	IFS=: read -ra entries <<<"$1"
	for e in "${entries[@]}"; do
		case "$e" in /*) ;; *) continue ;; esac
		# Phase 2.6.9 (A-F5): judge the canonical directory, so //usr/local/bin, /usr//local/bin and a
		# symlink to /usr/local/bin are dropped like /usr/local/bin itself; the canonical path is what is kept.
		c="$(/usr/bin/realpath -e -- "$e" 2>/dev/null)" || continue
		case "$c" in /usr/local|/usr/local/*) continue ;; esac   # never, even root-owned (Phase 2.6.7, A2)
		case "$seen" in *":$c:"*) continue ;; esac
		seen="$seen$c:"
		_tp_dir_ok "$e" && _tp_dir_ok "$c" && out="${out:+$out:}$c"
	done
	printf '%s\n' "$out"   # empty when nothing is trusted: every command then fails (closed)
}

# trusted_exec PATH: prints the canonical path of an executable that only root (or the caller) can replace,
# or fails (Phase 2.6.9, A-F3, A-F8). Every hop counts: each symlink, whether it is the file itself or a
# directory on the way, must be owned by root (or the caller) and sit in a trusted directory (_tp_dir_ok);
# the final regular file must be owned by root (or the caller), not group/other-writable, in a trusted
# directory. ".." is resolved against the physical directory, as the kernel does. The canonical path is
# printed, so the caller executes that file and no link is resolved again later; nothing under /usr/local
# is accepted.
_te_walk() { # physical-base path depth -> physical path, every symlink hop checked
	local b="$1" c st me d="${3:-0}"
	me="$(/usr/bin/id -u)"
	local -a cs
	case "$2" in /*) b=/ ;; esac
	IFS=/ read -ra cs <<<"$2"
	for c in "${cs[@]}"; do
		case "$c" in "" | .) continue ;; ..) [ "$b" = / ] || _tp_dir_ok "$(/usr/bin/dirname -- "$b")" || return 1   # nobody can swap what ".." leaves
			b="$(/usr/bin/dirname -- "$b")"; continue ;;
		esac
		[ -d "$b" ] || return 1
		b="${b%/}/$c"
		[ -L "$b" ] || continue
		_tp_dir_ok "$(/usr/bin/dirname -- "$b")" || return 1   # the directory holding this hop
		d=$((d + 1)); [ "$d" -le 40 ] || return 1   # a loop, or too deep
		st="$(/usr/bin/stat -c '%u' -- "$b")" || return 1
		[ "$st" = 0 ] || [ "$st" = "$me" ] || return 1
		c="$(/usr/bin/readlink -- "$b")" || return 1
		b="$(_te_walk "$(/usr/bin/dirname -- "$b")" "$c" "$d")" || return 1
	done
	printf '%s\n' "$b"
}
trusted_exec() {
	local p st me
	me="$(/usr/bin/id -u)"
	case "$1" in /*) ;; *) return 1 ;; esac
	p="$(_te_walk / "$1")" || return 1
	[ -f "$p" ] && [ ! -L "$p" ] && [ -x "$p" ] || return 1
	_tp_dir_ok "$(/usr/bin/dirname -- "$p")" || return 1
	st="$(/usr/bin/stat -c '%u %a' -- "$p")" || return 1
	{ [ "${st% *}" = 0 ] || [ "${st% *}" = "$me" ]; } && ! (( 8#${st#* } & 8#022 )) || return 1
	[ "$(/usr/bin/realpath -e -- "$p")" = "$p" ] || return 1
	case "$p" in /usr/local|/usr/local/*) return 1 ;; esac
	printf '%s\n' "$p"
}
