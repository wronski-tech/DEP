# shellcheck shell=bash
# Sourced helpers (Phase 2.6.2, F5): private output directories and unpredictable output files for
# scripts that run as root, without changing anything that already exists.
#
#   safe_output_dir DIR        DIR exists as a private (0700, no group/other bits) directory of the caller,
#                              or is created so; returns 1 with a message otherwise. Never chmods/chowns.
#   safe_output_file DIR NAME SUFFIX   creates DIR/NAME.XXXXXXSUFFIX (0600, O_EXCL: never follows a
#                              planted symlink) and prints its path.
#
# DIR must be absolute; every ancestor must be a real directory owned by root or the caller and not
# writable by group/others unless sticky (so nobody else can rename DIR away and put a symlink there).
# An existing DIR that is a symlink, not a directory, owned by someone else or accessible to group/others
# is refused as it is: /tmp, /var/tmp or another user's directory stay untouched.

_safe_fail() { echo "unsafe output directory: $*" >&2; return 1; }

safe_output_dir() {
	local dir="$1" me p="" part st
	me="$EUID"
	case "$dir" in /*) ;; *) _safe_fail "$dir is not an absolute path"; return 1 ;; esac
	# "DIR/" would make [ -L ] follow a symlinked DIR: judge the name itself.
	while [ "${dir%/}" != "$dir" ]; do dir="${dir%/}"; done
	[ -n "$dir" ] || { _safe_fail "/ is not an output directory"; return 1; }
	case "/$dir/" in */../* | */./*) _safe_fail "$dir is not canonical"; return 1 ;; esac
	local -a parts
	IFS=/ read -ra parts <<<"${dir#/}"
	local -a ancestors=(/)
	for part in "${parts[@]}"; do
		[ -n "$part" ] || continue
		p="$p/$part"; ancestors+=("$p")
	done
	unset 'ancestors[${#ancestors[@]}-1]'
	for p in "${ancestors[@]}"; do
		[ -L "$p" ] && { _safe_fail "ancestor $p is a symlink"; return 1; }
		[ -d "$p" ] || { _safe_fail "ancestor $p is not a directory"; return 1; }
		st="$(stat -c '%u %a' -- "$p")" || return 1
		[ "${st% *}" = 0 ] || [ "${st% *}" = "$me" ] || { _safe_fail "ancestor $p is owned by uid ${st% *}"; return 1; }
		if (( 8#${st#* } & 8#022 )) && ! (( 8#${st#* } & 8#1000 )); then
			_safe_fail "ancestor $p is writable by group/others and not sticky"; return 1
		fi
	done
	if [ -L "$dir" ]; then _safe_fail "$dir is a symlink"; return 1; fi
	if [ ! -e "$dir" ]; then
		mkdir -m 0700 -- "$dir" || { _safe_fail "cannot create $dir"; return 1; }
	fi
	[ -d "$dir" ] && [ ! -L "$dir" ] || { _safe_fail "$dir is not a directory"; return 1; }
	st="$(stat -c '%u %a' -- "$dir")" || return 1
	[ "${st% *}" = "$me" ] || { _safe_fail "$dir is owned by uid ${st% *}, not $me"; return 1; }
	(( 8#${st#* } & 8#077 )) && { _safe_fail "$dir has group/other permissions (mode ${st#* }); use a private directory"; return 1; }
	return 0
}

safe_output_file() {
	(umask 077; mktemp --suffix="${3:-}" -- "$1/$2.XXXXXX")
}
