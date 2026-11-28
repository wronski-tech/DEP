# shellcheck shell=bash disable=SC2034  # SBID_* are read by the sourcing script
# Sourced helper (Phase 2.6.13, A12-F1 and A12-F3): who dep-sandbox is, for the firewall and the teardown.
#
# The sandbox is every uid dep-sandbox can run code as: its own uid and every subordinate uid range that
# newuidmap grants it (/etc/subuid; a process in a user namespace dep-sandbox created runs, on the host, as
# one of those uids). The egress firewall filters all of them (dep-sandbox.nft.in, set sandbox_uids) and the
# teardown kills all of them (sandbox-cleanup.sh). Who that is gets decided ONCE, at install time, from the
# local account database, and is written to a root-owned file; teardown reads that file and never resolves
# the identity through NSS, so a missing account or a broken NSS can never turn into "nothing to kill".
#
#   sbid_discover USER   install time (install-firewall.sh): /etc/passwd, /etc/group, /etc/subuid, /etc/subgid
#                        -> SBID_*; refuses
#                        anything ambiguous (see below)
#   sbid_write FILE      writes SBID_* as the identity file (root-owned 0644, atomic)
#   sbid_load [FILE]     teardown and checks: the identity file -> SBID_*; refuses a file that is not root's,
#                        is writable by others, lies in a directory others can change, or is malformed
#   sbid_account_state   after sbid_load: does the system still agree? SBID_STATE is OK, MISSING (the local
#                        account is gone), MISMATCH (the account or its uid changed: the recorded uid may now be
#                        someone else's), STALE (same account and uid, but /etc/subuid or /etc/subgid now grant
#                        other valid ranges, in SBID_STALE_SUBUIDS; 2.6.15) or UNKNOWN (NSS or a file cannot be
#                        read); SBID_WHY says why. Only OK lets a gate pass or a teardown remove the firewall.
#   sbid_retire_from F   install time, after sbid_discover: carries the previous identity F forward. Every uid
#                        and subordinate range F recorded that the new identity no longer has (an old uid,
#                        a removed or renumbered range) is RETIRED, not forgotten (Phase 2.6.17, C16-1): while
#                        the sandbox ran as it, it could leave a setuid file owned by it and become it again
#                        later. Retired uids stay in the firewall's set and in every kill until an operator
#                        retires them explicitly (install-firewall.sh --retire-old-ranges, which first kills,
#                        verifies and finds no setuid/setgid file of them). Refuses when a retired range now
#                        belongs to another account (retire before reassigning).
#   sbid_nft_elements    "991, 400000-465535": the set elements for nft (with the retired ranges)
#   sbid_kill_ranges     every subordinate and retired uid range, for the teardown (the uid itself aside)
#
# Every function returns non-zero with SBID_WHY set on any doubt. Discovery refuses (fail closed):
#   - a user without exactly one /etc/passwd entry, uid 0, or a uid another local account shares;
#   - NSS disagreeing with /etc/passwd about the user or its uid;
#   - subordinate ids from another source than /etc/subuid (nsswitch.conf "subid:" other than "files":
#     newuidmap would ask a plugin we cannot read);
#   - /etc/passwd or /etc/subuid not root-owned or writable by others, or in a directory others can change;
#   - the same rules for /etc/subgid against /etc/group (2.6.15, A14-F5): no range may contain the user's
#     primary gid or the gid of any local group;
#   - any malformed /etc/subuid line (comments and blank lines aside), a zero count, a range past 2^32-2,
#     any two ranges of anyone overlapping, a range owned by another name that resolves to the same uid
#     (newuidmap accepts those too: shadow's find_range), no range at all, or a range that contains uid 0,
#     the user's own uid or the uid of any local account.
# Numbers are taken only as plain decimals without leading zeros (bash would read 0400000 as octal).
# Uses absolute tool paths (it may run before PATH is fixed).

SBID_FILE=/etc/dep-firewall/sandbox-identity
SBID_USER="" SBID_UID="" SBID_GID="" SBID_SUBUIDS="" SBID_SUBGIDS="" SBID_SUBIDS="" SBID_STALE_SUBUIDS="" SBID_WHY="" SBID_STATE=""
SBID_RETIRED="" SBID_RETIRED_GIDS=""
# The teardown signals every uid of the set one by one (sandbox-cleanup.sh): a bound on its duration.
SBID_MAX_UIDS=262144

_sbid_why() { SBID_WHY="$*"; return 1; }
_sbid_num() { [[ "$1" =~ ^(0|[1-9][0-9]{0,9})$ ]] && [ "$1" -le 4294967294 ]; }

# A regular file (not a symlink) owned by root, not group/other-writable, every directory up to / owned by
# root and not group/other-writable (and no symlink on the way).
_sbid_root_file() {
	local p="$1" st
	[ -f "$p" ] && [ ! -L "$p" ] || return 1
	while :; do
		[ ! -L "$p" ] || return 1
		st="$(/usr/bin/stat -c '%u %a' -- "$p" 2>/dev/null)" || return 1
		[ "${st% *}" = 0 ] && ! (( 8#${st#* } & 8#022 )) || return 1
		[ "$p" = / ] && return 0
		p="$(/usr/bin/dirname -- "$p")"
	done
}

# "a-b c-d": valid, ascending, non-overlapping ranges; none contains uid $2.
_sbid_ranges_ok() {
	local r s e prev=-1
	[ -n "$1" ] || return 1
	for r in $1; do
		[[ "$r" =~ ^([0-9]+)-([0-9]+)$ ]] || return 1
		s="${BASH_REMATCH[1]}" e="${BASH_REMATCH[2]}"
		_sbid_num "$s" && _sbid_num "$e" && [ "$s" -ge 1 ] && [ "$s" -le "$e" ] && [ "$s" -gt "$prev" ] || return 1
		[ "$2" -lt "$s" ] || [ "$2" -gt "$e" ] || return 1
		prev="$e"
	done
}

# _sbid_ranges A -- B: the ranges ("a-b", any order, overlaps allowed) of A minus those of B, merged, ascending.
_sbid_ranges() {
	/usr/bin/python3 -I -S -c 'import sys
a = sys.argv[1:sys.argv.index("--")]; b = sys.argv[sys.argv.index("--") + 1:]
def parse(xs):
    return sorted(tuple(int(v) for v in x.split("-")) for x in xs)
out = []
for s, e in parse(a):
    pieces = [(s, e)]
    for bs, be in parse(b):
        pieces = [q for ps, pe in pieces for q in ((ps, min(pe, bs - 1)), (max(ps, be + 1), pe)) if q[0] <= q[1]]
    for ps, pe in pieces:
        if out and ps <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], pe))
        else:
            out.append((ps, pe))
print(" ".join(f"{s}-{e}" for s, e in out))' "$@"
}

# _sbid_conflict KIND USER UID RANGES: 0 when no local account (KIND uid: /etc/passwd) has an id in RANGES and no other
# owner's line in /etc/sub$KIND overlaps them; else 1 with SBID_WHY. Retired gids are not checked against /etc/group
# (2.6.19, C18-5): a retired gid is never killed or filtered, only searched for setgid files when it is retired, and the
# group of an old primary gid normally still exists.
_sbid_conflict() {
	local kind="$1" user="$2" uid="$3" ranges="$4" r s e hit
	[ -n "$ranges" ] || return 0
	for r in $ranges; do
		s="${r%-*}" e="${r#*-}"
		if [ "$kind" = uid ]; then
			hit="$(/usr/bin/awk -F: -v s="$s" -v e="$e" '$3 ~ /^[0-9]+$/ && $3 + 0 >= s + 0 && $3 + 0 <= e + 0 {print $1 " (" $3 ")"; exit}' /etc/passwd)"
			[ -z "$hit" ] || _sbid_why "retired uid range $r of $user contains local account $hit" || return 1
		fi
		hit="$(/usr/bin/awk -F: -v s="$s" -v e="$e" -v u="$user" -v id="$uid" '$1 != u && $1 != id && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $2 + 0 <= e + 0 && $2 + $3 - 1 >= s + 0 {print $0; exit}' "/etc/sub$kind" 2>/dev/null)"
		[ -z "$hit" ] || _sbid_why "retired $kind range $r of $user overlaps /etc/sub$kind line '$hit'" || return 1
	done
	return 0
}

# _sbid_subids KIND USER UID GID: the subordinate KIND (uid|gid) ranges of USER from /etc/sub$KIND -> SBID_SUBIDS.
# Both files follow the same rules (shadow's find_range: newuidmap and newgidmap grant every range whose owner is
# the caller's user name, its uid as a number, or another name that resolves to the same uid), and both get the
# same refusals. For gids the database checked against is /etc/group (Phase 2.6.15, A14-F5: a subordinate gid
# range that covers a local group would hand the sandbox that group's files), plus the user's primary gid.
_sbid_subids() {
	local kind="$1" user="$2" uid="$3" gid="$4" file="/etc/sub$1" db line owner start count end src u name own
	local -a all=() mine=()
	[ "$kind" = uid ] && { db=/etc/passwd; own="$uid"; } || { db=/etc/group; own="$gid"; }
	src="$(/usr/bin/sed -n 's/^[[:space:]]*subid:[[:space:]]*\([^#]*\).*/\1/p' /etc/nsswitch.conf 2>/dev/null | /usr/bin/tr -s ' \t\n' ' ')"
	src="${src% }"
	[ -z "$src" ] || [ "$src" = files ] || _sbid_why "nsswitch.conf has 'subid: $src': subordinate ids come from a plugin, not from $file" || return 1
	_sbid_root_file "$file" || _sbid_why "$file is missing, not root-owned, writable by others or in an unsafe directory" || return 1
	_sbid_root_file "$db" || _sbid_why "$db is missing, not root-owned, writable by others or in an unsafe directory" || return 1
	while IFS= read -r line || [ -n "$line" ]; do
		case "$line" in '' | '#'*) continue ;; esac
		[[ "$line" =~ ^([^:[:space:]]+):(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9})$ ]] || _sbid_why "malformed line in $file: '$line'" || return 1
		owner="${BASH_REMATCH[1]}" start="${BASH_REMATCH[2]}" count="${BASH_REMATCH[3]}"
		end=$((start + count - 1))
		[ "$start" -ge 1 ] && [ "$count" -ge 1 ] && [ "$end" -le 4294967294 ] || _sbid_why "invalid range in $file: '$line'" || return 1
		all+=("$start $end $owner")
		if [ "$owner" = "$user" ] || [ "$owner" = "$uid" ]; then
			mine+=("$start-$end")
		elif [[ ! "$owner" =~ ^[0-9]+$ ]]; then
			# Another name with the same uid is granted these ranges too; an unresolvable name grants nothing
			# to anyone at that moment.
			u="$(/usr/bin/getent passwd "$owner" 2>/dev/null | /usr/bin/cut -d: -f3)"
			[ "$u" != "$uid" ] || _sbid_why "$file owner '$owner' resolves to uid $uid as well" || return 1
		fi
	done <"$file"
	[ "${#mine[@]}" -gt 0 ] || _sbid_why "$file has no range for $user" || return 1
	line="$(printf '%s\n' "${all[@]}" | /usr/bin/sort -n -k1,1 | /usr/bin/awk 'NR > 1 && $1 <= pe {print po " and " $3; exit} {pe = $2; po = $3}')"
	[ -z "$line" ] || _sbid_why "overlapping ranges in $file ($line)" || return 1
	SBID_SUBIDS="$(printf '%s\n' "${mine[@]}" | /usr/bin/sort -n -t- -k1,1 | /usr/bin/tr '\n' ' ')"
	SBID_SUBIDS="${SBID_SUBIDS% }"
	for line in $SBID_SUBIDS; do
		start="${line%-*}" end="${line#*-}"
		[ "$own" -lt "$start" ] || [ "$own" -gt "$end" ] || _sbid_why "range $line in $file contains $user's own $kind $own" || return 1
		name="$(/usr/bin/awk -F: -v s="$start" -v e="$end" '$3 ~ /^[0-9]+$/ && $3 + 0 >= s + 0 && $3 + 0 <= e + 0 {print $1 " (" $3 ")"; exit}' "$db")"
		[ -z "$name" ] || _sbid_why "range $line in $file contains the $kind of local $([ "$kind" = uid ] && echo account || echo group) $name" || return 1
	done
	return 0
}

# Subordinate uid and gid ranges of USER (uid UID, primary gid GID) -> SBID_SUBUIDS, SBID_SUBGIDS.
sbid_subids() {
	_sbid_subids uid "$1" "$2" "$3" || return 1
	SBID_SUBUIDS="$SBID_SUBIDS"
	_sbid_subids gid "$1" "$2" "$3" || return 1
	SBID_SUBGIDS="$SBID_SUBIDS"
}

sbid_discover() {
	local user="$1" n u
	SBID_USER="" SBID_UID="" SBID_GID="" SBID_SUBUIDS="" SBID_SUBGIDS="" SBID_WHY=""
	[[ "$user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || _sbid_why "invalid user name '$user'" || return 1
	_sbid_root_file /etc/passwd || _sbid_why "/etc/passwd is not a root-owned file only root can write" || return 1
	n="$(/usr/bin/awk -F: -v u="$user" '$1 == u' /etc/passwd | /usr/bin/wc -l)"
	[ "$n" = 1 ] || _sbid_why "$user has $n entries in /etc/passwd (it must be exactly one local account)" || return 1
	IFS=: read -r _ _ SBID_UID SBID_GID _ < <(/usr/bin/awk -F: -v u="$user" '$1 == u' /etc/passwd)
	_sbid_num "$SBID_UID" && [ "$SBID_UID" != 0 ] && _sbid_num "$SBID_GID" || _sbid_why "$user has an invalid uid/gid in /etc/passwd" || return 1
	n="$(/usr/bin/awk -F: -v u="$user" -v id="$SBID_UID" '$3 == id && $1 != u {print $1}' /etc/passwd | /usr/bin/tr '\n' ' ')"
	[ -z "$n" ] || _sbid_why "uid $SBID_UID of $user is shared with ${n% }" || return 1
	u="$(/usr/bin/getent passwd "$user" 2>/dev/null | /usr/bin/cut -d: -f3)"
	[ "$u" = "$SBID_UID" ] || _sbid_why "NSS reports uid '${u:-none}' for $user, /etc/passwd $SBID_UID" || return 1
	u="$(/usr/bin/getent passwd "$SBID_UID" 2>/dev/null | /usr/bin/cut -d: -f1)"
	[ "$u" = "$user" ] || _sbid_why "NSS resolves uid $SBID_UID to '${u:-nothing}', not $user" || return 1
	sbid_subids "$user" "$SBID_UID" "$SBID_GID" || return 1
	SBID_USER="$user"
}

sbid_write() {
	local f="$1" tmp
	tmp="$(/usr/bin/mktemp "$(/usr/bin/dirname -- "$f")/.sandbox-identity.XXXXXX")" || return 1
	{
		echo "# DEP sandbox identity, written by install-firewall.sh (Phase 2.6.13, subgids 2.6.15). Authoritative for the"
		echo "# sandbox firewall (set sandbox_uids) and for the root teardown and gates (sandbox-cleanup.sh); never edit it"
		echo "# by hand: rerun install-firewall.sh after changing the account, /etc/subuid or /etc/subgid."
		echo "user=$SBID_USER"
		echo "uid=$SBID_UID"
		echo "gid=$SBID_GID"
		echo "subuids=$SBID_SUBUIDS"
		echo "subgids=$SBID_SUBGIDS"
		echo "retired_uids=$SBID_RETIRED"
		echo "retired_gids=$SBID_RETIRED_GIDS"
	} >"$tmp" && /usr/bin/chmod 0644 "$tmp" && /usr/bin/mv -fT -- "$tmp" "$f" || { /usr/bin/rm -f -- "$tmp"; return 1; }
}

sbid_load() {
	local f="${1:-$SBID_FILE}" line k v seen=" "
	SBID_USER="" SBID_UID="" SBID_GID="" SBID_SUBUIDS="" SBID_SUBGIDS="" SBID_RETIRED="" SBID_RETIRED_GIDS="" SBID_WHY=""
	_sbid_root_file "$f" || _sbid_why "$f is missing, not a regular root-owned file, writable by others or in an unsafe directory (install-firewall.sh writes it)" || return 1
	while IFS= read -r line || [ -n "$line" ]; do
		case "$line" in '' | '#'*) continue ;; esac
		[[ "$line" =~ ^(user|uid|gid|subuids|subgids|retired_uids|retired_gids)=(.*)$ ]] || _sbid_why "$f: unexpected line '$line'" || return 1
		k="${BASH_REMATCH[1]}" v="${BASH_REMATCH[2]}"
		[[ "$seen" != *" $k "* ]] || _sbid_why "$f: $k given twice" || return 1
		seen="$seen$k "
		case "$k" in user) SBID_USER="$v" ;; uid) SBID_UID="$v" ;; gid) SBID_GID="$v" ;; subuids) SBID_SUBUIDS="$v" ;; subgids) SBID_SUBGIDS="$v" ;;
		retired_uids) SBID_RETIRED="$v" ;; retired_gids) SBID_RETIRED_GIDS="$v" ;; esac
	done <"$f"
	[[ "$SBID_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || _sbid_why "$f: invalid or missing user" || return 1
	_sbid_num "$SBID_UID" && [ "$SBID_UID" != 0 ] || _sbid_why "$f: invalid or missing uid (never 0)" || return 1
	_sbid_num "$SBID_GID" || _sbid_why "$f: invalid or missing gid" || return 1
	_sbid_ranges_ok "$SBID_SUBUIDS" "$SBID_UID" || _sbid_why "$f: invalid or missing subuids (ascending, non-overlapping start-end ranges without the uid)" || return 1
	_sbid_ranges_ok "$SBID_SUBGIDS" "$SBID_GID" || _sbid_why "$f: invalid or missing subgids (ascending, non-overlapping start-end ranges without the gid)" || return 1
	# Retired ranges (2.6.17; absent in older files = none): valid, and disjoint from the current uid and ranges.
	[ -z "$SBID_RETIRED" ] || { _sbid_ranges_ok "$SBID_RETIRED" "$SBID_UID" && [ "$(_sbid_ranges $SBID_RETIRED -- "$SBID_UID-$SBID_UID" $SBID_SUBUIDS)" = "$SBID_RETIRED" ]; } \
		|| _sbid_why "$f: invalid retired_uids (ascending, non-overlapping, disjoint from the uid and subuids)" || return 1
	[ -z "$SBID_RETIRED_GIDS" ] || { _sbid_ranges_ok "$SBID_RETIRED_GIDS" "$SBID_GID" && [ "$(_sbid_ranges $SBID_RETIRED_GIDS -- $SBID_SUBGIDS)" = "$SBID_RETIRED_GIDS" ]; } \
		|| _sbid_why "$f: invalid retired_gids (ascending, non-overlapping, disjoint from the gid and subgids)" || return 1
}

# After sbid_discover (the new identity in SBID_*): the retired uids and gids, from the previous identity file F
# (none when F does not exist; refuses when F exists but is not valid: what it recorded could not be retired).
# With "drop" as $2, nothing is carried (install-firewall.sh --retire-old-ranges; it kills and scans first), and
# SBID_DROPPED / SBID_DROPPED_GIDS say what would have been retired.
sbid_retire_from() {
	local f="$1" mode="${2:-keep}" user="$SBID_USER" uid="$SBID_UID" gid="$SBID_GID" sub="$SBID_SUBUIDS" subg="$SBID_SUBGIDS" ru="" rg="" n
	SBID_RETIRED="" SBID_RETIRED_GIDS="" SBID_DROPPED="" SBID_DROPPED_GIDS=""
	if [ -e "$f" ] || [ -L "$f" ]; then
		sbid_load "$f" || { SBID_WHY="the previous identity cannot be read, so its uids cannot be retired safely: $SBID_WHY (restore it from /var/backups/dep-firewall/, or remove it deliberately)"
			SBID_USER="$user" SBID_UID="$uid" SBID_GID="$gid" SBID_SUBUIDS="$sub" SBID_SUBGIDS="$subg"; return 1; }
		ru="$(_sbid_ranges "$SBID_UID-$SBID_UID" $SBID_SUBUIDS $SBID_RETIRED -- "$uid-$uid" $sub)"
		# The old primary gid too (2.6.19, C18-5): the sandbox may have left a setgid file of it.
		rg="$(_sbid_ranges "$SBID_GID-$SBID_GID" $SBID_SUBGIDS $SBID_RETIRED_GIDS -- "$gid-$gid" $subg)"
	fi
	SBID_USER="$user" SBID_UID="$uid" SBID_GID="$gid" SBID_SUBUIDS="$sub" SBID_SUBGIDS="$subg" SBID_RETIRED="" SBID_RETIRED_GIDS=""
	if [ "$mode" = drop ]; then SBID_DROPPED="$ru" SBID_DROPPED_GIDS="$rg"; else SBID_RETIRED="$ru" SBID_RETIRED_GIDS="$rg"; fi
	_sbid_conflict uid "$user" "$uid" "$ru" && _sbid_conflict gid "$user" "$uid" "$rg" \
		|| { SBID_WHY="$SBID_WHY (retire it with install-firewall.sh --retire-old-ranges before giving it to anyone else)"; return 1; }
	n="$(/usr/bin/python3 -I -S -c 'import sys; print(1 + sum(int(r.split("-")[1]) - int(r.split("-")[0]) + 1 for r in sys.argv[1:]))' $SBID_SUBUIDS $SBID_RETIRED)"
	[ "$n" -le "$SBID_MAX_UIDS" ] || _sbid_why "the sandbox would have $n uids (subordinate and retired ranges), more than the $SBID_MAX_UIDS the teardown signals in its bound; retire old ranges first" || return 1
}

sbid_account_state() {
	local want_uid="$SBID_UID" want_sub="$SBID_SUBUIDS" want_subg="$SBID_SUBGIDS" n uid other u
	SBID_STATE=UNKNOWN
	_sbid_root_file /etc/passwd || { SBID_WHY="/etc/passwd cannot be trusted or read"; return 1; }
	# A retired range given to another account since: killing it would hit that account (2.6.17).
	if ! _sbid_conflict uid "$SBID_USER" "$want_uid" "$SBID_RETIRED" || ! _sbid_conflict gid "$SBID_USER" "$want_uid" "$SBID_RETIRED_GIDS"; then
		SBID_STATE=MISMATCH; return 1
	fi
	n="$(/usr/bin/awk -F: -v u="$SBID_USER" '$1 == u' /etc/passwd | /usr/bin/wc -l)"
	other="$(/usr/bin/awk -F: -v u="$SBID_USER" -v id="$want_uid" '$3 == id && $1 != u {print $1; exit}' /etc/passwd)"
	if [ -n "$other" ]; then SBID_STATE=MISMATCH SBID_WHY="the recorded uid $want_uid now belongs to local account $other"; return 1; fi
	if [ "$n" = 0 ]; then
		if /usr/bin/getent passwd "$SBID_USER" >/dev/null 2>&1 || /usr/bin/getent passwd "$want_uid" >/dev/null 2>&1; then
			SBID_STATE=MISMATCH SBID_WHY="$SBID_USER is not in /etc/passwd but NSS still resolves $SBID_USER or uid $want_uid"; return 1
		fi
		SBID_STATE=MISSING SBID_WHY="$SBID_USER is no longer in /etc/passwd (recorded uid $want_uid)"; return 1
	fi
	[ "$n" = 1 ] || { SBID_STATE=MISMATCH SBID_WHY="$SBID_USER has $n entries in /etc/passwd"; return 1; }
	uid="$(/usr/bin/awk -F: -v u="$SBID_USER" '$1 == u {print $3}' /etc/passwd)"
	[ "$uid" = "$want_uid" ] || { SBID_STATE=MISMATCH SBID_WHY="$SBID_USER has uid $uid in /etc/passwd, recorded $want_uid"; return 1; }
	u="$(/usr/bin/getent passwd "$SBID_USER" 2>/dev/null | /usr/bin/cut -d: -f3)"
	if [ -z "$u" ]; then SBID_STATE=UNKNOWN SBID_WHY="NSS cannot resolve $SBID_USER although /etc/passwd has it (NSS failure?)"; return 1; fi
	[ "$u" = "$want_uid" ] || { SBID_STATE=MISMATCH SBID_WHY="NSS reports uid $u for $SBID_USER, recorded $want_uid"; return 1; }
	uid="$(/usr/bin/awk -F: -v u="$SBID_USER" '$1 == u {print $4}' /etc/passwd)"
	[ "$uid" = "$SBID_GID" ] || { SBID_STATE=MISMATCH SBID_WHY="$SBID_USER has primary gid $uid in /etc/passwd, recorded $SBID_GID"; return 1; }
	if ! sbid_subids "$SBID_USER" "$want_uid" "$SBID_GID"; then
		SBID_STATE=UNKNOWN SBID_WHY="subordinate ids cannot be verified: $SBID_WHY"; SBID_SUBUIDS="$want_sub" SBID_SUBGIDS="$want_subg"; return 1
	fi
	if [ "$SBID_SUBUIDS" != "$want_sub" ] || [ "$SBID_SUBGIDS" != "$want_subg" ]; then
		# The account and its uid are unchanged and the new ranges are valid: they are the sandbox's too, but the
		# table does not filter them yet (2.6.15, B14-F1). STALE: gates refuse; the teardown kills both sets.
		SBID_WHY="/etc/subuid and /etc/subgid grant $SBID_USER '$SBID_SUBUIDS' / '$SBID_SUBGIDS', recorded '$want_sub' / '$want_subg' (rerun install-firewall.sh)"
		SBID_STALE_SUBUIDS="$SBID_SUBUIDS"
		SBID_STATE=STALE SBID_SUBUIDS="$want_sub" SBID_SUBGIDS="$want_subg"; return 1
	fi
	SBID_STATE=OK SBID_WHY=""
}

sbid_nft_elements() {
	local out="$SBID_UID" r
	for r in $SBID_SUBUIDS $SBID_RETIRED; do out="$out, $r"; done
	echo "$out"
}

sbid_kill_ranges() { echo $SBID_SUBUIDS $SBID_RETIRED; }

# Setuid exposure (Phase 2.6.19, C18-1/C18-4). Uid hopping -- the only way a sandbox process outside its cgroup
# boundary could outrun a teardown (2.6.18, C18-1) -- needs a setuid file owned by a sandbox uid on a filesystem that
# some mount exposes without nosuid. Another user (or root) running such a file is also the only way sandbox code gets
# OUTSIDE the boundary without root's help. One scanner, run as root in a private mount namespace:
#   sbid_setuid_scan exposure   every filesystem with a mount lacking nosuid: no inode owned by a sandbox uid (its owner
#                               can make it setuid), no setgid file or group-writable directory of a sandbox gid, no
#                               directory the primary uid can reach and write (access check: mode bits and ACLs);
#   sbid_setuid_scan retire U G every file-holding filesystem, nosuid or not: no setuid file of uids U, no setgid file of
#                               gids G (install-firewall.sh --retire-old-ranges).
# Each mount root is bound non-recursively into a scratch directory, so directories hidden under other mounts are
# searched too; a mount that is itself covered by another mount on the same mountpoint cannot be reached and refuses.
# Prints one line per finding; returns 0 nothing found, 1 findings, 3 cannot tell (any read, bind or walk error).
# Not covered (documented residual): filesystems not mounted in root's mount namespace, superblock parts no mount
# exposes, and ACL entries that grant a subordinate uid or gid write access.
SBID_SCAN='import errno, os, stat, subprocess, sys, tempfile
# Setuid/setgid exposure of the sandbox (Phase 2.6.19, C18-1/C18-4). Run as root in a PRIVATE mount namespace
# (unshare -m --propagation private). Usage: scan MODE SUID SGID UIDRANGES GIDRANGES
#   retire:   every file-holding filesystem (nosuid or not: a mount option can change later): any setuid file owned by
#             a uid in UIDRANGES or setgid file of a gid in GIDRANGES is a hit;
#   exposure: every filesystem some mount exposes WITHOUT nosuid: any inode owned by a uid in UIDRANGES (its owner can
#             make it setuid), any setgid file or group-writable directory of a gid in GIDRANGES, and any directory SUID
#             can reach and write (access check as SUID: mode bits and ACLs) is a hit.
# Every mount root is bound non-recursively into a scratch directory, so directories hidden under other mounts are
# searched too. Exit 0 nothing found, 1 hits (listed), 3 cannot tell (listed): an unreadable mount table, a mount that
# cannot be reached (shadowed by a mount on the same mountpoint), a bind or walk error.
SKIP = {"proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "debugfs", "tracefs", "securityfs", "pstore", "bpf",
        "configfs", "fusectl", "hugetlbfs", "autofs", "binfmt_misc", "nsfs", "efivarfs", "rpc_pipefs"}
mode, suid, sgid = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def rs(x): return [tuple(map(int, r.split("-"))) for r in x.split()]
U, G = rs(sys.argv[4]), rs(sys.argv[5])
def inr(v, rr): return any(a <= v <= b for a, b in rr)
hits, doubts = [], []
def unescape(s): return s.encode().decode("unicode_escape").encode("latin-1").decode("utf-8", "surrogateescape")
def mnt_id(path):
    # (mount id, stat) of what PATH resolves to: the mount must be the topmost one there, or it cannot be reached.
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        for line in open(f"/proc/self/fdinfo/{fd}"):
            if line.startswith("mnt_id:"):
                return int(line.split()[1]), st
    finally:
        os.close(fd)
    raise OSError(errno.EIO, "no mnt_id")
def check_file(st, name):
    m = st.st_mode
    if stat.S_ISREG(m) and ((m & stat.S_ISUID and inr(st.st_uid, U)) or (m & stat.S_ISGID and inr(st.st_gid, G))):
        hits.append(f"setuid/setgid file {name} (uid {st.st_uid}, gid {st.st_gid}, mode {m & 0o7777:o})")
    elif mode == "exposure" and inr(st.st_uid, U):
        hits.append(f"{name} is owned by sandbox uid {st.st_uid}")
def walk_root(top, sb_dev, expose):
    stack = [top]
    while stack:
        d = stack.pop()
        with os.scandir(d) as it:
            for e in it:
                st = e.stat(follow_symlinks=False)
                if st.st_dev != sb_dev:
                    continue
                m = st.st_mode
                rel = e.path[len(top):] or "/"
                if stat.S_ISDIR(m):
                    stack.append(e.path)
                if stat.S_ISLNK(m):
                    continue
                if stat.S_ISREG(m) and ((m & stat.S_ISUID and inr(st.st_uid, U)) or (m & stat.S_ISGID and inr(st.st_gid, G))):
                    hits.append(f"setuid/setgid file {rel} (uid {st.st_uid}, gid {st.st_gid}, mode {m & 0o7777:o})")
                elif expose and inr(st.st_uid, U):
                    hits.append(f"{rel} is owned by sandbox uid {st.st_uid}")
                elif expose and stat.S_ISDIR(m) and m & 0o020 and inr(st.st_gid, G):
                    hits.append(f"directory {rel} is writable by sandbox gid {st.st_gid}")
                if len(hits) > 50:
                    return
def walk_suid(jobs):
    # As SUID (and its primary gid only): every directory it can reach from the real mountpoint and write.
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        out = os.fdopen(w, "w")
        code = 0
        try:
            os.setgroups([]); os.setresgid(sgid, sgid, sgid); os.setresuid(suid, suid, suid)
            for real, top in jobs:
                try:
                    os.stat(real)   # path resolution as SUID: an unreachable mountpoint hides the mount from it
                except PermissionError:
                    continue
                stack = [top]
                while stack:
                    d = stack.pop()
                    if os.access(d, os.W_OK | os.X_OK):
                        out.write(f"H directory {real.rstrip("/")}{d[len(top):]} is writable by sandbox uid {suid}\n")
                    try:
                        with os.scandir(d) as it:
                            for e in it:
                                if e.is_dir(follow_symlinks=False):
                                    stack.append(e.path)
                    except PermissionError:
                        continue   # not searchable by SUID: nothing below is reachable for it
        except OSError as e:
            out.write(f"D walk as uid {suid}: {e}\n"); code = 3
        out.close()
        os._exit(code)
    os.close(w)
    for line in os.fdopen(r):
        (hits if line[0] == "H" else doubts).append(line[2:].rstrip("\n"))
    _, st = os.waitpid(pid, 0)
    if st:
        doubts.append(f"walk as uid {suid} ended with status {st:#x}")
try:
    mounts = []
    with open("/proc/self/mountinfo") as f:
        for line in f:
            a = line.split()
            sep = a.index("-")
            mounts.append({"id": int(a[0]), "dev": a[2], "root": unescape(a[3]), "point": unescape(a[4]),
                           "opts": a[5].split(","), "fstype": a[sep + 1], "super": a[sep + 3].split(",")})
    if not mounts:
        raise OSError(errno.EIO, "empty mount table")
except (OSError, ValueError, IndexError) as e:
    print(f"  cannot tell: mount table: {e}"); sys.exit(3)
sbs = {}
for m in mounts:
    if m["fstype"] not in SKIP:
        sbs.setdefault(m["dev"], []).append(m)
scratch = tempfile.mkdtemp(prefix="dep-scan.", dir="/run")
os.chmod(scratch, 0o711)
jobs = []
try:
    for dev, ms in sorted(sbs.items()):
        exposed = any("nosuid" not in m["opts"] for m in ms)
        if mode == "exposure" and not exposed:
            continue
        expose = mode == "exposure"
        roots = []
        for m in sorted(ms, key=lambda m: len(m["root"])):
            if any(m["root"] == r or m["root"].startswith(r.rstrip("/") + "/") for r, _ in roots):
                continue
            roots.append((m["root"], m))
        for root, m in roots:
            point, fstype = m["point"], m["fstype"]
            try:
                mid, st = mnt_id(point)
                if mid != m["id"]:
                    doubts.append(f"{point} ({fstype}, {dev}) is covered by another mount and cannot be searched")
                    continue
                if not stat.S_ISDIR(st.st_mode):   # a single file bound over another (it has no directory to search)
                    check_file(st, point)
                    continue
                tgt = os.path.join(scratch, str(m["id"]))
                os.mkdir(tgt)
                subprocess.run(["/usr/bin/mount", "--bind", "--", m["point"], tgt], check=True, capture_output=True)
                sb_dev = os.lstat(tgt).st_dev
                walk_root(tgt, sb_dev, expose)
                if expose and "rw" in m["super"]:
                    jobs.append((m["point"], tgt))
            except (OSError, subprocess.CalledProcessError) as e:
                why = e.stderr.decode(errors="replace").strip() if isinstance(e, subprocess.CalledProcessError) else str(e)
                doubts.append(f"{point} ({fstype}): {why}")
    if jobs:
        walk_suid(jobs)
finally:
    for n in os.listdir(scratch):
        subprocess.run(["/usr/bin/umount", "-l", os.path.join(scratch, n)], capture_output=True)
        try: os.rmdir(os.path.join(scratch, n))
        except OSError: pass
    try: os.rmdir(scratch)
    except OSError: pass
for h in hits[:50]: print(f"  {h}")
for d in doubts: print(f"  cannot tell: {d}")
sys.exit(3 if doubts else 1 if hits else 0)
'
sbid_setuid_scan() { # MODE [UIDRANGES GIDRANGES]
	local u="${2:-}" g="${3:-}"
	if [ "$1" = exposure ]; then
		u="$SBID_UID-$SBID_UID $SBID_SUBUIDS $SBID_RETIRED" g="$SBID_GID-$SBID_GID $SBID_SUBGIDS $SBID_RETIRED_GIDS"
	fi
	/usr/bin/unshare -m --propagation private /usr/bin/python3 -I -S -c "$SBID_SCAN" "$1" "$SBID_UID" "$SBID_GID" "$u" "$g"
}
