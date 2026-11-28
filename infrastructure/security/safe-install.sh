# shellcheck shell=bash
# Sourced helper (Phase 2.6.9, A-F2): how the installers, which run as root, write into directories other
# users control. Rule: root never creates, writes, chowns or chmods a path below a directory that another
# user can change. Such a user can replace any entry with a symlink, and root's install -d -o, ">" and
# chown follow symlinks; that made every re-run of an installer a root escalation for the service users
# and the agent. So:
#
#   - inside a user's home or workspace, every write runs AS THAT USER (as_user, user_mkdir, user_write):
#     a symlink there can only lead to what the user could write anyway;
#   - root writes only into directories whose every component is root-owned and not writable by others
#     (for dep-sandbox's Podman: /etc/dep-sandbox and /etc/systemd/user, install-verifier.sh);
#     no_symlink_path() checks a path, and the preflight reports every managed path that is a symlink.
#
# The privilege drop uses setpriv (util-linux), not sudo: no PAM, no sudoers dependency, no secure_path.
# Uses absolute tool paths only.

SAFE_PATH=/usr/sbin:/usr/bin:/sbin:/bin

as_user() { # user command...: runs the command as user (its primary group and supplementary groups)
	local u="$1"; shift
	/usr/bin/setpriv --reuid="$u" --regid="$(/usr/bin/id -g -- "$u")" --init-groups --reset-env \
		/usr/bin/env PATH="$SAFE_PATH" "$@"
}

user_mkdir() { # user mode dir...: creates (or re-modes) directories as the user
	local u="$1" m="$2"; shift 2
	as_user "$u" /usr/bin/install -d -m "$m" -- "$@"
}

user_write() { # user mode file < content: replaces file atomically, as the user (temp file in the same directory)
	as_user "$1" /bin/sh -c 'umask 077; t="$(mktemp "$1.XXXXXXXX")" || exit 1
cat >"$t" && chmod "$2" "$t" && mv -fT "$t" "$1" || { rm -f "$t"; exit 1; }' sh "$3" "$2"
}

no_symlink_path() { # path: true when no existing component of the absolute path is a symlink
	local p="" part
	local -a parts
	IFS=/ read -ra parts <<<"${1#/}"
	for part in "${parts[@]}"; do
		[ -n "$part" ] || continue
		p="$p/$part"
		[ -L "$p" ] && return 1
		[ -e "$p" ] || return 0
	done
	return 0
}

