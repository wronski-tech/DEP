"""The listening socket systemd passes to a socket-activated service (sd_listen_fds(3) protocol).

With socket activation PID 1 creates and holds the listening socket for as long as the socket unit is
active, also while the service is restarting or dead, so no other local process can bind the port in
between (Phase 2.6.5). The service receives it as file descriptor 3 with LISTEN_FDS=1 and LISTEN_PID set
to its own PID. This module accepts exactly that, and only a listening TCP socket on the expected
loopback address and port; anything else stops the service instead of silently binding by itself.
"""

import ipaddress
import os
import socket

SD_LISTEN_FDS_START = 3


def inherited_socket(host: str, port: int) -> socket.socket | None:
    """The socket from systemd, or None when the process was not socket-activated (no LISTEN_FDS)."""
    fds, pid = os.environ.pop("LISTEN_FDS", None), os.environ.pop("LISTEN_PID", None)
    os.environ.pop("LISTEN_FDNAMES", None)
    if fds is None:
        return None
    if pid != str(os.getpid()) or fds != "1":
        raise SystemExit(f"socket activation: expected one socket for this process, got LISTEN_FDS={fds} "
                         f"LISTEN_PID={pid} (own PID {os.getpid()})")
    sock = socket.socket(fileno=SD_LISTEN_FDS_START)
    if sock.type != socket.SOCK_STREAM or not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
        raise SystemExit("socket activation: the passed socket is not a listening TCP socket")
    got_host, got_port = sock.getsockname()[:2]
    if not ipaddress.ip_address(got_host).is_loopback or (got_host, got_port) != (host, port):
        raise SystemExit(f"socket activation: the passed socket listens on {got_host}:{got_port}, "
                         f"expected the loopback address {host}:{port}")
    sock.set_inheritable(False)
    return sock
