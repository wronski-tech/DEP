"""Allowlisting HTTPS egress proxy for the verifier's network checks (docs/execution-plane.md).

The host firewall lets sandbox containers (user dep-sandbox) reach nothing but this proxy on the host's
loopback; this process (user dep-egress) is the only path to the internet. It accepts only
`CONNECT host:443` for host names on the allowlist, resolves them itself, refuses names that resolve to
any non-public address (private, loopback, link-local, metadata, ...), and connects to the address it
checked, so a DNS answer cannot redirect a tunnel to an internal service. Everything else gets an HTTP
error and is logged. TLS is not intercepted: the proxy sees only host names and byte counts.

    python -m dep_api.egress_proxy        # settings from DEP_EGRESS_* (see EgressSettings)
"""

import asyncio
import ipaddress
import logging
import socket
import time
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from dep_api.logging import configure_logging

log = logging.getLogger("dep.egress")

Resolver = Callable[[str, int], Awaitable[list[str]]]

# Destinations never allowed, on top of ipaddress' own non-global classification (which already covers
# RFC 1918, loopback, link-local including 169.254.169.254, CGNAT, documentation and reserved ranges).
_BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "fd00:ec2::/32", "64:ff9b::/96", "::ffff:0:0/96",
)]


class EgressSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DEP_EGRESS_", extra="ignore")

    listen_host: str = "127.0.0.1"
    listen_port: int = Field(default=3128, ge=1, le=65535)
    # One host name per line; "*.example.com" allows subdomains (not example.com itself). # comments.
    allowlist_file: Path = Path("/etc/dep-egress/allowlist")
    # Extra addresses or networks to refuse (for example the Control Plane's public address).
    deny_networks: list[str] = []
    max_connections: int = Field(default=256, ge=1)
    idle_timeout_s: float = Field(default=300, gt=0)
    connect_timeout_s: float = Field(default=15, gt=0)


def load_allowlist(path: Path) -> list[str]:
    entries = []
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line:
            continue
        name = line.removeprefix("*.")
        if not name or any(not (c.isalnum() or c in ".-") for c in name) or ".." in name or name.startswith("."):
            raise ValueError(f"invalid allowlist entry {raw!r}")
        entries.append(line)
    return entries


def host_allowed(host: str, allowlist: Iterable[str]) -> bool:
    host = host.lower().rstrip(".")
    for entry in allowlist:
        if entry.startswith("*."):
            if host.endswith(entry[1:]) and host != entry[2:]:
                return True
        elif host == entry:
            return True
    return False


def address_allowed(addr: str, extra_denied: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network] = ()) -> bool:
    ip = ipaddress.ip_address(addr)
    if not ip.is_global or ip.is_multicast:
        return False
    return not any(ip in net for net in [*_BLOCKED, *extra_denied])


async def system_resolver(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


class EgressProxy:
    def __init__(self, allowlist: list[str], *, resolver: Resolver = system_resolver,
                 address_check: Callable[[str], bool] | None = None, max_connections: int = 256,
                 idle_timeout_s: float = 300, connect_timeout_s: float = 15) -> None:
        self.allowlist = allowlist
        self.resolver = resolver
        self.address_check = address_check or address_allowed
        self.slots = asyncio.Semaphore(max_connections)
        self.idle_timeout_s = idle_timeout_s
        self.connect_timeout_s = connect_timeout_s

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        started = time.monotonic()
        host, port, decision, sent, received = "", 0, "error", 0, 0
        try:
            if self.slots.locked():
                decision = "busy"
                await _reply(writer, 503, "too many connections")
                return
            async with self.slots:
                try:
                    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
                except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
                    decision = "bad_request"
                    await _reply(writer, 400, "bad request")
                    return
                method, _, rest = head.split(b"\r\n", 1)[0].decode("latin-1").partition(" ")
                target = rest.split(" ", 1)[0]
                if method != "CONNECT":
                    decision = "method"
                    await _reply(writer, 405, "only CONNECT is allowed")
                    return
                host, _, port_text = target.rpartition(":")
                port = int(port_text) if port_text.isdigit() else 0
                if port != 443 or not host or host.startswith("["):
                    decision = "port_or_literal"
                    await _reply(writer, 403, "only host names on port 443")
                    return
                try:
                    ipaddress.ip_address(host)
                    decision = "ip_literal"
                    await _reply(writer, 403, "IP addresses are not allowed")
                    return
                except ValueError:
                    pass
                if not host_allowed(host, self.allowlist):
                    decision = "not_allowlisted"
                    await _reply(writer, 403, "host is not on the allowlist")
                    return
                try:
                    addresses = await asyncio.wait_for(self.resolver(host, port), self.connect_timeout_s)
                except (OSError, TimeoutError):
                    decision = "dns_failed"
                    await _reply(writer, 502, "name resolution failed")
                    return
                if not addresses or not all(self.address_check(a) for a in addresses):
                    decision = "non_public_address"
                    await _reply(writer, 403, "host resolves to a non-public address")
                    return
                try:
                    up_reader, up_writer = await asyncio.wait_for(
                        asyncio.open_connection(addresses[0], port), self.connect_timeout_s)
                except (OSError, TimeoutError):
                    decision = "connect_failed"
                    await _reply(writer, 502, "upstream connection failed")
                    return
                decision = "allowed"
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await writer.drain()
                sent, received = await asyncio.gather(
                    self._pipe(reader, up_writer), self._pipe(up_reader, writer))
        except Exception as exc:  # one broken client must not stop the proxy
            log.warning("egress connection error", extra={"ctx": {"error": type(exc).__name__}})
        finally:
            writer.close()
            log.info("egress", extra={"ctx": {"host": host[:255], "port": port, "decision": decision,
                                              "bytes_out": sent, "bytes_in": received,
                                              "seconds": round(time.monotonic() - started, 1)}})

    async def _pipe(self, src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> int:
        total = 0
        try:
            while True:
                chunk = await asyncio.wait_for(src.read(65536), self.idle_timeout_s)
                if not chunk:
                    break
                total += len(chunk)
                dst.write(chunk)
                await dst.drain()
        except (OSError, TimeoutError):
            pass
        finally:
            if not dst.is_closing():
                try:
                    dst.write_eof()
                except OSError:
                    dst.close()
        return total


async def _reply(writer: asyncio.StreamWriter, status: int, text: str) -> None:
    reason = {400: "Bad Request", 403: "Forbidden", 405: "Method Not Allowed", 502: "Bad Gateway",
              503: "Service Unavailable"}[status]
    body = (text + "\n").encode()
    writer.write(f"HTTP/1.1 {status} {reason}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                 + body)
    try:
        await writer.drain()
    except OSError:
        pass


async def main() -> None:
    settings = EgressSettings()
    denied = [ipaddress.ip_network(n, strict=False) for n in settings.deny_networks]
    proxy = EgressProxy(load_allowlist(settings.allowlist_file),
                        address_check=lambda a: address_allowed(a, denied),
                        max_connections=settings.max_connections, idle_timeout_s=settings.idle_timeout_s,
                        connect_timeout_s=settings.connect_timeout_s)
    server = await asyncio.start_server(proxy.handle, settings.listen_host, settings.listen_port)
    log.info("egress proxy started", extra={"ctx": {"listen": f"{settings.listen_host}:{settings.listen_port}",
                                                    "allowlist": proxy.allowlist}})
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    configure_logging()
    asyncio.run(main())
