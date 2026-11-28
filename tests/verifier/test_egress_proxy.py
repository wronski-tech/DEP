"""The egress proxy's decisions, through real TCP connections against a local upstream. Name resolution is
replaced, so the tests can make an allowlisted name resolve to a private or metadata address (the DNS
rebinding case) without touching real DNS."""

import asyncio
import ipaddress
import socket
from collections.abc import AsyncIterator

import pytest
from pydantic import ValidationError

from dep_api.egress_proxy import (
    EgressProxy,
    EgressSettings,
    address_allowed,
    host_allowed,
    load_allowlist,
)

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.mark.parametrize(("host", "allowed"), [
    ("pypi.org", True), ("PyPI.org.", True), ("files.pythonhosted.org", True), ("a.b.pythonhosted.org", True),
    ("pythonhosted.org", False),  # "*.x" means subdomains only
    ("evilpypi.org", False), ("pypi.org.evil.com", False), ("registry.npmjs.org.evil", False),
])
def test_allowlist_matching(host: str, allowed: bool) -> None:
    assert host_allowed(host, ["pypi.org", "*.pythonhosted.org", "registry.npmjs.org"]) is allowed


@pytest.mark.parametrize(("addr", "allowed"), [
    ("151.101.0.223", True), ("2a04:4e42::223", True),
    ("10.1.2.3", False), ("172.16.0.1", False), ("192.168.1.1", False), ("127.0.0.1", False), ("::1", False),
    ("169.254.169.254", False), ("100.100.100.200", False), ("100.64.0.1", False), ("fd00:ec2::254", False),
    ("fe80::1", False), ("fc00::1", False), ("0.0.0.0", False), ("::ffff:10.0.0.1", False),
    ("64:ff9b::a00:1", False), ("224.0.0.1", False),
    ("::a9fe:a9fe", False), ("::7f00:1", False), ("::a00:1", False),   # IPv4-compatible (B-F7, 2.6.9)
])
def test_only_public_addresses(addr: str, allowed: bool) -> None:
    assert address_allowed(addr) is allowed


def test_extra_denied_networks() -> None:
    assert not address_allowed("203.0.113.10", [ipaddress.ip_network("203.0.113.0/24")])


def test_allowlist_file_rejects_garbage(tmp_path: pytest.TempPathFactory) -> None:
    path = tmp_path / "allow"  # type: ignore[operator]
    path.write_text("# comment\npypi.org  # inline\n*.npmjs.org\n\n")
    assert load_allowlist(path) == ["pypi.org", "*.npmjs.org"]
    path.write_text("pypi.org/simple\n")
    with pytest.raises(ValueError):
        load_allowlist(path)


@pytest.fixture
async def upstream() -> AsyncIterator[int]:
    """A TCP server standing in for the remote HTTPS host: answers 'hello' to whatever it receives."""
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(100)
        writer.write(b"hello:" + data)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()[1]


async def through_proxy(upstream_port: int, request: bytes, resolved: dict[str, list[str]],
                        dialled: list[str] | None = None) -> bytes:
    async def resolver(host: str, port: int) -> list[str]:
        return resolved[host]

    async def open_connection_redirect(addr: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        # Every checked public address is served by the local upstream on its ephemeral port.
        if dialled is not None:
            dialled.append(addr)
        return await original("127.0.0.1", upstream_port)

    original = asyncio.open_connection
    proxy = EgressProxy(["pypi.org", "*.npmjs.org"], resolver=resolver)
    server = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        asyncio.open_connection = open_connection_redirect  # type: ignore[assignment]
        try:
            reader, writer = await original("127.0.0.1", port)
            writer.write(request)
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            if b" 200 " in head.split(b"\r\n")[0]:
                writer.write(b"ping")
                await writer.drain()
                head += await asyncio.wait_for(reader.read(100), 5)
            writer.close()
            return head
        finally:
            asyncio.open_connection = original


async def test_allowlisted_public_host_is_tunnelled(upstream: int) -> None:
    out = await through_proxy(upstream, b"CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
                              {"pypi.org": ["151.101.0.223"]})
    assert out.startswith(b"HTTP/1.1 200") and out.endswith(b"hello:ping")


@pytest.mark.parametrize(("request_line", "resolved", "status"), [
    (b"CONNECT example.com:443", {"example.com": ["93.184.215.14"]}, b"403"),          # not allowlisted
    (b"CONNECT 151.101.0.223:443", {}, b"403"),                                         # IP literal
    (b"CONNECT [2a04:4e42::223]:443", {}, b"403"),                                      # IPv6 literal
    (b"CONNECT pypi.org:22", {"pypi.org": ["151.101.0.223"]}, b"403"),                  # not 443
    (b"CONNECT pypi.org:443", {"pypi.org": ["169.254.169.254"]}, b"403"),               # rebinding to metadata
    (b"CONNECT pypi.org:443", {"pypi.org": ["151.101.0.223", "10.0.0.5"]}, b"403"),     # any private answer
    (b"CONNECT registry.npmjs.org:443", {"registry.npmjs.org": ["127.0.0.1"]}, b"403"), # loopback
    (b"GET http://pypi.org/ HTTP/1.1", {}, b"405"),                                      # plain HTTP proxying
    (b"CONNECT pypi.org:443", {"pypi.org": ["2a04:4e42::223", "fd00::5"]}, b"403"),     # ULA among public IPv6
    (b"CONNECT pypi.org:443", {"pypi.org": ["64:ff9b::a9fe:a9fe"]}, b"403"),            # NAT64 of the metadata IP
    (b"CONNECT pypi.org:443", {"pypi.org": ["::ffff:127.0.0.1"]}, b"403"),              # IPv4-mapped loopback
    (b"CONNECT pypi.org:443", {"pypi.org": ["100.64.1.1"]}, b"403"),                    # CGNAT
    (b"CONNECT pypi.org:443", {"pypi.org": []}, b"403"),                                # empty answer
])
async def test_refused(upstream: int, request_line: bytes, resolved: dict[str, list[str]], status: bytes) -> None:
    if not request_line.startswith(b"GET"):
        request_line += b" HTTP/1.1"
    out = await through_proxy(upstream, request_line + b"\r\n\r\n", resolved)
    assert out.split(b"\r\n")[0].split(b" ")[1] == status
    assert b"hello" not in out


async def test_tunnel_dials_the_checked_address_not_a_fresh_lookup(upstream: int) -> None:
    """DNS rebinding: the proxy connects to the address it validated, never re-resolves the name."""
    dialled: list[str] = []
    out = await through_proxy(upstream, b"CONNECT pypi.org:443 HTTP/1.1\r\n\r\n",
                              {"pypi.org": ["151.101.64.223", "151.101.0.223"]}, dialled)
    assert out.startswith(b"HTTP/1.1 200") and dialled == ["151.101.64.223"]


@pytest.mark.parametrize("request_bytes", [
    b"CONNECT pypi.org:443\r\n\r\n",                              # no HTTP version
    b"CONNECT  pypi.org:443 HTTP/1.1\r\n\r\n",                    # extra space
    b"\x16\x03\x01\x02\x00\x01\r\n\r\n",                            # a TLS ClientHello, not HTTP
    "CONNECT pypi.org:\u0664\u0664\u0663 HTTP/1.1\r\n\r\n".encode(),  # non-ASCII digits for 443
    b"CONNECT pyp\xc3\xad.org:443 HTTP/1.1\r\n\r\n",                 # non-ASCII host name
    b"CONNECT pypi_org:443 HTTP/1.1\r\n\r\n",                      # character outside host names
    b"CONNECT pypi.org:443 HTTP/1.1\r\nX: " + b"a" * 70000 + b"\r\n\r\n",  # header block over the limit
])
async def test_malformed_requests_are_refused(upstream: int, request_bytes: bytes) -> None:
    out = await through_proxy(upstream, request_bytes, {"pypi.org": ["151.101.0.223"]})
    assert out.split(b" ")[1] in (b"400", b"403") and b"hello" not in out


async def test_incomplete_request_does_not_stop_the_proxy(upstream: int) -> None:
    proxy = EgressProxy(["pypi.org"])
    server = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        _, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT pypi.org:4")
        writer.close()  # client vanishes mid-request
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET / HTTP/1.1\r\n\r\n")
        assert (await asyncio.wait_for(reader.read(100), 5)).startswith(b"HTTP/1.1 405")
        writer.close()


async def test_connection_limit_answers_503_beyond_max_connections() -> None:
    proxy = EgressProxy(["pypi.org"], max_connections=1)
    server = await asyncio.start_server(proxy.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        _, holder = await asyncio.open_connection("127.0.0.1", port)  # holds the only slot (no request yet)
        await asyncio.sleep(0.1)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT pypi.org:443 HTTP/1.1\r\n\r\n")
        assert (await asyncio.wait_for(reader.read(100), 5)).startswith(b"HTTP/1.1 503")
        writer.close()
        holder.close()


def _non_loopback_local_address() -> str | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # no packet is sent; picks the outgoing interface address
        addr: str = s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()
    return None if addr.startswith("127.") else addr


async def test_non_loopback_peers_are_refused() -> None:
    """Second line of defence behind the loopback-only listen address: a peer that is not on loopback
    (here: the host's own interface address, as an external client would appear) gets 403."""
    addr = _non_loopback_local_address()
    if addr is None:
        pytest.skip("no non-loopback interface address")
    async def no_dns(host: str, port: int) -> list[str]:
        raise OSError("not reached when the peer is refused first")

    proxy = EgressProxy(["pypi.org"], resolver=no_dns)
    server = await asyncio.start_server(proxy.handle, addr, 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        reader, writer = await asyncio.open_connection(addr, port)
        writer.write(b"CONNECT pypi.org:443 HTTP/1.1\r\n\r\n")
        assert (await asyncio.wait_for(reader.read(100), 5)).startswith(b"HTTP/1.1 403")
        writer.close()


@pytest.mark.parametrize(("listen_host", "ok"), [
    ("127.0.0.1", True), ("::1", True), ("127.0.0.2", True),
    ("0.0.0.0", False), ("::", False), ("169.254.1.2", False), ("203.0.113.5", False), ("localhost", False),
])
def test_listen_address_must_be_loopback(listen_host: str, ok: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression for the Phase 2.4 exposure: DEP_EGRESS_LISTEN_HOST=0.0.0.0 made the proxy listen on every
    interface. Now the process refuses to start with any non-loopback address."""
    monkeypatch.setenv("DEP_EGRESS_LISTEN_HOST", listen_host)
    if ok:
        assert EgressSettings().listen_host == listen_host
    else:
        with pytest.raises(ValidationError):
            EgressSettings()
