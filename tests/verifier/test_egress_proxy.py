"""The egress proxy's decisions, through real TCP connections against a local upstream. Name resolution is
replaced, so the tests can make an allowlisted name resolve to a private or metadata address (the DNS
rebinding case) without touching real DNS."""

import asyncio
import ipaddress
from collections.abc import AsyncIterator

import pytest

from dep_api.egress_proxy import EgressProxy, address_allowed, host_allowed, load_allowlist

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


async def through_proxy(upstream_port: int, request: bytes, resolved: dict[str, list[str]]) -> bytes:
    async def resolver(host: str, port: int) -> list[str]:
        return resolved[host]

    async def open_connection_redirect(addr: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        # Every checked public address is served by the local upstream on its ephemeral port.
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
])
async def test_refused(upstream: int, request_line: bytes, resolved: dict[str, list[str]], status: bytes) -> None:
    if not request_line.startswith(b"GET"):
        request_line += b" HTTP/1.1"
    out = await through_proxy(upstream, request_line + b"\r\n\r\n", resolved)
    assert out.split(b"\r\n")[0].split(b" ")[1] == status
    assert b"hello" not in out
