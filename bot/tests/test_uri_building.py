"""Every URL the scanner builds from a server name must be a valid URL whose
host/port round-trip through yarl, IPv6 literals included."""

from __future__ import annotations

import logging

import pytest
import yarl
from conftest import FakeResponse, FakeSession

from csreg_scanner.fedversion import FederationVersionProbe
from csreg_scanner.regcheck import RegistrationChecker
from csreg_scanner.resolver import (
    ClientResolver,
    FederationTarget,
    ResolutionMethod,
    ServerResolver,
)
from csreg_scanner.supportinfo import SupportInfoProbe

_LOG = logging.getLogger("test_uri_building")


class RecordingSession(FakeSession):
    def __init__(self, get_routes=None, post_routes=None):
        super().__init__(get_routes=get_routes, post_routes=post_routes)
        self.get_urls: list[str] = []
        self.post_urls: list[str] = []

    def get(self, url, **kwargs):
        self.get_urls.append(url)
        return super().get(url, **kwargs)

    def post(self, url, **kwargs):
        self.post_urls.append(url)
        return super().post(url, **kwargs)


# (server name, expected URL host as yarl reports it, expected authority in the URL)
ORIGINS = [
    ("matrix.org", "matrix.org", "matrix.org"),
    ("matrix.org:8448", "matrix.org", "matrix.org"),
    ("1.2.3.4", "1.2.3.4", "1.2.3.4"),
    ("1.2.3.4:8448", "1.2.3.4", "1.2.3.4"),
    ("[2001:db8::1]", "2001:db8::1", "[2001:db8::1]"),
    ("[2001:db8::1]:8448", "2001:db8::1", "[2001:db8::1]"),
    ("[::1]", "::1", "[::1]"),
    ("[::ffff:1.2.3.4]", "::ffff:1.2.3.4", "[::ffff:1.2.3.4]"),
]


def _assert_origin_url(url, host, authority, path):
    assert url == f"https://{authority}{path}"
    u = yarl.URL(url)
    assert u.scheme == "https"
    assert u.host == host
    assert u.explicit_port is None
    assert u.path == (path or "/")


@pytest.mark.parametrize(("name", "host", "authority"), ORIGINS)
async def test_client_resolver_well_known_url(name, host, authority):
    session = RecordingSession()
    await ClientResolver(session, _LOG).resolve(name)
    assert len(session.get_urls) == 1
    _assert_origin_url(session.get_urls[0], host, authority, "/.well-known/matrix/client")


@pytest.mark.parametrize(("name", "host", "authority"), ORIGINS)
async def test_regcheck_client_well_known_url(name, host, authority):
    session = RecordingSession()
    await RegistrationChecker(session, _LOG)._fetch_client_well_known(name)
    assert len(session.get_urls) == 1
    _assert_origin_url(session.get_urls[0], host, authority, "/.well-known/matrix/client")


@pytest.mark.parametrize(("name", "host", "authority"), ORIGINS)
async def test_regcheck_fallback_base_url(name, host, authority):
    session = RecordingSession()
    base_url, _ = await RegistrationChecker(session, _LOG)._base_url(name)
    _assert_origin_url(base_url, host, authority, "")


@pytest.mark.parametrize(("name", "host", "authority"), ORIGINS)
async def test_supportinfo_url(name, host, authority):
    session = RecordingSession()
    await SupportInfoProbe(session, _LOG).fetch(name)
    assert len(session.get_urls) == 1
    _assert_origin_url(session.get_urls[0], host, authority, "/.well-known/matrix/support")


async def test_regcheck_register_url_for_ipv6_name():
    session = RecordingSession(post_routes=[("/register", FakeResponse(status=403))])
    await RegistrationChecker(session, _LOG).classify("[2001:db8::1]:8448")
    assert session.post_urls
    u = yarl.URL(session.post_urls[0])
    assert u.host == "2001:db8::1"
    assert u.explicit_port is None
    assert session.post_urls[0].startswith("https://[2001:db8::1]/_matrix/client/")


# --- federation resolution --------------------------------------------------


class _NoSrvResolver(ServerResolver):
    async def _srv_lookup(self, hostname):
        return []


@pytest.mark.parametrize(
    ("name", "host", "port", "host_header"),
    [
        ("[2001:db8::1]", "2001:db8::1", 8448, "[2001:db8::1]"),
        ("[2001:db8::1]:443", "2001:db8::1", 443, "[2001:db8::1]:443"),
        ("1.2.3.4", "1.2.3.4", 8448, "1.2.3.4"),
        ("1.2.3.4:443", "1.2.3.4", 443, "1.2.3.4:443"),
    ],
)
async def test_ip_literal_target_skips_well_known(name, host, port, host_header):
    session = RecordingSession()
    [t] = await _NoSrvResolver(session, log=_LOG).resolve_candidates(name)
    assert session.get_urls == []
    assert (t.host, t.port, t.host_header, t.tls_server_name) == (host, port, host_header, None)
    assert t.resolution_method is ResolutionMethod.IP_LITERAL


@pytest.mark.parametrize(
    ("m_server", "host", "port", "host_header"),
    [
        ("[2001:db8::2]", "2001:db8::2", 8448, "[2001:db8::2]"),
        ("[2001:db8::2]:443", "2001:db8::2", 443, "[2001:db8::2]:443"),
    ],
)
async def test_well_known_delegation_to_ipv6(m_server, host, port, host_header):
    session = RecordingSession(get_routes=[(
        "/.well-known/matrix/server",
        FakeResponse(status=200, body={"m.server": m_server}),
    )])
    [t] = await _NoSrvResolver(session, log=_LOG).resolve_candidates("example.org")
    _assert_origin_url(session.get_urls[0], "example.org", "example.org", "/.well-known/matrix/server")
    assert (t.host, t.port, t.host_header, t.tls_server_name) == (host, port, host_header, None)
    assert t.resolution_method is ResolutionMethod.WELL_KNOWN_IP


async def test_unbracketed_ipv6_delegation_is_ignored():
    session = RecordingSession(get_routes=[(
        "/.well-known/matrix/server",
        FakeResponse(status=200, body={"m.server": "2001:db8::2"}),
    )])
    [t] = await _NoSrvResolver(session, log=_LOG).resolve_candidates("example.org")
    assert t.resolution_method is ResolutionMethod.PLAIN
    assert t.host == "example.org"


@pytest.mark.parametrize(
    ("host", "port", "url"),
    [
        ("2001:db8::1", 8448, "https://[2001:db8::1]:8448/_matrix/federation/v1/version"),
        ("::ffff:1.2.3.4", 443, "https://[::ffff:1.2.3.4]:443/_matrix/federation/v1/version"),
        ("1.2.3.4", 8448, "https://1.2.3.4:8448/_matrix/federation/v1/version"),
        ("srv.host.net", 443, "https://srv.host.net:443/_matrix/federation/v1/version"),
    ],
)
def test_fedversion_url(host, port, url):
    target = FederationTarget(
        host=host, port=port, host_header=host, tls_server_name=None,
        resolution_method=ResolutionMethod.IP_LITERAL,
    )
    built = FederationVersionProbe._version_url(target)
    assert built == url
    u = yarl.URL(built)
    assert u.host == host and u.port == port
