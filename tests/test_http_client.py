"""Red-phase tests for `gha_sec_feed_eval.http_client`.

Single egress chokepoint for the entire package. Every outbound HTTP
must:

* go through `http_client.get(url)` — no direct urllib/httpx elsewhere;
* target HTTPS only (no http/ftp/file/javascript schemes);
* target one of the 5 allowlisted hosts (raw.githubusercontent.com,
  api.github.com, attack.mitre.org, d3fend.mitre.org, api.first.org);
* be blocked entirely when `GSFE_OFFLINE=1` is set.

Tests run hermetically — `_ALLOWED_HOSTS` is introspected directly,
and the network sink is dependency-injected via the `opener` kwarg so
no real socket is opened. The live boundary is exercised separately
under `@pytest.mark.network` (out-of-scope here).

Phase 2b — module 5.
"""

from __future__ import annotations

import io
import urllib.error
import urllib.request
from email.message import Message
from http.client import HTTPResponse
from urllib.response import addinfourl

import pytest

from gha_sec_feed_eval.http_client import (
    _ALLOWED_HOSTS,
    HostNotAllowedError,
    HttpClientError,
    OfflineModeError,
    ResponseTooLargeError,
    SchemeNotAllowedError,
    display_url,
    get,
)

_EXPECTED_HOSTS = frozenset(
    {
        "raw.githubusercontent.com",
        "api.github.com",
        "attack.mitre.org",
        "d3fend.mitre.org",
        "api.first.org",
    }
)


class _FakeResponse:
    """Stand-in for urllib's response object — `.read()` returns bytes."""

    length = None

    def __init__(self, body: bytes = b"ok"):
        self._body = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._body.read(size)

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc_info) -> None:
        pass


def _fake_opener(_request, timeout: float = 30) -> _FakeResponse:
    _ = timeout  # signature parity with urlopen
    return _FakeResponse(b"sample body")


# MARK: allowlist invariants


def test_allowed_hosts_is_exactly_the_documented_five():
    """The 5-host allowlist is brief-mandated and load-bearing — adding a
    sixth host requires a documented brief deviation."""
    assert _ALLOWED_HOSTS == _EXPECTED_HOSTS


def test_allowed_hosts_is_immutable():
    """Tampering with the allowlist at runtime would silently widen
    egress policy — pin to frozenset."""
    assert isinstance(_ALLOWED_HOSTS, frozenset)


# MARK: scheme guard


@pytest.mark.parametrize(
    "url",
    [
        "http://api.github.com/foo",
        "ftp://api.github.com/foo",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "//api.github.com/foo",
        "/relative/path",
    ],
)
def test_get_rejects_non_https_scheme(url: str, monkeypatch):
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    with pytest.raises(SchemeNotAllowedError):
        get(url, opener=_fake_opener)


def test_scheme_not_allowed_error_is_http_client_error_subclass():
    assert issubclass(SchemeNotAllowedError, HttpClientError)


# MARK: host allowlist


@pytest.mark.parametrize("host", sorted(_EXPECTED_HOSTS))
def test_get_accepts_each_allowlisted_host(host: str, monkeypatch):
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    body = get(f"https://{host}/some/path", opener=_fake_opener)
    assert body == b"sample body"


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/foo",
        "https://evil.com/data.json",
        "https://attack.mitre.org.evil.com/path",  # suffix-confusion attack
        "https://attack.mitre.com/",  # typo-squat
    ],
)
def test_get_rejects_non_allowlisted_host(url: str, monkeypatch):
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    with pytest.raises(HostNotAllowedError):
        get(url, opener=_fake_opener)


def test_host_not_allowed_error_is_http_client_error_subclass():
    assert issubclass(HostNotAllowedError, HttpClientError)


@pytest.mark.parametrize(
    "authority",
    ["API.GITHUB.COM", "api.github.com:443", "API.GitHub.com:443"],
)
def test_host_check_accepts_other_spellings_of_a_listed_host(authority: str, monkeypatch):
    """RFC 3986: the host is case-insensitive, and 443 is the default port."""
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    body = get(f"https://{authority}/foo", opener=_fake_opener)
    assert body == b"sample body"


# urllib connects to the whole authority, so a check of the parsed host
# name alone would let these pass.
_DISGUISED_AUTHORITIES = [
    "api.github.com:.example.com:443",  # parsed host name: api.github.com
    "example.com@api.github.com",
    "user:secret@api.github.com",
    "api.github.com:8443",
]


@pytest.mark.parametrize("authority", _DISGUISED_AUTHORITIES)
def test_get_rejects_authority_that_is_more_than_a_listed_host(authority: str, transport):
    _, requested = transport
    with pytest.raises(HostNotAllowedError) as excinfo:
        get(f"https://{authority}/foo")
    assert requested == []
    assert "secret" not in str(excinfo.value)


def test_get_rejects_malformed_host(transport):
    _, requested = transport
    with pytest.raises(HostNotAllowedError):
        get("https://[")
    assert requested == []


# MARK: redirects


@pytest.fixture(params=[302, 307, 308])
def transport(request, monkeypatch):
    """Replace only urllib's transport, so `get()` runs with the
    opener it really uses. Returns the redirect table and the URLs that
    were requested; no socket is opened. Runs once per redirect code."""
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    redirects: dict[str, str] = {}
    requested: list[str] = []

    def _answer(_handler, outgoing):
        url = outgoing.full_url
        requested.append(url)
        headers = Message()
        target = redirects.get(url)
        if target is not None:
            headers["Location"] = target
        response = addinfourl(io.BytesIO(b"body of " + url.encode()), headers, url)
        response.length = None
        response.code = 200 if target is None else request.param
        response.msg = "OK" if target is None else "Redirect"
        return response

    monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", _answer)
    monkeypatch.setattr(urllib.request.HTTPHandler, "http_open", _answer)
    monkeypatch.setattr(urllib.request.FTPHandler, "ftp_open", _answer)
    return redirects, requested


@pytest.mark.parametrize(
    ("target", "error"),
    [
        ("https://example.com/b", HostNotAllowedError),
        ("//example.com/b", HostNotAllowedError),
        ("https://api.github.com.evil.com/b", HostNotAllowedError),
        ("http://api.github.com/b", SchemeNotAllowedError),
        ("ftp://api.github.com/b", SchemeNotAllowedError),
        *((f"https://{a}/b", HostNotAllowedError) for a in _DISGUISED_AUTHORITIES),
        ("https://[", HttpClientError),  # urllib's own parser fails first
    ],
)
def test_get_refuses_redirect_that_fails_the_url_check(target, error, transport):
    """The allowlist limits where data comes from, not only the first
    URL: the target of a refused redirect is never requested."""
    redirects, requested = transport
    start = "https://api.github.com/a"
    redirects[start] = target
    with pytest.raises(error):
        get(start)
    assert requested == [start]


def test_get_checks_every_redirect_hop(transport):
    redirects, requested = transport
    first, second = "https://api.github.com/a", "https://raw.githubusercontent.com/b"
    redirects.update({first: second, second: "https://example.com/c"})
    with pytest.raises(HostNotAllowedError):
        get(first)
    assert requested == [first, second]


@pytest.mark.parametrize(
    ("target", "followed"),
    [
        ("/b/", "https://attack.mitre.org/b/"),
        ("https://API.GITHUB.COM/b", "https://API.GITHUB.COM/b"),
        ("https://api.github.com:443/b", "https://api.github.com:443/b"),
    ],
)
def test_get_follows_redirect_within_the_allowlist(target, followed, transport):
    redirects, _ = transport
    redirects["https://attack.mitre.org/a"] = target
    assert get("https://attack.mitre.org/a") == b"body of " + followed.encode()


# MARK: offline mode


def test_get_raises_offline_mode_error_when_env_set(monkeypatch):
    """GSFE_OFFLINE=1 short-circuits any allowlisted URL — pre-network,
    fail-loud."""
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    with pytest.raises(OfflineModeError):
        get("https://api.github.com/foo", opener=_fake_opener)


def test_offline_mode_error_is_http_client_error_subclass():
    assert issubclass(OfflineModeError, HttpClientError)


@pytest.mark.parametrize("truthy", ["1", "true", "TRUE", "yes"])
def test_offline_mode_treats_common_truthy_values_as_enabled(truthy: str, monkeypatch):
    """Tolerant of human-typed truthy values so an operator setting
    `GSFE_OFFLINE=true` for clarity doesn't accidentally hit the
    network."""
    monkeypatch.setenv("GSFE_OFFLINE", truthy)
    with pytest.raises(OfflineModeError):
        get("https://api.github.com/foo", opener=_fake_opener)


@pytest.mark.parametrize("falsy", ["0", "false", "", "no"])
def test_offline_mode_treats_falsy_values_as_disabled(falsy: str, monkeypatch):
    monkeypatch.setenv("GSFE_OFFLINE", falsy)
    body = get("https://api.github.com/foo", opener=_fake_opener)
    assert body == b"sample body"


def test_offline_check_runs_before_scheme_check(monkeypatch):
    """When both an offline flag is set AND the URL is malformed, the
    offline error wins — we never even consider non-https URLs in
    offline mode, so the error message stays accurate."""
    monkeypatch.setenv("GSFE_OFFLINE", "1")
    with pytest.raises(OfflineModeError):
        get("http://example.com", opener=_fake_opener)


# MARK: error propagation


def test_get_wraps_opener_failure_in_http_client_error(monkeypatch):
    """Any opener-side exception (network failure, HTTP error, timeout)
    surfaces as HttpClientError so callers can blanket-except."""
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)

    def _failing_opener(*_args, **_kwargs):
        raise OSError("connection refused")

    with pytest.raises(HttpClientError):
        get("https://api.github.com/foo", opener=_failing_opener)


class _Socket:
    """A connection on which the server has already sent `raw` and left."""

    def __init__(self, raw: bytes):
        self._raw = raw

    def makefile(self, _mode: str) -> io.BytesIO:
        return io.BytesIO(self._raw)


def _opener_for(headers: bytes, body: bytes):
    """An opener that returns http.client's own response for these bytes."""

    def _open(_request, timeout: float = 30) -> HTTPResponse:
        _ = timeout
        response = HTTPResponse(_Socket(b"HTTP/1.1 200 OK\r\n" + headers + b"\r\n" + body))
        response.begin()
        return response

    return _open


_FRAMINGS = pytest.mark.parametrize(
    "frame",
    [
        lambda body: (b"Content-Length: %d\r\n" % len(body), body),
        lambda body: (
            b"Transfer-Encoding: chunked\r\n",
            b"%x\r\n%b\r\n0\r\n\r\n" % (len(body), body),
        ),
        lambda body: (b"Connection: close\r\n", body),
    ],
    ids=["content-length", "chunked", "until-close"],
)


@_FRAMINGS
def test_get_returns_a_body_up_to_the_size_limit(frame, monkeypatch):
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    monkeypatch.setattr("gha_sec_feed_eval.http_client._MAX_RESPONSE_BYTES", 10)
    opener = _opener_for(*frame(b"0123456789"))
    assert get("https://api.github.com/foo", opener=opener) == b"0123456789"


@_FRAMINGS
def test_get_refuses_a_body_over_the_size_limit(frame, monkeypatch):
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    monkeypatch.setattr("gha_sec_feed_eval.http_client._MAX_RESPONSE_BYTES", 10)
    with pytest.raises(ResponseTooLargeError, match="10 bytes"):
        get("https://api.github.com/foo", opener=_opener_for(*frame(b"0123456789A")))


def test_response_too_large_error_is_http_client_error_subclass():
    """So the command line reports it like any failed download (exit code 2)."""
    assert issubclass(ResponseTooLargeError, HttpClientError)


@pytest.mark.parametrize(
    ("headers", "body"),
    [
        (b"Content-Length: 10\r\n", b"half"),
        (b"Content-Length: 10\r\n", b""),
        (b"Transfer-Encoding: chunked\r\n", b"a\r\nhalf"),
    ],
    ids=["content-length", "content-length-no-body", "chunked"],
)
def test_get_wraps_truncated_body_in_http_client_error(headers, body, monkeypatch):
    """A connection that drops in the middle of the body is an error, not a
    short body: an empty one would look like a feed without rows."""
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    with pytest.raises(HttpClientError):
        get("https://api.github.com/foo", opener=_opener_for(headers, body))


# MARK: addresses in messages and outputs


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        (
            "https://raw.githubusercontent.com/o/r/main/feed.jsonl?token=SECRET",
            "https://raw.githubusercontent.com/o/r/main/feed.jsonl",
        ),
        ("https://user:SECRET@api.github.com/x", "https://api.github.com/x"),
        ("https://api.github.com/x;SECRET?a=SECRET#SECRET", "https://api.github.com/x"),
        ("https://api.github.com/x", "https://api.github.com/x"),
    ],
    ids=["query", "userinfo", "params-query-fragment", "plain"],
)
def test_display_url_keeps_scheme_host_and_path_only(url: str, shown: str):
    """Tokens travel in the user part or the query; neither may be shown."""
    assert display_url(url) == shown


@pytest.mark.parametrize(
    "url",
    [
        "https://[SECRET/x",
        "https://u:pa/SECRET@api.github.com/x",
        "https:/u:SECRET@api.github.com/x",
        "u:SECRET@api.github.com/x",
    ],
    ids=["bad-ipv6", "slash-in-password", "one-slash", "no-scheme"],
)
def test_display_url_does_not_echo_a_malformed_url(url: str):
    """A user part that urlparse does not recognise as one still stays hidden."""
    assert "SECRET" not in display_url(url)


@pytest.mark.parametrize(
    "url",
    ["https://[::1]/x", "https://api.github.com:443/x"],
    ids=["ipv6", "port"],
)
def test_display_url_keeps_a_valid_host_and_port(url: str):
    assert display_url(url) == url


def test_host_check_does_not_print_part_of_a_password(monkeypatch):
    """With a `/` in the password, urlparse ends the host there."""
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    with pytest.raises(HostNotAllowedError) as excinfo:
        get("https://u:pa/SECRET@api.github.com/x", opener=_fake_opener)
    assert "u:pa" not in str(excinfo.value)
    assert "'u" not in str(excinfo.value)


def test_get_failure_message_leaves_out_the_query(monkeypatch):
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)

    def _failing_opener(*_args, **_kwargs):
        raise OSError("connection refused")

    with pytest.raises(HttpClientError) as excinfo:
        get("https://api.github.com/feed?token=SECRET", opener=_failing_opener)
    assert "SECRET" not in str(excinfo.value)
    assert "https://api.github.com/feed" in str(excinfo.value)


def test_get_failure_message_leaves_out_a_query_quoted_by_the_exception(monkeypatch):
    """http.client quotes the request target when it refuses it."""
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)

    def _quoting_opener(request, **_kwargs):
        raise ValueError(f"URL can't contain control characters. {request.selector!r}")

    with pytest.raises(HttpClientError) as excinfo:
        get("https://api.github.com/a b?token=SECRET", opener=_quoting_opener)
    assert "SECRET" not in str(excinfo.value)
    assert "ValueError" in str(excinfo.value)


def test_get_failure_message_keeps_the_http_status_for_a_url_with_a_query(monkeypatch):
    """EPSS URLs always carry `?cve=`; a 429 must still be told from a 404."""
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)

    def _http_error_opener(request, **_kwargs):
        raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests", Message(), None)

    with pytest.raises(HttpClientError) as excinfo:
        get("https://api.github.com/feed?token=SECRET", opener=_http_error_opener)
    assert "429" in str(excinfo.value)
    assert "SECRET" not in str(excinfo.value)


def test_get_failure_message_hides_a_redirect_target_quoted_in_an_http_error(monkeypatch):
    """urllib quotes a redirect to an unknown scheme before our handler sees it."""
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)

    def _odd_redirect_opener(request, **_kwargs):
        msg = "Found - Redirection to url 'foo:/a?token=SECRET' is not allowed"
        raise urllib.error.HTTPError(request.full_url, 302, msg, Message(), None)

    with pytest.raises(HttpClientError) as excinfo:
        get("https://api.github.com/feed?token=SECRET", opener=_odd_redirect_opener)
    assert "302" in str(excinfo.value)
    assert "SECRET" not in str(excinfo.value)


def test_get_failure_message_keeps_the_cause_of_a_connection_error(monkeypatch):
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)

    def _refusing_opener(*_args, **_kwargs):
        raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))

    with pytest.raises(HttpClientError, match="Connection refused"):
        get("https://api.github.com/feed?token=SECRET", opener=_refusing_opener)


def test_malformed_url_error_does_not_print_a_password(monkeypatch):
    """urlparse quotes the whole netloc when it holds a fullwidth slash."""
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    with pytest.raises(HostNotAllowedError) as excinfo:
        get("https://u:SECRET\uff0f@api.github.com/x", opener=_fake_opener)
    assert "SECRET" not in str(excinfo.value)


def test_display_url_keeps_an_at_sign_in_the_path_of_an_allowed_host():
    url = "https://api.github.com/pkg@1.0.0/feed.jsonl"
    assert display_url(url) == url


def test_get_failure_message_keeps_the_reason_when_nothing_is_hidden(monkeypatch):
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)

    def _failing_opener(*_args, **_kwargs):
        raise OSError("connection refused")

    with pytest.raises(HttpClientError, match="connection refused"):
        get("https://api.github.com/feed", opener=_failing_opener)


def test_get_size_error_leaves_out_the_query(monkeypatch):
    monkeypatch.delenv("GSFE_OFFLINE", raising=False)
    monkeypatch.setattr("gha_sec_feed_eval.http_client._MAX_RESPONSE_BYTES", 1)
    opener = _opener_for(b"Content-Length: 2\r\n", b"ab")
    with pytest.raises(ResponseTooLargeError) as excinfo:
        get("https://api.github.com/feed?token=SECRET", opener=opener)
    assert "SECRET" not in str(excinfo.value)
