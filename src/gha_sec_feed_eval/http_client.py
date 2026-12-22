"""HTTPS-only egress chokepoint with a 5-host allowlist.

Every outbound HTTP in this package goes through `get()`. The function
fails loudly when:

* the URL scheme is not `https`,
* the host is not in the brief-mandated allowlist, or the URL names
  a user or a port other than 443, or
* `GSFE_OFFLINE=1` is set in the environment.

Scheme and host are checked again for every redirect, before the target
is requested. A response over `_MAX_RESPONSE_BYTES` is an error.

The opener is dependency-injected so tests can stub the I/O without
opening a socket. The live `@pytest.mark.network` boundary test lives
alongside `enrich/epss.py`.
"""

from __future__ import annotations

import os
from http.client import HTTPException
from typing import IO, TYPE_CHECKING
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse, urlunparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

if TYPE_CHECKING:
    from collections.abc import Callable
    from http.client import HTTPMessage, HTTPResponse

# Brief-mandated allowlist. Adding a 6th host requires a documented
# brief deviation.
_ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "raw.githubusercontent.com",
        "api.github.com",
        "attack.mitre.org",
        "d3fend.mitre.org",
        "api.first.org",
    }
)

_OFFLINE_ENV_VAR = "GSFE_OFFLINE"
_OFFLINE_TRUTHY = frozenset({"1", "true", "yes"})
_HTTPS_SCHEME = "https"
_DEFAULT_TIMEOUT_SECONDS = 30
_MAX_RESPONSE_BYTES = 20_000_000


class HttpClientError(Exception):
    """Base class for http_client errors. Catch this for blanket handling."""


class OfflineModeError(HttpClientError):
    """Raised when GSFE_OFFLINE is enabled and an HTTP call is attempted."""


class SchemeNotAllowedError(HttpClientError):
    """Raised when a non-https URL is requested."""


class HostNotAllowedError(HttpClientError):
    """Raised when the URL does not name exactly a host in `_ALLOWED_HOSTS`."""


class ResponseTooLargeError(HttpClientError):
    """Raised when a response body is larger than `_MAX_RESPONSE_BYTES`."""


def _offline_mode_enabled() -> bool:
    return os.environ.get(_OFFLINE_ENV_VAR, "").strip().lower() in _OFFLINE_TRUTHY


def _check_url(url: str) -> None:
    """Raise unless `url` is https and names exactly an allowlisted host."""
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        # The error can quote the whole netloc, password included.
        msg = "malformed URL" if "@" in url else f"malformed URL: {exc}"
        raise HostNotAllowedError(msg) from exc
    if parsed.scheme != _HTTPS_SCHEME:
        msg = f"non-https scheme not allowed: {parsed.scheme or '(empty)'!r}"
        raise SchemeNotAllowedError(msg)

    # The whole authority, not `parsed.hostname`: urllib connects to all of
    # it, and for `api.github.com:.example.com:443` the two differ.
    authority = parsed.netloc.lower()
    if authority.removesuffix(":443") not in _ALLOWED_HOSTS:
        # With an `@` anywhere, what urlparse calls the host can be part of a
        # password (a `/` in it ends the host early), so it is not printed.
        if "@" in url:
            msg = "the URL names a user, or a host that is not in the allowlist"
        else:
            msg = (
                f"host {authority!r} is not in the allowlist, "
                "or the URL names a port other than 443"
            )
        raise HostNotAllowedError(msg)


_MALFORMED = "(malformed URL)"


def display_url(url: str) -> str:
    """Return `url` with only scheme, host and path, safe to log or store.

    A token in the user part or the query (or params, fragment) is left out.
    A URL whose user part urlparse does not recognise is not shown at all.
    """
    try:
        parsed = urlparse(url)
        _ = parsed.port  # text after a `:` that is not a port can be a password
    except ValueError:
        return _MALFORMED
    host = parsed.netloc.rpartition("@")[2]
    shown = urlunparse((parsed.scheme, host, parsed.path, "", "", ""))
    # An `@` left over is a user part urlparse did not see, unless the URL
    # names an allowlisted host and the `@` is in the path.
    if "@" in shown and parsed.netloc.lower().removesuffix(":443") not in _ALLOWED_HOSTS:
        return _MALFORMED
    return shown


def _reason(exc: BaseException, url: str) -> str:
    """The text of `exc`, unless the URL has a part it might quote."""
    if display_url(url) == url:
        return str(exc)
    # The status code is safe; the message can quote a redirect target.
    if isinstance(exc, HTTPError):
        return f"HTTP Error {exc.code}"
    # A connection error wraps a socket error, which does not hold the URL.
    if isinstance(exc, URLError):
        return str(exc)
    # http.client quotes the request target (path and query) in some errors.
    return type(exc).__name__


class _CheckedRedirectHandler(HTTPRedirectHandler):
    """Follow a redirect only if its target passes `_check_url`."""

    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> Request | None:
        """Check `newurl`, then let urllib build the next request."""
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_urlopen = build_opener(_CheckedRedirectHandler).open


def _read_body(response: HTTPResponse, url: str) -> bytes:
    """Return the whole body, or raise if it is too large or cut short."""
    if response.length is None:  # chunked, or sent until the connection closes
        body = response.read(_MAX_RESPONSE_BYTES + 1)
        if len(body) <= _MAX_RESPONSE_BYTES:
            return body
    elif response.length <= _MAX_RESPONSE_BYTES:
        # Without a size: with one, http.client returns a body that breaks
        # off as if it were complete.
        return response.read()
    msg = f"response from {display_url(url)} is larger than {_MAX_RESPONSE_BYTES} bytes"
    raise ResponseTooLargeError(msg)


def get(
    url: str,
    *,
    timeout: float = _DEFAULT_TIMEOUT_SECONDS,
    opener: Callable | None = None,
) -> bytes:
    """Fetch `url` and return the response body bytes.

    Raises `HttpClientError` (or a subclass) on any policy violation
    or I/O failure.
    """
    if _offline_mode_enabled():
        msg = f"{_OFFLINE_ENV_VAR}=1 set — network calls are disabled"
        raise OfflineModeError(msg)

    _check_url(url)

    open_fn = opener if opener is not None else _urlopen
    try:
        # Scheme + host are already validated above, so the S310 warning
        # about urlopen accepting file:/// or custom schemes is moot.
        with open_fn(Request(url), timeout=timeout) as response:  # noqa: S310
            return _read_body(response, url)
    except (OSError, HTTPException, ValueError) as exc:
        # urllib's URLError / HTTPError / socket.timeout are all OSError;
        # a truncated or malformed response is an HTTPException; a redirect
        # to a URL that urllib cannot parse is a ValueError.
        msg = f"fetch failed for {display_url(url)}: {_reason(exc, url)}"
        raise HttpClientError(msg) from exc
