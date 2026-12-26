"""Tasmota HTTP commands for devices that may have a WebPassword.

Only the serial-console adapters get a WebPassword from this project
(``tasmota configure`` sets it; see ``derivations.console_adapters``), so
only they are talked to through this module. Every other Tasmota device
keeps the plain unauthenticated requests in ``tasmota.py`` and
``tasmota_configure.py``.

Tasmota cannot report its WebPassword, and once one is set its ``/cm``
endpoint answers 401 to a request without it (checked in the source of
Tasmota 16.1.0, ``HandleHttpCommand``). So an adapter is asked without a
password first and, on 401, again with the derived one. The password
travels in an HTTP Basic ``Authorization`` header (user ``admin``), which
that handler prefers over the legacy ``user=``/``password=`` query
arguments: a URL with the password in it would end up in error messages.

Every request also carries ``Referer: http://<ip>/``. Tasmota refuses a
privileged request whose Referer does not name the device itself unless
SetOption128 is on (``HttpCheckPriviledgedAccess``, same source), and the
adapter firmware 0.1.1 ships with that check active.

A command that SETS a password (``WebPassword2 <pw>``, ``MqttPassword2
<pw>``) carries it as its argument. Such a command is sent with
``in_body=True``: a POST whose ``application/x-www-form-urlencoded`` body
holds ``cmnd=...``, so the URL is just ``/cm``. That works because the
handler is registered for any method and reads ``Webserver->arg("cmnd")``,
and the web server library appends a form body to the query string before
parsing the arguments (Tasmota 16.1.0 ``xdrv_01_9_webserver.ino``; its
pinned framework ``tasmota/arduino-esp32`` v3.3.12-3,
``libraries/WebServer/src/Parsing.cpp``). Read from source, not yet seen
on a device: ``configure`` checks that the adapter acknowledges the
command, so a firmware that ignored the body would be a loud failure.

So no password is ever in a URL here, nor in a return value, an
exception, a ``repr`` or a log line of this program. What the DEVICE logs
is another matter: see ``_push_to_adapter`` in ``tasmota_configure``.
"""

from __future__ import annotations

import base64
import http.client
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

#: Tasmota's fixed web user name (``WEB_USERNAME``).
WEB_USERNAME = "admin"

#: Reply statuses of ``tasmota_request``.
OK = "ok"
AUTH_REQUIRED = "auth_required"
UNREACHABLE = "unreachable"
HTTP_ERROR = "http_error"
INVALID = "invalid"


@dataclass(frozen=True)
class WebReply:
    """Outcome of one ``/cm`` request.

    Attributes:
        status: ``OK`` (``data`` holds the JSON object), ``AUTH_REQUIRED``
            (401, or the pre-401 ``WARNING`` body of old firmware),
            ``UNREACHABLE`` (no usable HTTP answer: none at all, one cut
            short, or one that is not HTTP), ``HTTP_ERROR`` (an HTTP
            status other than 200 or 401, a refused redirect included:
            something answered, so this is never "offline") or ``INVALID``
            (an answer that is not a JSON object).
        data: Parsed JSON object when ``status`` is ``OK``.
        detail: Human-readable reason for a non-``OK`` status.
    """

    status: str
    data: dict | None = None
    detail: str = ""


class TasmotaAdapterError(Exception):
    """An adapter could not be talked to; the message is safe to print."""


class TasmotaAuthError(TasmotaAdapterError):
    """The adapter wants a web password we do not have, or refused ours.

    Unlike a missing answer, waiting and asking again cannot fix this.
    """


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect.

    urllib would follow one and send the ``Authorization`` header and the
    command (which may be setting a password) to wherever it points. A
    Tasmota ``/cm`` never redirects, so a redirect means something else
    holds the address: with no new request to make, urllib raises the 3xx
    as an ``HTTPError``.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# No redirects, and no proxy from the environment either: a request goes to
# the address it names or nowhere.
_OPENER = urllib.request.build_opener(
    _NoRedirect, urllib.request.ProxyHandler({}),
)


def _open(request: urllib.request.Request, timeout: float):
    """The one place a request leaves from (tests replace it)."""
    return _OPENER.open(request, timeout=timeout)


def _is_legacy_auth_warning(data: dict) -> bool:
    """Firmware before the 401 answered 200 with only a WARNING asking for
    ``user=<username>&password=<password>``."""
    warning = data.get("WARNING")
    return (
        len(data) == 1
        and isinstance(warning, str)
        and "password" in warning.lower()
    )


def tasmota_request(
    ip: str,
    command: str,
    *,
    web_password: str | None = None,
    timeout: float = 5.0,
    in_body: bool = False,
) -> WebReply:
    """Send one command to ``http://<ip>/cm``.

    Args:
        ip: Device IPv4 address.
        command: Tasmota command string (e.g. ``"ConName"``).
        web_password: Sent as HTTP Basic credentials when not None.
        timeout: HTTP request timeout in seconds.
        in_body: POST the command as a form body instead of putting it in
            the URL's query. For commands whose argument is a secret.
    """
    argument = f"cmnd={urllib.parse.quote(command, safe='')}"
    if in_body:
        request = urllib.request.Request(
            f"http://{ip}/cm", data=argument.encode("ascii"), method="POST")
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
    else:
        request = urllib.request.Request(f"http://{ip}/cm?{argument}")
    # "http://" then the device's own address then "/": the form Tasmota's
    # referer check looks for at offset 7.
    request.add_header("Referer", f"http://{ip}/")
    if web_password is not None:
        token = base64.b64encode(
            f"{WEB_USERNAME}:{web_password}".encode()
        ).decode("ascii")
        request.add_header("Authorization", f"Basic {token}")
    try:
        with _open(request, timeout) as response:
            body = response.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            return WebReply(AUTH_REQUIRED, detail="HTTP 401")
        return WebReply(HTTP_ERROR, detail=f"HTTP {exc.code}")
    except (
        urllib.error.URLError, OSError, TimeoutError,
        http.client.HTTPException,
    ) as exc:
        # http.client's own errors (an answer cut short is IncompleteRead,
        # one that is not HTTP is BadStatusLine) are no URLError or OSError;
        # uncaught, one adapter would end `configure --all` or the scan.
        # Only the exception's class: its text can quote the request.
        return WebReply(UNREACHABLE, detail=type(exc).__name__)
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return WebReply(INVALID, detail="reply is not JSON")
    if not isinstance(data, dict):
        return WebReply(INVALID, detail="reply is not a JSON object")
    if _is_legacy_auth_warning(data):
        return WebReply(AUTH_REQUIRED, detail="device asked for a password")
    return WebReply(OK, data=data)


@dataclass
class AdapterSession:
    """Commands to one adapter, before or after its WebPassword is set.

    The first command goes out without a password. If the adapter asks for
    one, the derived password is tried, and from then on every command
    carries it. ``password_set`` records what was learnt: None until the
    first answer, then whether the adapter has a WebPassword.

    Attributes:
        ip: Adapter IPv4 address.
        web_password: The derived WebPassword, or None when ``[tasmota]
            web_secret`` is not configured.
        timeout: Per-request timeout in seconds.
    """

    ip: str
    web_password: str | None = field(default=None, repr=False)
    timeout: float = 5.0
    password_set: bool | None = None

    def _request(
        self, command: str, authenticated: bool, in_body: bool = False,
    ) -> WebReply:
        return tasmota_request(
            self.ip, command,
            web_password=self.web_password if authenticated else None,
            timeout=self.timeout, in_body=in_body,
        )

    def command(self, command: str, *, in_body: bool = False) -> dict:
        """Run *command*; return the reply's JSON object.

        Args:
            in_body: Send the command in a POST body, not in the URL (for
                a command that sets a password).

        Raises:
            TasmotaAdapterError: the adapter did not answer, answered
                something that is not JSON, wants a password while no
                ``web_secret`` is configured, or rejected the derived one.
                The message names the command word only, never its
                argument (which may be the password being set).
        """
        word = command.split(" ", 1)[0]
        reply = self._request(
            command, authenticated=bool(self.password_set), in_body=in_body)
        if reply.status == AUTH_REQUIRED and not self.password_set:
            if self.web_password is None:
                raise TasmotaAuthError(
                    f"{self.ip} asks for a web password, but [tasmota] "
                    "web_secret is not set, so none can be derived"
                )
            self.password_set = True
            reply = self._request(command, authenticated=True, in_body=in_body)
        if reply.status == AUTH_REQUIRED:
            raise TasmotaAuthError(
                f"{self.ip} rejected the derived web password: its "
                "WebPassword was set by hand or from a different "
                "[tasmota] web_secret (reset it on the device, or set it "
                "to the output of `tasmota show-web-password`)"
            )
        if reply.status != OK:
            raise TasmotaAdapterError(
                f"{self.ip}: {word} failed ({reply.detail})"
            )
        if self.password_set is None:
            self.password_set = False
        assert reply.data is not None
        return reply.data

    def password_now_set(self) -> None:
        """Record that WebPassword was just set: later commands carry it."""
        if self.web_password is None:
            raise AssertionError("no web password to authenticate with")
        self.password_set = True

    def requires_password(self) -> bool:
        """Whether a request WITHOUT the password is refused right now.

        True on 401, False when the adapter answers the request.

        Raises:
            TasmotaAdapterError: neither happened (no answer, an HTTP
                error, not JSON), so it cannot be told. That is not a
                "no": the caller asks again or fails.
        """
        reply = self._request("Status 8", authenticated=False)
        if reply.status == AUTH_REQUIRED:
            return True
        if reply.status == OK:
            return False
        raise TasmotaAdapterError(
            f"{self.ip}: could not tell whether a web password is "
            f"required ({reply.detail})"
        )


def reply_value(reply: dict, command: str) -> str | None:
    """The value a command reply carries for *command*, as a string.

    Tasmota answers ``{"ConPort":4001}`` / ``{"ConAllow":"10.1.90.1"}``;
    the key is matched without regard to case. None when the reply has no
    such key (``{"Command":"Unknown"}`` from firmware without the command).
    """
    wanted = command.lower()
    for key, value in reply.items():
        if key.lower() == wanted:
            return str(value)
    return None
