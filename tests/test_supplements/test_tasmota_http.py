"""Tests for the authenticated Tasmota HTTP layer (console adapters)."""

import http.server
import threading
import urllib.error

import pytest

from gdoc2netcfg.supplements.tasmota_http import (
    AUTH_REQUIRED,
    HTTP_ERROR,
    INVALID,
    OK,
    UNREACHABLE,
    AdapterSession,
    TasmotaAdapterError,
    TasmotaAuthError,
    reply_value,
    tasmota_request,
)
from tests.fake_console_adapter import FakeAdapter

IP = "10.1.90.41"
PASSWORD = "fake-fixture-web-password-not-a-real-one"


@pytest.fixture
def adapter(monkeypatch):
    return FakeAdapter(IP).install(monkeypatch)


class TestRequest:
    def test_plain_request_to_an_adapter_without_a_password(self, adapter):
        reply = tasmota_request(IP, "ConPort")
        assert (reply.status, reply.data) == (OK, {"ConPort": 4001})

    def test_every_request_carries_the_devices_own_referer(self, adapter, monkeypatch):
        seen = []
        real = adapter.urlopen

        def spy(request, timeout=None):
            seen.append(request.get_header("Referer"))
            return real(request, timeout)

        monkeypatch.setattr(
            "gdoc2netcfg.supplements.tasmota_http._open", spy)
        tasmota_request(IP, "ConPort")
        tasmota_request(IP, "ConPort", web_password=PASSWORD)
        assert seen == [f"http://{IP}/", f"http://{IP}/"]

    def test_401_is_auth_required(self, adapter):
        adapter.web_password = PASSWORD
        assert tasmota_request(IP, "ConPort").status == AUTH_REQUIRED

    def test_password_goes_in_a_header_never_in_the_url(self, adapter):
        adapter.web_password = PASSWORD
        reply = tasmota_request(IP, "ConPort", web_password=PASSWORD)
        assert reply.status == OK
        assert adapter.requests == [("ConPort", True)]
        assert adapter.urls == [f"http://{IP}/cm?cmnd=ConPort"]

    def test_in_body_keeps_the_command_out_of_the_url(self, adapter):
        reply = tasmota_request(IP, "WebPassword2 " + PASSWORD, in_body=True)
        assert reply.data == {"WebPassword": "****"}
        assert adapter.urls == [f"http://{IP}/cm"]
        assert adapter.posted == ["WebPassword2"]
        assert adapter.web_password == PASSWORD

    def test_wrong_password_is_auth_required(self, adapter):
        adapter.web_password = PASSWORD
        reply = tasmota_request(IP, "ConPort", web_password="another-fake-one")
        assert reply.status == AUTH_REQUIRED

    def test_command_is_url_quoted(self, adapter):
        tasmota_request(IP, "ConAllow 10.1.90.1, 10.1.10.0/24")
        assert adapter.urls == [
            f"http://{IP}/cm?cmnd=ConAllow%2010.1.90.1%2C%2010.1.10.0%2F24"]
        assert adapter.con["ConAllow"] == "10.1.90.1, 10.1.10.0/24"

    def test_no_answer_is_unreachable_and_detail_is_only_a_class_name(self, adapter):
        adapter.online = False
        reply = tasmota_request(IP, "WebPassword2 " + PASSWORD)
        assert (reply.status, reply.detail) == (UNREACHABLE, "URLError")

    def test_other_http_error_is_not_called_unreachable(self, monkeypatch):
        def boom(request, timeout=None):
            raise urllib.error.HTTPError(request.full_url, 500, "x", None, None)

        monkeypatch.setattr(
            "gdoc2netcfg.supplements.tasmota_http._open", boom)
        reply = tasmota_request(IP, "ConPort")
        assert (reply.status, reply.detail) == (HTTP_ERROR, "HTTP 500")

    @pytest.mark.parametrize("body", [b"<html>", b"[1, 2]"])
    def test_non_object_reply_is_invalid(self, monkeypatch, body):
        import io

        monkeypatch.setattr(
            "gdoc2netcfg.supplements.tasmota_http._open",
            lambda request, timeout=None: io.BytesIO(body))
        assert tasmota_request(IP, "ConPort").status == INVALID

    def test_old_firmware_warning_body_is_auth_required(self, monkeypatch):
        import io

        body = b'{"WARNING":"Need user=<username>&password=<password>"}'
        monkeypatch.setattr(
            "gdoc2netcfg.supplements.tasmota_http._open",
            lambda request, timeout=None: io.BytesIO(body))
        assert tasmota_request(IP, "ConPort").status == AUTH_REQUIRED


class _Device(http.server.BaseHTTPRequestHandler):
    """A real HTTP server on loopback, for what a replaced opener hides."""

    def do_GET(self):
        self.server.seen.append((self.command, self.path, dict(self.headers)))
        self.server.answer(self)

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        self.server.bodies.append(self.rfile.read(length))
        self.do_GET()

    def log_message(self, *args):
        pass


@pytest.fixture
def device():
    """(address, server): a loopback HTTP server; set server.answer."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Device)
    server.seen = []
    server.bodies = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"127.0.0.1:{server.server_address[1]}", server
    server.shutdown()
    server.server_close()
    thread.join()


def _json(handler, body=b"{}", status=200):
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class TestOverRealHttp:
    def test_plain_answer(self, device):
        address, server = device
        server.answer = lambda h: _json(h, b'{"ConPort":4001}')
        reply = tasmota_request(address, "ConPort", web_password=PASSWORD)
        assert (reply.status, reply.data) == (OK, {"ConPort": 4001})
        (_method, path, headers), = server.seen
        assert path == "/cm?cmnd=ConPort"
        assert headers["Referer"] == f"http://{address}/"

    def test_in_body_sends_the_command_as_a_posted_form(self, device):
        address, server = device
        server.answer = lambda h: _json(h, b'{"WebPassword":"****"}')
        reply = tasmota_request(
            address, "WebPassword2 " + PASSWORD, web_password="old-fake-one",
            in_body=True)
        assert reply.status == OK
        (method, path, headers), = server.seen
        # Nothing of the command is in the request line.
        assert (method, path) == ("POST", "/cm")
        assert server.bodies == [f"cmnd=WebPassword2%20{PASSWORD}".encode()]
        assert headers["Content-Type"] == "application/x-www-form-urlencoded"
        assert headers["Referer"] == f"http://{address}/"
        assert headers["Authorization"].startswith("Basic ")

    @pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
    def test_a_posted_command_is_not_redirected_either(self, device, code):
        address, server = device

        def answer(handler):
            if handler.command == "POST":
                handler.send_response(code)
                handler.send_header("Location", f"http://{address}/elsewhere")
                handler.send_header("Content-Length", "0")
                handler.end_headers()
            else:
                _json(handler)

        server.answer = answer
        reply = tasmota_request(address, "WebPassword2 " + PASSWORD, in_body=True)
        assert (reply.status, reply.detail) == (HTTP_ERROR, f"HTTP {code}")
        assert [(m, p) for m, p, _h in server.seen] == [("POST", "/cm")]

    @pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
    def test_a_redirect_is_an_error_and_is_not_followed(self, device, code):
        address, server = device

        def answer(handler):
            if handler.path.startswith("/cm"):
                handler.send_response(code)
                handler.send_header("Location", f"http://{address}/elsewhere")
                handler.send_header("Content-Length", "0")
                handler.end_headers()
            else:
                _json(handler)

        server.answer = answer
        reply = tasmota_request(address, "ConPort", web_password=PASSWORD)
        assert (reply.status, reply.detail) == (HTTP_ERROR, f"HTTP {code}")
        # The Authorization header and the command went to the device
        # asked, and nowhere else.
        assert [path for _m, path, _h in server.seen] == ["/cm?cmnd=ConPort"]


    def test_answer_cut_short_is_unreachable_not_a_crash(self, device):
        address, server = device

        def answer(handler):
            handler.send_response(200)
            handler.send_header("Content-Length", "100")
            handler.end_headers()
            handler.wfile.write(b'{"Con')

        server.answer = answer
        reply = tasmota_request(address, "ConPort")
        assert (reply.status, reply.detail) == (UNREACHABLE, "IncompleteRead")

    def test_answer_that_is_not_http_is_unreachable_not_a_crash(self, device):
        address, server = device
        server.answer = lambda handler: handler.wfile.write(b"console login:\r\n")
        reply = tasmota_request(address, "ConPort")
        assert (reply.status, reply.detail) == (UNREACHABLE, "BadStatusLine")

    def test_session_reports_a_broken_answer_as_an_adapter_error(self, device):
        address, server = device
        server.answer = lambda handler: handler.wfile.write(b"console login:\r\n")
        with pytest.raises(TasmotaAdapterError, match="ConPort failed"):
            AdapterSession(address, PASSWORD).command("ConPort")


class TestAdapterSession:
    def test_before_the_password_is_set_no_password_is_sent(self, adapter):
        session = AdapterSession(IP, PASSWORD)
        assert session.command("ConPort") == {"ConPort": 4001}
        assert session.password_set is False
        assert adapter.requests == [("ConPort", False)]

    def test_after_the_password_is_set_it_retries_with_it(self, adapter):
        adapter.web_password = PASSWORD
        session = AdapterSession(IP, PASSWORD)
        assert session.command("ConPort") == {"ConPort": 4001}
        assert session.password_set is True
        assert adapter.requests == [("ConPort", False), ("ConPort", True)]
        # ... and from then on sends it straight away.
        session.command("ConName")
        assert adapter.requests[2:] == [("ConName", True)]

    def test_password_wanted_but_no_secret_configured(self, adapter):
        adapter.web_password = PASSWORD
        with pytest.raises(TasmotaAdapterError, match="web_secret is not set"):
            AdapterSession(IP, None).command("ConPort")

    def test_derived_password_rejected(self, adapter):
        adapter.web_password = "set-by-hand-fake"
        with pytest.raises(TasmotaAdapterError, match="rejected the derived") as exc:
            AdapterSession(IP, PASSWORD).command("ConPort")
        assert PASSWORD not in str(exc.value)
        assert "set-by-hand-fake" not in str(exc.value)

    def test_unreachable_names_the_command_word_only(self, adapter):
        adapter.online = False
        with pytest.raises(TasmotaAdapterError) as exc:
            AdapterSession(IP, PASSWORD).command("WebPassword2 " + PASSWORD)
        assert str(exc.value) == f"{IP}: WebPassword2 failed (URLError)"

    def test_password_is_not_in_the_repr(self):
        assert PASSWORD not in repr(AdapterSession(IP, PASSWORD))

    def test_requires_password(self, adapter):
        session = AdapterSession(IP, PASSWORD)
        assert session.requires_password() is False
        adapter.web_password = PASSWORD
        assert session.requires_password() is True

    def test_requires_password_with_no_answer_is_not_a_no(self, adapter):
        adapter.web_password = PASSWORD
        adapter.online = False
        with pytest.raises(TasmotaAdapterError, match="could not tell") as exc:
            AdapterSession(IP, PASSWORD).requires_password()
        assert not isinstance(exc.value, TasmotaAuthError)

    def test_password_now_set_switches_to_authenticated(self, adapter):
        session = AdapterSession(IP, PASSWORD)
        session.command("WebPassword2 " + PASSWORD, in_body=True)
        assert adapter.urls == [f"http://{IP}/cm"]
        session.password_now_set()
        session.command("ConPort")
        assert adapter.requests[-1] == ("ConPort", True)


class TestReplyValue:
    def test_number_and_string(self):
        assert reply_value({"ConPort": 4001}, "ConPort") == "4001"
        assert reply_value({"ConAllow": "10.1.90.1"}, "ConAllow") == "10.1.90.1"

    def test_key_case_is_ignored(self):
        assert reply_value({"CONNAME": "desktop"}, "ConName") == "desktop"

    def test_unknown_command(self):
        assert reply_value({"Command": "Unknown"}, "ConName") is None
