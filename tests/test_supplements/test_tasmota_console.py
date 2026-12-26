"""Console adapters through `tasmota scan` and `tasmota configure`.

The adapter is `tests.fake_console_adapter.FakeAdapter`; everything above
the HTTP call is the real code, fed by the shared sheet fixture.
"""

import io
import urllib.error

import pytest

from gdoc2netcfg.config import MqttBrokerConfig, TasmotaConfig
from gdoc2netcfg.derivations.mqtt_credentials import password, web_password
from gdoc2netcfg.supplements import tasmota_configure
from gdoc2netcfg.supplements.tasmota import enrich_hosts_with_tasmota, scan_tasmota
from gdoc2netcfg.supplements.tasmota_configure import (
    ConsoleTarget,
    TargetResolutionError,
    adapter_web_password,
    compute_console_drift,
    configure_all_tasmota_devices,
    configure_tasmota_device,
    console_desired_config,
    parse_conconfig,
    read_console_settings,
    resolve_console_target,
    resolve_syslog_target,
    resolve_targets,
)
from gdoc2netcfg.supplements.tasmota_http import AdapterSession, TasmotaAdapterError
from tests import console_adapters_fixture as fx
from tests.fake_console_adapter import FakeAdapter

# Obviously fake fixture secrets (never real ones).
MQTT_SECRET = "fake-mqtt-secret-0123456789abcdef-fixture"
WEB_SECRET = "fake-web-secret-0123456789abcdef-fixture"
ADAPTER = "rpi5-8gb-portable-console.iot"
MQTT = MqttBrokerConfig(host="ha.welland.mithis.com", port=1883)


def _config(**overrides):
    values = {
        "mqtt_secret": MQTT_SECRET, "syslog_host": "ten64",
        "console_host": "ten64", "web_secret": WEB_SECRET,
    }
    values.update(overrides)
    return TasmotaConfig(**values)


@pytest.fixture(autouse=True)
def _no_other_devices(monkeypatch):
    """Nothing but the fake adapter answers; restarts take no real time."""
    monkeypatch.setattr(
        "gdoc2netcfg.supplements.tasmota._fetch_tasmota_status",
        lambda ip, timeout=3.0: None)
    monkeypatch.setattr(
        "gdoc2netcfg.supplements.tasmota._scan_subnet",
        lambda *args, **kwargs: {})
    monkeypatch.setattr(tasmota_configure.time, "sleep", lambda seconds: None)

    def no_plain_http(ip, command, timeout=5.0):
        raise AssertionError(f"unauthenticated helper used for adapter: {command}")

    monkeypatch.setattr(tasmota_configure, "_send_tasmota_command", no_plain_http)


class Rig:
    """One site's hosts with the roaming adapter scanned in."""

    def __init__(self, monkeypatch, site_name="welland", **adapter_kwargs):
        octet = fx.SITE_OCTETS[site_name]
        self.site = fx.site(site_name)
        self.hosts = fx.hosts(site_name)
        self.host = fx.by_hostname(self.hosts, ADAPTER)
        self.device = FakeAdapter(
            f"10.{octet}.90.41", **adapter_kwargs).install(monkeypatch)
        # Waiting costs no real time, but the adapter's uptime moves on.
        monkeypatch.setattr(tasmota_configure.time, "sleep", self.device.sleep)
        self.web_password = web_password(WEB_SECRET, self.host)
        self.rescan()

    def rescan(self, web_secret=WEB_SECRET):
        result = scan_tasmota(self.hosts, None, self.site, web_secret=web_secret)
        enrich_hosts_with_tasmota(self.hosts, result.data)
        self.device.requests.clear()
        self.device.urls.clear()
        return result

    def configure(self, config=None, **kwargs):
        config = config or _config()
        return configure_tasmota_device(
            self.host, MQTT, config,
            syslog=resolve_syslog_target(self.host, self.hosts, self.site, config),
            console=resolve_console_target(self.host, self.hosts, self.site, config),
            web_password=adapter_web_password(self.host, config),
            **kwargs,
        )


@pytest.fixture
def rig(monkeypatch):
    return Rig(monkeypatch)


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------

class TestScan:
    def test_adapter_without_a_password_is_scanned(self, rig):
        assert rig.host.tasmota_data.ip == "10.1.90.41"
        assert rig.host.tasmota_data.firmware_version == "16.1.0(uart)"

    def test_adapter_with_the_derived_password_is_scanned(self, rig):
        rig.device.web_password = rig.web_password
        result = rig.rescan()
        assert ADAPTER in result.data
        assert result.discrepancies == []

    def test_password_is_only_sent_when_asked_for(self, rig):
        rig.rescan()
        rig.device.web_password = rig.web_password
        result = scan_tasmota(rig.hosts, None, rig.site, web_secret=WEB_SECRET)
        assert ADAPTER in result.data
        assert rig.device.requests == [("Status 0", False), ("Status 0", True)]

    def test_adapter_wanting_a_password_with_no_secret_is_reported(self, rig):
        rig.device.web_password = rig.web_password
        result = rig.rescan(web_secret="")
        assert ADAPTER not in result.data
        assert [(d.kind, d.hostname, d.ip) for d in result.discrepancies] == [
            ("adapter_unreadable", ADAPTER, "10.1.90.41"),
        ]
        assert "web_secret is not set" in result.discrepancies[0].detail

    def test_adapter_with_a_foreign_password_is_reported_not_skipped(self, rig):
        rig.device.web_password = "set-by-hand-fake"
        result = rig.rescan()
        assert ADAPTER not in result.data
        (problem,) = result.discrepancies
        assert problem.kind == "adapter_unreadable"
        assert "rejected the derived web password" in problem.detail
        assert rig.web_password not in problem.format()

    def test_unreadable_adapter_keeps_its_last_known_data(self, rig):
        baseline = scan_tasmota(rig.hosts, None, rig.site).data
        rig.device.web_password = "set-by-hand-fake"
        result = scan_tasmota(rig.hosts, baseline, rig.site, web_secret=WEB_SECRET)
        assert result.data[ADAPTER] == baseline[ADAPTER]
        assert len(result.discrepancies) == 1

    def test_offline_adapter_is_not_a_discrepancy(self, rig):
        rig.device.online = False
        assert rig.rescan().discrepancies == []

    def test_adapter_answering_an_http_error_is_reported_not_offline(self, rig):
        rig.device.http_error = 500
        result = rig.rescan()
        (problem,) = result.discrepancies
        assert (problem.kind, problem.hostname) == ("adapter_unreadable", ADAPTER)
        assert "HTTP 500" in problem.detail

    def test_http_error_after_the_password_was_accepted_is_reported(
        self, rig, monkeypatch,
    ):
        rig.device.web_password = rig.web_password
        real = rig.device.urlopen

        def error_once_authenticated(request, timeout=None):
            if request.get_header("Authorization"):
                rig.device.http_error = 503
            return real(request, timeout)

        monkeypatch.setattr(
            "gdoc2netcfg.supplements.tasmota_http._open", error_once_authenticated)
        (problem,) = rig.rescan().discrepancies
        assert problem.kind == "adapter_unreadable"
        assert "HTTP 503" in problem.detail

    @pytest.mark.parametrize("protected", [False, True], ids=["open", "password"])
    def test_json_that_is_no_status_reply_is_reported_for_the_adapter(
        self, rig, monkeypatch, protected,
    ):
        # 200 and a JSON object, but not what Status 0 answers: something
        # at the adapter's address that is not (or no longer) the adapter.
        if protected:
            rig.device.web_password = rig.web_password
        monkeypatch.setattr(rig.device, "status0", lambda: {"Command": "Unknown"})
        (problem,) = rig.rescan().discrepancies
        assert (problem.kind, problem.hostname) == ("adapter_unreadable", ADAPTER)
        assert "not a Status 0 reply" in problem.detail

    @staticmethod
    def _tasmota_401(ip):
        body = b'{"WARNING":"Need user=<username>&password=<password>"}'
        return urllib.error.HTTPError(
            f"http://{ip}/cm?cmnd=Status%200", 401, "Unauthorized", None,
            io.BytesIO(body))

    def test_plain_probe_raises_on_a_tasmota_that_wants_a_password(self, monkeypatch):
        from gdoc2netcfg.supplements import tasmota

        monkeypatch.undo()  # the real _fetch_tasmota_status

        def refuse(request, timeout=None):
            raise self._tasmota_401("10.1.90.77")

        monkeypatch.setattr(tasmota.urllib.request, "urlopen", refuse)
        with pytest.raises(tasmota.TasmotaPasswordRequired):
            tasmota._fetch_tasmota_status("10.1.90.77")

    @pytest.mark.parametrize("body", [b"<html>login</html>", b'{"error":"auth"}', b""])
    def test_plain_probe_ignores_a_401_that_is_not_tasmotas(self, monkeypatch, body):
        from gdoc2netcfg.supplements import tasmota

        monkeypatch.undo()

        def refuse(request, timeout=None):
            raise urllib.error.HTTPError(
                request.full_url, 401, "Unauthorized", None, io.BytesIO(body))

        monkeypatch.setattr(tasmota.urllib.request, "urlopen", refuse)
        assert tasmota._fetch_tasmota_status("10.1.90.77") is None

    def test_sweep_collects_addresses_that_want_a_password(self, monkeypatch):
        from gdoc2netcfg.supplements import tasmota

        monkeypatch.undo()

        def fetch(ip, timeout):
            if ip == "10.1.90.77":
                raise tasmota.TasmotaPasswordRequired(ip)
            return None

        monkeypatch.setattr(tasmota, "_fetch_tasmota_status", fetch)
        refused = []
        assert tasmota._scan_subnet("10.1.90.", max_workers=8, refused=refused) == {}
        assert refused == ["10.1.90.77"]

    def test_sweep_401_at_a_non_sheet_address_is_reported(self, rig, monkeypatch):
        def sweep(prefix, *, refused, **kwargs):
            # The adapter's own address answers the sweep with 401 too.
            refused.extend(["10.1.90.77", "10.1.90.41"])
            return {}

        rig.device.web_password = rig.web_password
        monkeypatch.setattr("gdoc2netcfg.supplements.tasmota._scan_subnet", sweep)
        result = rig.rescan()
        assert [(d.kind, d.ip, d.hostname) for d in result.discrepancies] == [
            ("password_protected", "10.1.90.77", ""),
        ]
        detail = result.discrepancies[0].detail
        assert "cannot be identified" in detail
        # No claim that a misplaced adapter looks like this: with the
        # Referer check of firmware 0.1.1 it does not answer the sweep.
        assert "looks like this" not in detail
        assert "SetOption128" in detail

    def test_sheet_device_that_wants_a_password_is_reported_not_offline(
        self, rig, monkeypatch,
    ):
        from gdoc2netcfg.supplements import tasmota

        def fetch(ip, timeout=3.0):
            if ip == "10.1.90.50":      # au-plug-1: no adapter, no password
                raise tasmota.TasmotaPasswordRequired(ip)
            return None

        monkeypatch.setattr(tasmota, "_fetch_tasmota_status", fetch)
        result = rig.rescan()
        assert [(d.kind, d.ip, d.hostname) for d in result.discrepancies] == [
            ("password_protected", "10.1.90.50", "au-plug-1.iot"),
        ]

    def test_other_devices_are_never_offered_a_password(self, rig, monkeypatch):
        asked = []
        monkeypatch.setattr(
            "gdoc2netcfg.supplements.tasmota._fetch_tasmota_status",
            lambda ip, timeout=3.0: asked.append(ip))
        scan_tasmota(rig.hosts, None, rig.site, web_secret=WEB_SECRET)
        # Plugs and the wired Pi go through the plain helper; the two
        # adapters (10.1.90.41, 10.1.90.42) only through the adapter path.
        assert sorted(asked) == ["10.1.90.40", "10.1.90.50"]
        assert {url.split("/")[2] for url in rig.device.urls} == {
            "10.1.90.41", "10.1.90.42"}


# ---------------------------------------------------------------------------
# targets
# ---------------------------------------------------------------------------

class TestConsoleTarget:
    @pytest.mark.parametrize("site_name, allow", [
        ("welland", "10.1.90.1"), ("monarto", "10.2.90.1"),
    ])
    def test_roaming_adapter_allows_this_sites_console_server(
        self, monkeypatch, site_name, allow,
    ):
        rig = Rig(monkeypatch, site_name)
        target = resolve_console_target(rig.host, rig.hosts, rig.site, _config())
        assert (target.name, target.allow_ip) == ("rpi5-8gb-portable", allow)
        assert target.web_password == rig.web_password

    def test_not_an_adapter(self, rig):
        plug = fx.by_hostname(rig.hosts, "au-plug-1.iot")
        assert resolve_console_target(plug, rig.hosts, rig.site, _config()) is None
        assert adapter_web_password(plug, _config()) is None

    def test_empty_console_host_disables_console_configuration(self, rig):
        config = _config(console_host="")
        assert resolve_console_target(rig.host, rig.hosts, rig.site, config) is None

    def test_console_host_not_in_inventory(self, rig):
        with pytest.raises(ValueError, match=r"\[tasmota\] console_host 'nope' not found"):
            resolve_console_target(
                rig.host, rig.hosts, rig.site, _config(console_host="nope"))

    def test_console_host_without_a_leg_on_the_adapters_vlan(self, rig):
        with pytest.raises(ValueError, match="console_host 'desktop' has no interface"):
            resolve_console_target(
                rig.host, rig.hosts, rig.site, _config(console_host="desktop"))

    @pytest.mark.parametrize("secret", ["", "short"])
    def test_console_host_needs_a_strong_web_secret(self, rig, secret):
        with pytest.raises(ValueError, match="^web_secret must be high-entropy"):
            resolve_console_target(
                rig.host, rig.hosts, rig.site, _config(web_secret=secret))

    def test_web_password_differs_from_the_mqtt_password(self, rig):
        # Even when one secret is used for both keys.
        config = _config(web_secret=MQTT_SECRET)
        assert adapter_web_password(rig.host, config) != password(MQTT_SECRET, rig.host)

    def test_target_repr_hides_the_password(self, rig):
        target = resolve_console_target(rig.host, rig.hosts, rig.site, _config())
        assert rig.web_password not in repr(target)

    def test_desired_console_settings(self):
        target = ConsoleTarget("desktop", "10.1.90.1", "fake")
        assert console_desired_config(target) == {
            "ConName": "desktop", "ConAllow": "10.1.90.1", "ConPort": "4001",
            "ConProtocol": "1", "ConSyslog": "1",
        }


# ---------------------------------------------------------------------------
# reading console settings
# ---------------------------------------------------------------------------

class TestReadConsoleSettings:
    EXPECTED = {"ConName": "tasmota-5A29", "ConAllow": "none", "ConPort": "4001",
                "ConProtocol": "1", "ConSyslog": "1"}

    def test_per_setting_commands_on_firmware_without_conconfig(self, rig):
        assert read_console_settings(AdapterSession(rig.device.ip)) == self.EXPECTED
        assert rig.device.commands() == [
            "ConConfig", "ConName", "ConAllow", "ConPort", "ConProtocol", "ConSyslog"]

    def test_conconfig_is_one_request_when_present(self, monkeypatch):
        rig = Rig(monkeypatch, conconfig=True)
        assert read_console_settings(AdapterSession(rig.device.ip)) == self.EXPECTED
        assert rig.device.commands() == ["ConConfig"]

    def test_stock_tasmota_is_not_mistaken_for_an_adapter(self, monkeypatch):
        rig = Rig(monkeypatch, firmware=False)
        with pytest.raises(TasmotaAdapterError, match="console-bridge firmware"):
            read_console_settings(AdapterSession(rig.device.ip))

    # What CmndConConfig prints (firmware driver, main branch).
    REAL = {"ConConfig": {
        "ConName": "desktop", "ConAllow": "10.1.90.1", "ConPort": 4001,
        "ConProtocol": 1, "ConWrite": 1, "ConReplay": 0, "ConSyslog": 0,
        "ConBaud": 115200, "ConSerial": "8N1", "ConFlow": 0, "ConResetMode": 0,
    }}

    @pytest.mark.parametrize("reply", [
        {"Command": "Unknown"},
        {"ConConfig": "Error"},
        {"ConConfig": {"ConPort": 4001}},                   # incomplete
        {"ConConfig": dict(REAL["ConConfig"], ConAllow=None)},   # odd type
        {"ConConfig": dict(REAL["ConConfig"], ConAllow="")},     # never sent
        # The shape guessed before the command existed: not what it sends.
        {"ConConfig": {"Port": 4001, "Allow": "10.1.90.1", "Protocol": 1,
                       "Syslog": 1, "Name": "x"}},
    ])
    def test_conconfig_reply_not_understood_falls_back(self, reply):
        assert parse_conconfig(reply) is None

    def test_conconfig_in_the_firmwares_shape(self):
        assert parse_conconfig(self.REAL) == {
            "ConName": "desktop", "ConAllow": "10.1.90.1", "ConPort": "4001",
            "ConProtocol": "1", "ConSyslog": "0"}

    def test_conconfig_reports_an_empty_allow_list_as_none(self):
        reply = {"ConConfig": dict(self.REAL["ConConfig"], ConAllow="none")}
        assert parse_conconfig(reply)["ConAllow"] == "none"

    def test_drift_lists_only_what_differs(self):
        target = ConsoleTarget("desktop", "10.1.90.1", "fake")
        current = dict(console_desired_config(target), ConAllow="none")
        drifts = compute_console_drift(target, current, password_set=True)
        assert [(d.field, d.current, d.desired) for d in drifts] == [
            ("ConAllow", "none", "10.1.90.1")]

    def test_missing_password_is_a_drift_without_a_value(self):
        target = ConsoleTarget("desktop", "10.1.90.1", "fake-derived-value")
        current = console_desired_config(target)
        (drift,) = compute_console_drift(target, current, password_set=False)
        assert (drift.field, drift.current, drift.desired) == (
            "WebPassword", "(not set)", "(derived)")


# ---------------------------------------------------------------------------
# configure
# ---------------------------------------------------------------------------

class TestConfigure:
    def test_fresh_adapter_gets_everything(self, rig, capsys):
        assert rig.configure(verbose=True) is True

        device = rig.device
        assert device.con == {
            "ConName": "rpi5-8gb-portable", "ConAllow": "10.1.90.1",
            "ConPort": 4001, "ConProtocol": 1, "ConSyslog": 1,
        }
        assert device.web_password == rig.web_password
        assert device.mqtt_password == password(MQTT_SECRET, rig.host)
        assert device.settings["Hostname"] == "rpi5-8gb-portable-console"
        assert device.settings["LogHost"] == "10.1.90.1"
        assert device.settings["MqttUser"] == "tas-rpi5_8gb_portable_console_iot"

        err = capsys.readouterr().err
        assert "ConAllow: 'none' → '10.1.90.1'" in err
        assert "WebPassword: '(not set)' → '(derived)'" in err
        assert "Applied: WebPassword ****" in err
        assert "Verified: WebPassword is enforced" in err
        assert "Verified: settings held across the restart" in err

    def test_push_order_keeps_passwords_away_from_the_restart(self, rig):
        rig.configure()
        words = [w for w in rig.device.commands()
                 if w not in ("ConConfig", "Status")]
        reads = ["ConName", "ConAllow", "ConPort", "ConProtocol", "ConSyslog"]
        assert words[:5] == reads
        pushed = words[5:]
        restarting = ["MqttPassword2", "MqttUser", "MqttHost", "Topic", "Hostname"]
        # Everything that does not restart the adapter, then the web
        # password, then the restarting ones: MQTT password first,
        # Hostname last.
        assert pushed[-len(restarting):] == restarting
        assert pushed[-len(restarting) - 1] == "WebPassword2"
        assert set(pushed[:-len(restarting) - 1]) == {
            "DeviceName", "FriendlyName1", "SysLog", "LogHost",
            "ConName", "ConAllow",
        }

    def test_passwords_use_the_form_that_does_not_echo(self, rig):
        rig.configure()
        assert rig.device.plain_password_commands == []
        assert {"WebPassword2", "MqttPassword2"} <= set(rig.device.commands())

    def test_no_password_in_output_or_urls(self, rig, capsys):
        rig.configure(verbose=True)
        captured = capsys.readouterr()
        mqtt_password = password(MQTT_SECRET, rig.host)
        for secret in (rig.web_password, mqtt_password, WEB_SECRET, MQTT_SECRET):
            assert secret not in captured.out + captured.err
        # No password is ever in a URL: the two commands that set one
        # are POSTed, and nothing else is.
        for secret in (rig.web_password, mqtt_password):
            assert not any(secret in url for url in rig.device.urls)
        assert rig.device.posted == ["WebPassword2", "MqttPassword2"]

    def test_password_command_the_adapter_does_not_acknowledge_is_a_failure(
        self, rig, capsys, monkeypatch,
    ):
        real = rig.device._run

        def deaf(command):
            if command.startswith("WebPassword2 "):
                return {"WARNING": "Enter command cmnd="}
            return real(command)

        monkeypatch.setattr(rig.device, "_run", deaf)
        assert rig.configure() is False
        err = capsys.readouterr().err
        assert "FAILED: WebPassword **** (the adapter did not acknowledge it)" in err
        assert rig.web_password not in err
        assert rig.device.restarts == 0

    def test_second_run_finds_no_drift_and_authenticates(self, rig, capsys):
        rig.configure()
        rig.rescan()
        capsys.readouterr()

        assert rig.configure(verbose=True) is True

        assert f"{ADAPTER}: OK (no drift)" in capsys.readouterr().err
        assert all(word.startswith("Con") for word in rig.device.commands())
        # First request unauthenticated (401), then all with the password.
        assert [auth for _c, auth in rig.device.requests][:2] == [False, True]
        assert all(auth for _c, auth in rig.device.requests[1:])

    def test_dry_run_reads_live_but_writes_nothing(self, rig, capsys):
        before = (dict(rig.device.con), dict(rig.device.settings),
                  rig.device.web_password, rig.device.mqtt_password)

        assert rig.configure(dry_run=True, verbose=True) is True

        assert (dict(rig.device.con), dict(rig.device.settings),
                rig.device.web_password, rig.device.mqtt_password) == before
        assert all(" " not in command for command, _auth in rig.device.requests)
        err = capsys.readouterr().err
        assert "ConName: 'tasmota-5A29' → 'rpi5-8gb-portable'" in err
        assert "WebPassword: '(not set)' → '(derived)'" in err
        assert rig.web_password not in err

    def test_dry_run_of_an_unreachable_adapter_fails_instead_of_guessing(
        self, rig, capsys,
    ):
        rig.device.online = False
        assert rig.configure(dry_run=True) is False
        err = capsys.readouterr().err
        assert f"{ADAPTER} (10.1.90.41): ERROR:" in err
        assert "ConConfig failed" in err

    def test_foreign_password_fails_loudly_and_changes_nothing(self, rig, capsys):
        rig.device.web_password = "set-by-hand-fake"
        assert rig.configure() is False
        assert "rejected the derived web password" in capsys.readouterr().err
        assert rig.device.con["ConAllow"] == ""
        assert rig.device.web_password == "set-by-hand-fake"

    def test_row_marked_as_adapter_on_stock_tasmota_fails(self, monkeypatch, capsys):
        rig = Rig(monkeypatch, firmware=False)
        assert rig.configure() is False
        assert "console-bridge firmware" in capsys.readouterr().err
        assert rig.device.web_password == ""

    def test_only_drifted_console_setting_is_pushed(self, rig):
        rig.configure()
        rig.rescan()
        rig.device.con["ConAllow"] = "10.1.90.99"
        assert rig.configure() is True
        assert rig.device.con["ConAllow"] == "10.1.90.1"
        assert [c for c, _a in rig.device.requests if " " in c] == [
            "ConAllow 10.1.90.1"]
        assert rig.device.restarts == 5  # none added by this run

    def test_console_setting_the_adapter_refuses_is_a_failure(self, rig, capsys, monkeypatch):
        monkeypatch.setattr(
            tasmota_configure, "console_desired_config",
            lambda console: {"ConName": console.name, "ConAllow": "bad",
                             "ConPort": "4001", "ConProtocol": "1",
                             "ConSyslog": "1"})
        assert rig.configure() is False
        assert ("FAILED: ConAllow bad (the adapter answered 'Error')"
                in capsys.readouterr().err)

    def test_setting_lost_in_the_restart_is_caught(self, rig, capsys):
        rig.device.lose_after_restart = {"Hostname"}
        assert rig.configure() is False
        assert ("FAILED: Hostname rpi5-8gb-portable-console "
                "(the adapter has 'lost' after its restart)"
                in capsys.readouterr().err)

    def test_web_password_that_does_not_take_stops_the_run(
        self, rig, capsys, monkeypatch,
    ):
        real = rig.device._run

        def ignore_web_password(command):
            if command.startswith("WebPassword2 "):
                return {"WebPassword": "****"}  # answers, but keeps none
            return real(command)

        monkeypatch.setattr(rig.device, "_run", ignore_web_password)
        assert rig.configure() is False
        err = capsys.readouterr().err
        assert "FAILED: WebPassword ****" in err
        # Nothing that restarts the adapter was sent after the failure.
        assert rig.device.restarts == 0
        assert "Hostname" not in rig.device.commands()

    @staticmethod
    def _lose_password_checks(rig, monkeypatch, times, after_restarts):
        """Let *times* unauthenticated ``Status 8`` requests go unanswered,
        once the adapter has restarted *after_restarts* times."""
        real = rig.device.urlopen
        left = [times]

        def flaky(request, timeout=None):
            if (
                "Status%208" in request.full_url
                and not request.get_header("Authorization")
                and rig.device.restarts >= after_restarts
                and left[0] > 0
            ):
                left[0] -= 1
                raise urllib.error.URLError("timed out")
            return real(request, timeout)

        monkeypatch.setattr("gdoc2netcfg.supplements.tasmota_http._open", flaky)

    @pytest.mark.parametrize("after_restarts", [0, 1], ids=["at-once", "restarted"])
    def test_password_check_that_times_out_once_is_asked_again(
        self, rig, monkeypatch, capsys, after_restarts,
    ):
        self._lose_password_checks(rig, monkeypatch, 1, after_restarts)
        assert rig.configure(verbose=True) is True
        err = capsys.readouterr().err
        assert "Verified: WebPassword is enforced" in err
        assert "Verified: settings held across the restart" in err

    def test_password_check_with_no_answer_at_once_is_not_read_as_unprotected(
        self, rig, monkeypatch, capsys,
    ):
        self._lose_password_checks(rig, monkeypatch, 99, 0)
        assert rig.configure() is False
        err = capsys.readouterr().err
        assert "could not tell" in err
        assert "still answers without a password" not in err
        assert rig.device.restarts == 0

    def test_password_check_with_no_answer_after_the_restart_is_a_failure(
        self, rig, monkeypatch, capsys,
    ):
        self._lose_password_checks(rig, monkeypatch, 99, 1)
        assert rig.configure(verbose=True) is False
        err = capsys.readouterr().err
        assert "could not tell" in err
        assert "no longer asked for" not in err
        assert "Verified: settings held" not in err

    def test_adapter_slow_to_come_back_is_waited_for(self, rig, monkeypatch):
        naps = []

        def nap(seconds):
            naps.append(seconds)
            if len(naps) == 3:
                rig.device.online = True

        monkeypatch.setattr(tasmota_configure.time, "sleep", nap)
        real = rig.device._restart

        def go_away():
            real()
            if rig.device.settings["Hostname"] == "rpi5-8gb-portable-console":
                rig.device.online = False

        rig.device._restart = go_away
        assert rig.configure() is True
        assert naps == [5.0, 2.0, 2.0]

    def test_adapter_that_does_not_come_back_is_a_failure(self, rig, capsys):
        real = rig.device._restart

        def die():
            real()
            if rig.device.settings["Hostname"] == "rpi5-8gb-portable-console":
                rig.device.online = False

        rig.device._restart = die
        assert rig.configure() is False
        assert "the adapter did not come back" in capsys.readouterr().err

    @pytest.mark.parametrize("dry_run", [False, True])
    def test_adapter_last_seen_at_another_address_is_refused(
        self, rig, capsys, dry_run,
    ):
        # The device-reported address of the last scan is not the sheet's.
        enrich_hosts_with_tasmota(rig.hosts, {
            ADAPTER: {"ip": "10.1.90.77", "mac": rig.device.mac, "mqtt_count": 1},
        })
        config = _config()
        ok = configure_tasmota_device(
            rig.host, MQTT, config, dry_run=dry_run,
            console=ConsoleTarget("rpi5-8gb-portable", "10.1.90.1", rig.web_password),
            web_password=rig.web_password,
        )
        assert ok is False
        err = capsys.readouterr().err
        assert f"{ADAPTER}: ERROR:" in err
        assert "10.1.90.77" in err and "10.1.90.41" in err
        # No request went anywhere: not to the scanned address, and not
        # to the sheet's either.
        assert rig.device.urls == []

    def test_adapter_is_talked_to_at_its_sheet_address(self, rig):
        assert rig.configure() is True
        assert {url.split("/")[2] for url in rig.device.urls} == {"10.1.90.41"}
        assert str(rig.host.first_ipv4) == "10.1.90.41"

    def test_console_host_unset_leaves_console_settings_alone(self, rig):
        config = _config(console_host="")
        assert rig.configure(config) is True
        assert rig.device.con["ConAllow"] == ""
        assert rig.device.web_password == ""
        assert not any(w.startswith(("Con", "WebPassword"))
                       for w in rig.device.commands())
        # ... but the ordinary settings still go through the adapter path.
        assert rig.device.settings["Hostname"] == "rpi5-8gb-portable-console"

    def test_console_host_unset_still_authenticates_to_a_protected_adapter(self, rig):
        rig.device.web_password = rig.web_password
        rig.rescan()
        assert rig.configure(_config(console_host="")) is True
        assert rig.device.settings["LogHost"] == "10.1.90.1"

    def test_monarto_pushes_monarto_addresses(self, monkeypatch):
        rig = Rig(monkeypatch, "monarto")
        assert rig.configure() is True
        assert rig.device.ip == "10.2.90.41"
        assert rig.device.con["ConAllow"] == "10.2.90.1"
        assert rig.device.settings["LogHost"] == "10.2.90.1"
        assert rig.device.con["ConName"] == "rpi5-8gb-portable"


class TestSyslogWhilePasswordsAreSent:
    """Tasmota logs every command with its argument at debug level, so a
    password must not be sent while SysLog is 3 or 4."""

    @staticmethod
    def _secrets(rig):
        return (rig.web_password, password(MQTT_SECRET, rig.host))

    @staticmethod
    def _changes(rig):
        """Commands received since the last scan that are not reads."""
        return [c for c, _a in rig.device.requests
                if " " in c and not c.startswith("Status ")]

    def _assert_no_secret_in_syslog(self, rig):
        for secret in self._secrets(rig):
            assert not any(secret in line for line in rig.device.syslog)

    def test_the_fake_does_leak_a_password_at_debug_level(self, rig):
        # The exposure itself: what the other tests guard against.
        rig.device.settings["SysLog"] = 3
        rig.device._run("WebPassword2 fake-leaked-value")
        assert any("fake-leaked-value" in line for line in rig.device.syslog)

    @pytest.mark.parametrize("on_device, wanted", [
        (0, 3), (2, 4), (3, 3), (4, 4), (4, 3), (3, 2), (4, 0), (0, 2),
    ])
    def test_no_password_reaches_syslog_whatever_the_levels(
        self, rig, on_device, wanted,
    ):
        rig.device.settings["SysLog"] = on_device
        rig.rescan()
        rig.device.syslog.clear()

        assert rig.configure(_config(syslog_level=wanted)) is True

        self._assert_no_secret_in_syslog(rig)
        assert rig.device.settings["SysLog"] == wanted
        assert rig.device.web_password == rig.web_password
        assert rig.device.mqtt_password == password(MQTT_SECRET, rig.host)

    def test_debug_level_is_set_only_after_the_restart(self, rig):
        assert rig.configure(_config(syslog_level=4)) is True
        words = rig.device.commands()
        last_restarting = len(words) - 1 - words[::-1].index("Hostname")
        (raised,) = [i for i, (c, _a) in enumerate(rig.device.requests)
                     if c == "SysLog 4"]
        # Hostname, then the adapter is back (Status 0), then SysLog 4.
        assert last_restarting < raised
        assert "Status 0" in [c for c, _a in rig.device.requests[last_restarting:raised]]

    def test_debug_level_on_the_device_is_lowered_before_any_password(self, rig):
        rig.device.settings["SysLog"] = 4
        rig.rescan()
        assert rig.configure(_config(syslog_level=4)) is True
        commands = [c for c, _a in rig.device.requests]
        first_password = min(
            i for i, c in enumerate(commands)
            if c.startswith(("WebPassword2 ", "MqttPassword2 ")))
        assert commands.index("SysLog 2") < first_password
        self._assert_no_secret_in_syslog(rig)

    def test_web_password_alone_restarts_the_adapter_before_debug_level(
        self, rig, capsys,
    ):
        # Everything is as wanted (SysLog 3 included) except the web
        # password: no setting that restarts the adapter is pushed.
        config = _config(syslog_level=3)
        assert rig.configure(config) is True
        rig.device.web_password = ""
        rig.rescan()
        rig.device.syslog.clear()
        restarts = rig.device.restarts

        assert rig.configure(config, verbose=True) is True

        words = [w for w in rig.device.commands() if w != "Status"]
        assert words[-4:] == ["SysLog", "WebPassword2", "Restart", "SysLog"]
        assert rig.device.restarts == restarts + 1
        assert rig.device.settings["SysLog"] == 3
        self._assert_no_secret_in_syslog(rig)
        assert rig.device.web_password == rig.web_password

    def test_level_that_cannot_be_lowered_means_no_password_is_sent(
        self, rig, capsys, monkeypatch,
    ):
        rig.device.settings["SysLog"] = 3
        rig.rescan()
        real = rig.device._run

        def stuck(command):
            if command == "SysLog 2":
                return {"SysLog": {"3": {"Active": "3"}}}
            return real(command)

        monkeypatch.setattr(rig.device, "_run", stuck)
        assert rig.configure(_config(syslog_level=3)) is False
        assert not any(w.endswith("Password2") for w in rig.device.commands())
        err = capsys.readouterr().err
        assert "no password was sent" in err
        assert "could not be lowered: it is still 3" in err
        assert "left at" not in err      # nothing changed on the adapter

    @pytest.mark.parametrize("lost, state", [
        ("read-back", "is probably 2 now"),
        ("answer", "may be 2 now"),
    ])
    def test_lowered_level_that_cannot_be_confirmed_is_reported_as_such(
        self, rig, capsys, monkeypatch, lost, state,
    ):
        # SysLog 2 reaches the adapter and takes effect; what is lost is
        # its answer, or the Status 0 that should confirm it.
        rig.device.settings["SysLog"] = 3
        rig.rescan()
        real = rig.device.urlopen
        lowered = []

        def lossy(request, timeout=None):
            if "SysLog%202" in request.full_url:
                reply = real(request, timeout)
                lowered.append(True)
                if lost == "answer":
                    raise urllib.error.URLError("timed out")
                return reply
            if lowered:
                raise urllib.error.URLError("timed out")
            return real(request, timeout)

        monkeypatch.setattr("gdoc2netcfg.supplements.tasmota_http._open", lossy)

        assert rig.configure(_config(syslog_level=3)) is False

        assert rig.device.settings["SysLog"] == 2
        assert not any(w.endswith("Password2") for w in rig.device.commands())
        err = capsys.readouterr().err
        assert "no password was sent" in err
        assert "could not be lowered" not in err
        assert f"it was 3 and {state}" in err
        assert "SysLog may be left at 2, not the wanted 3" in err

    def test_lowering_to_the_wanted_level_unconfirmed_needs_no_note(
        self, rig, capsys, monkeypatch,
    ):
        rig.device.settings["SysLog"] = 4
        rig.rescan()
        real = rig.device.urlopen
        lowered = []

        def lossy(request, timeout=None):
            if lowered:
                raise urllib.error.URLError("timed out")
            if "SysLog%201" in request.full_url:
                lowered.append(True)
            return real(request, timeout)

        monkeypatch.setattr("gdoc2netcfg.supplements.tasmota_http._open", lossy)

        assert rig.configure(_config(syslog_level=1)) is False

        err = capsys.readouterr().err
        assert "it was 4 and is probably 1 now" in err
        assert "not the wanted" not in err

    def test_level_that_cannot_be_read_means_no_password_is_sent(
        self, rig, capsys, monkeypatch,
    ):
        real = rig.device.status0

        def no_log_section():
            status = real()
            del status["StatusLOG"]
            return status

        monkeypatch.setattr(rig.device, "status0", no_log_section)
        assert rig.configure(_config(syslog_level=3)) is False
        assert not any(w.endswith("Password2") for w in rig.device.commands())
        assert "no password was sent" in capsys.readouterr().err

    def test_adapter_that_did_not_restart_keeps_the_quiet_level(
        self, rig, capsys,
    ):
        rig.device.settings["SysLog"] = 3
        rig.rescan()
        rig.device.syslog.clear()
        # Restarting commands are answered, but the adapter stays up.
        rig.device._restart = lambda: None

        assert rig.configure(_config(syslog_level=3)) is False

        assert rig.device.settings["SysLog"] == 2
        self._assert_no_secret_in_syslog(rig)
        err = capsys.readouterr().err
        assert "did not restart" in err and "SysLog is left at 2" in err

    def test_adapter_that_had_only_just_booted_still_proves_its_restart(
        self, rig,
    ):
        # Up for 3 s before, 5 s after the restart: the uptime did not go
        # down, and the boot count of the first boot was not yet written.
        rig.device.boot(3)

        assert rig.configure(_config(syslog_level=3)) is True

        assert rig.device.settings["SysLog"] == 3
        assert rig.device.restarts > 0
        self._assert_no_secret_in_syslog(rig)

    def test_boot_counted_late_is_not_taken_for_a_restart(self, rig, capsys):
        # A boot is added to BootCount when it is 10 s old. An adapter 3 s
        # into a boot that then does NOT restart must not look restarted
        # because that count arrives while the passwords are sent.
        rig.device.boot(3)
        rig.device._restart = lambda: None

        assert rig.configure(_config(syslog_level=3)) is False

        assert rig.device.settings["SysLog"] == 0
        self._assert_no_secret_in_syslog(rig)
        assert "did not restart" in capsys.readouterr().err

    def test_uptime_that_went_down_is_not_taken_for_a_restart(self, rig, capsys):
        # UptimeSec is the clock minus the start time once the adapter has
        # the time, so a clock correction can lower it without a restart.
        rig.device._restart = lambda: setattr(rig.device, "uptime", 5)

        assert rig.configure(_config(syslog_level=3)) is False

        self._assert_no_secret_in_syslog(rig)
        assert "did not restart" in capsys.readouterr().err

    def test_boot_count_that_cannot_be_read_stops_before_the_restart(
        self, rig, capsys, monkeypatch,
    ):
        real = rig.device.status0

        def no_boot_count():
            status = real()
            del status["StatusPRM"]
            return status

        monkeypatch.setattr(rig.device, "status0", no_boot_count)

        assert rig.configure(_config(syslog_level=3)) is False

        assert rig.device.restarts == 0
        assert rig.device.settings["SysLog"] == 0
        err = capsys.readouterr().err
        assert "StatusPRM.BootCount" in err
        assert "SysLog is left at 0, not the wanted 3" in err

    def test_run_after_an_unproven_restart_restarts_before_debug_level(
        self, rig, capsys,
    ):
        # Wanted level 3, everything set but the web password. Run 1 sends
        # the password, then its `Restart 1` does not happen: the password
        # command is still in the adapter's log buffer.
        config = _config(syslog_level=3)
        assert rig.configure(config) is True
        rig.device.web_password = ""
        rig.rescan()
        rig.device.syslog.clear()
        real_restart = rig.device._restart
        rig.device._restart = lambda: None

        assert rig.configure(config) is False

        assert "SysLog is left at 2, not the wanted 3" in capsys.readouterr().err
        assert any(rig.web_password in line for line in rig.device.log_buffer)

        # Run 2, as the message says: scan, then configure. No password is
        # left to send, only SysLog 3, and it must not go out in this boot.
        rig.device._restart = real_restart
        rig.rescan()
        restarts = rig.device.restarts

        assert rig.configure(config) is True

        assert self._changes(rig) == ["Restart 1", "SysLog 3"]
        assert rig.device.restarts == restarts + 1
        assert rig.device.settings["SysLog"] == 3
        self._assert_no_secret_in_syslog(rig)

    def test_second_unproven_restart_leaves_the_level_low_again(self, rig, capsys):
        config = _config(syslog_level=3)
        assert rig.configure(config) is True
        rig.device.web_password = ""
        rig.rescan()
        rig.device.syslog.clear()
        rig.device._restart = lambda: None
        assert rig.configure(config) is False
        rig.rescan()
        capsys.readouterr()

        assert rig.configure(config) is False

        assert rig.device.settings["SysLog"] == 2
        self._assert_no_secret_in_syslog(rig)
        err = capsys.readouterr().err
        assert "did not restart" in err
        assert "SysLog is left at 2, not the wanted 3" in err

    @pytest.mark.parametrize("wanted", [3, 4])
    def test_raising_the_level_alone_restarts_the_adapter_first(self, rig, wanted):
        # A password sent by an earlier run (wanted level 2 then, so no
        # restart) can still be in the log buffer when the sheet's level
        # is later raised: nothing here remembers, so every raise restarts.
        assert rig.configure() is True
        rig.device.web_password = ""
        rig.rescan()
        assert rig.configure() is True     # web password alone: no restart
        assert any(rig.web_password in line for line in rig.device.log_buffer)
        rig.rescan()
        rig.device.syslog.clear()

        assert rig.configure(_config(syslog_level=wanted)) is True

        assert self._changes(rig) == ["Restart 1", f"SysLog {wanted}"]
        assert rig.device.settings["SysLog"] == wanted
        self._assert_no_secret_in_syslog(rig)

    def test_level_found_as_wanted_live_is_left_alone(self, rig):
        # The cached scan says 2, the adapter is at 3 already: nothing to
        # set, so nothing to restart for.
        assert rig.configure(_config(syslog_level=2)) is True
        rig.rescan()
        rig.device.settings["SysLog"] = 3
        restarts = rig.device.restarts

        assert rig.configure(_config(syslog_level=3)) is True

        assert self._changes(rig) == []
        assert rig.device.restarts == restarts

    def test_default_level_needs_no_extra_syslog_command_or_restart(self, rig):
        assert rig.configure() is True
        assert rig.device.commands().count("SysLog") == 1
        assert "Restart" not in rig.device.commands()


class TestConfigureAll:
    def test_adapters_get_console_settings_and_plugs_do_not(self, rig, monkeypatch):
        plug = fx.by_hostname(rig.hosts, "au-plug-1.iot")
        enrich_hosts_with_tasmota(rig.hosts, {
            ADAPTER: {"ip": "10.1.90.41", "mac": rig.device.mac, "mqtt_count": 1},
            "au-plug-1.iot": {"ip": "10.1.90.50", "mac": "02:00:00:00:5A:32",
                              "mqtt_count": 1},
        })
        plug_commands = []
        monkeypatch.setattr(
            tasmota_configure, "_send_tasmota_command",
            lambda ip, command, timeout=5.0: plug_commands.append((ip, command)) or {})

        success, fail = configure_all_tasmota_devices(
            [rig.host, plug], MQTT, _config(), rig.site, rig.hosts)

        assert (success, fail) == (2, 0)
        assert rig.device.con["ConAllow"] == "10.1.90.1"
        # The plug is configured exactly as before: plain helper, plain
        # MqttPassword, no console or web-password command, no Referer path.
        words = [command.split(" ")[0] for _ip, command in plug_commands]
        assert {ip for ip, _c in plug_commands} == {"10.1.90.50"}
        assert "MqttPassword" in words
        assert not any(w.startswith(("Con", "WebPassword")) or w.endswith("2")
                       for w in words)

    @pytest.mark.parametrize("console_host, complaint", [
        ("nope", "console_host 'nope' not found in the inventory"),
        ("desktop", "console_host 'desktop' has no interface"),
    ])
    def test_unresolvable_console_host_stops_before_any_device_is_touched(
        self, rig, monkeypatch, console_host, complaint,
    ):
        plug = fx.by_hostname(rig.hosts, "au-plug-1.iot")
        enrich_hosts_with_tasmota(rig.hosts, {
            ADAPTER: {"ip": "10.1.90.41", "mac": rig.device.mac, "mqtt_count": 1},
            "au-plug-1.iot": {"ip": "10.1.90.50", "mac": "02:00:00:00:5A:32",
                              "mqtt_count": 1},
        })
        plug_commands = []
        monkeypatch.setattr(
            tasmota_configure, "_send_tasmota_command",
            lambda ip, command, timeout=5.0: plug_commands.append(command) or {})

        # The plug sorts first and resolves fine; the adapter does not.
        with pytest.raises(TargetResolutionError, match=complaint):
            configure_all_tasmota_devices(
                [plug, rig.host], MQTT, _config(console_host=console_host),
                rig.site, rig.hosts)

        assert plug_commands == []
        assert rig.device.requests == []

    def test_every_unresolvable_device_is_named_once(self, rig):
        rig.host.extra["Syslog Level"] = "9"
        with pytest.raises(TargetResolutionError) as exc:
            resolve_targets(
                [rig.host, rig.host], rig.hosts, rig.site, _config())
        assert str(exc.value).count("invalid 'Syslog Level' value '9'") == 1

    def test_adapter_at_a_wrong_address_fails_alone_not_the_whole_run(
        self, rig, monkeypatch, capsys,
    ):
        plug = fx.by_hostname(rig.hosts, "au-plug-1.iot")
        enrich_hosts_with_tasmota(rig.hosts, {
            # An address on no VLAN this site has: resolving a console
            # server for it would fail, were it tried.
            ADAPTER: {"ip": "192.0.2.7", "mac": rig.device.mac, "mqtt_count": 1},
            "au-plug-1.iot": {"ip": "10.1.90.50", "mac": "02:00:00:00:5A:32",
                              "mqtt_count": 1},
        })
        monkeypatch.setattr(
            tasmota_configure, "_send_tasmota_command",
            lambda ip, command, timeout=5.0: {})

        assert configure_all_tasmota_devices(
            [rig.host, plug], MQTT, _config(), rig.site, rig.hosts) == (1, 1)

        assert "192.0.2.7" in capsys.readouterr().err
        assert rig.device.urls == []
