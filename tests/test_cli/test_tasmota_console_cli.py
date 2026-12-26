"""CLI tests for console adapters: `tasmota show-web-password`, and the
console wiring of `tasmota configure` / `tasmota scan`."""

import argparse
import json
from unittest.mock import patch

import pytest

from gdoc2netcfg.cli.main import (
    cmd_tasmota_configure,
    cmd_tasmota_scan,
    cmd_tasmota_show_web_password,
    main,
)
from gdoc2netcfg.config import (
    CacheConfig,
    HomeAssistantConfig,
    MqttBrokerConfig,
    PipelineConfig,
    TasmotaConfig,
)
from gdoc2netcfg.derivations.mqtt_credentials import password, web_password
from gdoc2netcfg.supplements import tasmota_configure
from gdoc2netcfg.supplements.tasmota import enrich_hosts_with_tasmota
from tests import console_adapters_fixture as fx
from tests.fake_console_adapter import FakeAdapter

# Obviously fake fixture secrets (never real ones).
MQTT_SECRET = "fake-mqtt-secret-0123456789abcdef-fixture"
WEB_SECRET = "fake-web-secret-0123456789abcdef-fixture"
ADAPTER = "rpi5-8gb-portable-console.iot"


def _config(site_name="welland", **tasmota):
    values = {"mqtt_secret": MQTT_SECRET, "syslog_host": "ten64",
              "console_host": "ten64", "web_secret": WEB_SECRET}
    values.update(tasmota)
    return PipelineConfig(
        site=fx.site(site_name),
        cache=CacheConfig(directory=".cache"),
        tasmota=TasmotaConfig(**values),
        homeassistant=HomeAssistantConfig(
            mqtt=MqttBrokerConfig(host="ha.welland.mithis.com", port=1883)),
    )


def _show(hosts_arg, *, all_=False, as_json=False, config=None, site_name="welland"):
    config = config or _config(site_name)
    hosts = fx.hosts(site_name)
    args = argparse.Namespace(config=None, hosts=hosts_arg, all=all_, json=as_json)
    with patch("gdoc2netcfg.cli.main._load_config", return_value=config), \
         patch("gdoc2netcfg.cli.main._load_cached_csvs", return_value=[]), \
         patch("gdoc2netcfg.cli.main._enrich_site_from_sheets"), \
         patch("gdoc2netcfg.cli.main._build_hosts_from_csvs", return_value=hosts):
        return cmd_tasmota_show_web_password(args), hosts


class TestShowWebPassword:
    def test_one_adapter_by_hostname(self, capsys):
        rc, hosts = _show([ADAPTER])
        assert rc == 0
        expected = web_password(WEB_SECRET, fx.by_hostname(hosts, ADAPTER))
        assert capsys.readouterr().out == f"{ADAPTER} admin {expected}\n"

    def test_one_adapter_by_machine_name(self, capsys):
        rc, hosts = _show(["rpi5-8gb-portable-console"])
        assert rc == 0
        expected = web_password(WEB_SECRET, fx.by_hostname(hosts, ADAPTER))
        assert capsys.readouterr().out == f"{ADAPTER} admin {expected}\n"

    def test_it_is_what_configure_pushes_and_not_the_mqtt_password(self, capsys):
        _rc, hosts = _show([ADAPTER])
        shown = capsys.readouterr().out.split()[2]
        host = fx.by_hostname(hosts, ADAPTER)
        assert shown == tasmota_configure.adapter_web_password(
            host, _config().tasmota)
        assert shown != password(MQTT_SECRET, host)

    def test_all_json(self, capsys):
        rc, hosts = _show([], all_=True, as_json=True)
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert set(out) == {ADAPTER, "desktop-console.iot"}
        assert out[ADAPTER] == {
            "username": "admin",
            "password": web_password(WEB_SECRET, fx.by_hostname(hosts, ADAPTER)),
        }

    def test_all_at_monarto_lists_monartos_adapters(self, capsys):
        rc, _hosts = _show([], all_=True, as_json=True, site_name="monarto")
        assert rc == 0
        assert set(json.loads(capsys.readouterr().out)) == {
            ADAPTER, "rack-pi-console.iot"}

    def test_bare_invocation_is_refused(self, capsys):
        rc, _hosts = _show([])
        assert rc == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "refusing to guess" in captured.err

    def test_all_with_names_is_refused(self, capsys):
        rc, _hosts = _show([ADAPTER], all_=True)
        assert rc == 1
        assert capsys.readouterr().out == ""

    @pytest.mark.parametrize("name", ["au-plug-1", "ten64", "no-such-host"])
    def test_host_that_is_no_adapter_is_refused(self, capsys, name):
        rc, _hosts = _show([ADAPTER, name])
        assert rc == 1
        captured = capsys.readouterr()
        assert captured.out == ""  # nothing printed, not even the valid one
        assert f"not console adapters: {name}" in captured.err

    @pytest.mark.parametrize("secret", ["", "short"])
    def test_weak_or_missing_web_secret_is_refused(self, capsys, secret):
        rc, _hosts = _show([ADAPTER], config=_config(web_secret=secret))
        assert rc == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "[tasmota] web_secret must be high-entropy" in captured.err

    def test_registered_in_the_cli(self, capsys):
        with pytest.raises(SystemExit):
            main(["tasmota", "show-web-password", "--help"])
        out = capsys.readouterr().out
        assert "plaintext" in out and "--all" in out


@pytest.fixture
def scanned(monkeypatch):
    """(config, hosts, device): the roaming adapter scanned in at welland."""
    hosts = fx.hosts("welland")
    device = FakeAdapter("10.1.90.41").install(monkeypatch)
    enrich_hosts_with_tasmota(hosts, {
        ADAPTER: {"ip": "10.1.90.41", "mac": device.mac, "mqtt_count": 1},
    })
    monkeypatch.setattr(tasmota_configure.time, "sleep", lambda seconds: None)
    return _config(), hosts, device


def _configure(config, hosts, host=ADAPTER, **flags):
    args = argparse.Namespace(
        config=None, host=host, configure_all=flags.pop("configure_all", False),
        dry_run=flags.pop("dry_run", False), force=False)
    with patch("gdoc2netcfg.cli.main._load_config", return_value=config), \
         patch("gdoc2netcfg.cli.main._tasmota_hosts", return_value=hosts):
        return cmd_tasmota_configure(args)


class TestConfigureCli:
    def test_single_adapter_is_configured(self, scanned):
        config, hosts, device = scanned
        assert _configure(config, hosts) == 0
        assert device.con["ConName"] == "rpi5-8gb-portable"
        assert device.con["ConAllow"] == "10.1.90.1"
        assert device.web_password == web_password(
            WEB_SECRET, fx.by_hostname(hosts, ADAPTER))

    def test_dry_run_prints_no_secret_and_changes_nothing(self, scanned, capsys):
        config, hosts, device = scanned
        assert _configure(config, hosts, dry_run=True) == 0
        assert device.web_password == "" and device.con["ConAllow"] == ""
        captured = capsys.readouterr()
        text = captured.out + captured.err
        assert "WebPassword: '(not set)' → '(derived)'" in text
        host = fx.by_hostname(hosts, ADAPTER)
        for secret in (WEB_SECRET, MQTT_SECRET, web_password(WEB_SECRET, host),
                       password(MQTT_SECRET, host)):
            assert secret not in text

    def test_all_configures_the_adapter(self, scanned):
        config, hosts, device = scanned
        assert _configure(config, hosts, host=None, configure_all=True) == 0
        assert device.con["ConAllow"] == "10.1.90.1"

    @pytest.mark.parametrize("secret", ["", "short"])
    def test_console_host_without_a_usable_web_secret_is_refused_up_front(
        self, scanned, capsys, secret,
    ):
        _config_unused, hosts, device = scanned
        rc = _configure(_config(web_secret=secret), hosts)
        assert rc == 1
        assert "[tasmota] web_secret must be high-entropy" in capsys.readouterr().err
        assert device.requests == []

    @pytest.mark.parametrize("configure_all", [False, True])
    @pytest.mark.parametrize("console_host, complaint", [
        ("nope", "[tasmota] console_host 'nope' not found in the inventory"),
        ("desktop", "[tasmota] console_host 'desktop' has no interface"),
    ])
    def test_unresolvable_console_host_is_a_clear_error_not_a_traceback(
        self, scanned, capsys, configure_all, console_host, complaint,
    ):
        _config_unused, hosts, device = scanned
        rc = _configure(
            _config(console_host=console_host), hosts,
            host=None if configure_all else ADAPTER, configure_all=configure_all)
        assert rc == 1
        err = capsys.readouterr().err
        assert "Error: " in err and complaint in err
        assert "nothing was sent to any device" in err
        assert device.requests == []

    def test_site_without_adapters_needs_no_web_secret(self, monkeypatch, capsys):
        iot = fx.IOT_HEADER + "au-plug-1,02:00:00:00:5a:32,10.X.90.50,,roam,\n"
        hosts = fx.hosts("welland", iot)
        enrich_hosts_with_tasmota(hosts, {
            "au-plug-1.iot": {"ip": "10.1.90.50", "mac": "02:00:00:00:5A:32",
                              "mqtt_count": 1},
        })
        sent = []
        monkeypatch.setattr(
            tasmota_configure, "_send_tasmota_command",
            lambda ip, command, timeout=5.0: sent.append(command) or {})
        rc = _configure(_config(web_secret=""), hosts, host="au-plug-1")
        assert rc == 0
        assert sent and not any(c.startswith("WebPassword") for c in sent)


class TestScanCli:
    def test_weak_web_secret_is_refused_before_scanning(self, capsys):
        config = _config(web_secret="short")
        with patch("gdoc2netcfg.cli.main._load_config", return_value=config), \
             patch("gdoc2netcfg.cli.main._load_cached_csvs", return_value=[]), \
             patch("gdoc2netcfg.cli.main._enrich_site_from_sheets"), \
             patch("gdoc2netcfg.cli.main._parse_device_records", return_value=[]), \
             patch("gdoc2netcfg.supplements.tasmota.scan_tasmota") as scan:
            rc = cmd_tasmota_scan(argparse.Namespace(config=None, force=True))
        assert rc == 1
        scan.assert_not_called()
        assert "[tasmota] web_secret must be high-entropy" in capsys.readouterr().err

    def test_web_secret_reaches_the_scan(self):
        from gdoc2netcfg.supplements.tasmota import TasmotaScanResult

        config = _config()
        with patch("gdoc2netcfg.cli.main._load_config", return_value=config), \
             patch("gdoc2netcfg.cli.main._load_cached_csvs", return_value=[]), \
             patch("gdoc2netcfg.cli.main._enrich_site_from_sheets"), \
             patch("gdoc2netcfg.cli.main._parse_device_records", return_value=[]), \
             patch("gdoc2netcfg.cli.main._fresh_scan_age", return_value=None), \
             patch("gdoc2netcfg.cli.main._load_latest_from_db", return_value=None), \
             patch("gdoc2netcfg.supplements.tasmota.scan_tasmota",
                   return_value=TasmotaScanResult(data={}, discrepancies=[])) as scan:
            rc = cmd_tasmota_scan(argparse.Namespace(config=None, force=True))
        assert rc == 0
        assert scan.call_args.kwargs["web_secret"] == WEB_SECRET
