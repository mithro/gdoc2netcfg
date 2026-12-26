"""Tests for the Tasmota supplement modules (scan, configure, HA status)."""

import http.client
from unittest.mock import MagicMock, patch

import pytest

from gdoc2netcfg.cli.main import main
from gdoc2netcfg.config import HomeAssistantConfig, MqttBrokerConfig, TasmotaConfig
from gdoc2netcfg.derivations.mqtt_credentials import password, username
from gdoc2netcfg.derivations.tasmota_credentials import PREFIX
from gdoc2netcfg.models.addressing import IPv4Address, IPv6Address, MACAddress
from gdoc2netcfg.models.host import Host, NetworkInterface, TasmotaData
from gdoc2netcfg.models.network import VLAN, Site
from gdoc2netcfg.supplements.tasmota import (
    _UNKNOWN_PREFIX,
    _parse_tasmota_status,
    _unknown_key,
    enrich_hosts_with_tasmota,
)
from gdoc2netcfg.supplements.tasmota_configure import (
    ConfigDrift,
    SyslogTarget,
    _get_current_value,
    compute_desired_config,
    compute_drift,
    configure_all_tasmota_devices,
    configure_tasmota_device,
    resolve_syslog_target,
)
from gdoc2netcfg.supplements.tasmota_ha import (
    _slug_for_host,
    check_ha_status,
)

# ---------------------------------------------------------------------------
# Shared test helpers
# ---------------------------------------------------------------------------

def _make_host(
    hostname="au-plug-10",
    ip="10.1.90.10",
    mac="aa:bb:cc:dd:ee:10",
    sheet_type="IoT",
    extra=None,
):
    return Host(
        machine_name=hostname,
        hostname=hostname,
        sheet_type=sheet_type,
        interfaces=[
            NetworkInterface(
                name=None,
                mac=MACAddress.parse(mac),
                ip_addresses=(IPv4Address(ip),),
                dhcp_name=hostname,
            ),
        ],
        extra=extra or {},
    )


def _make_tasmota_data(**overrides):
    """Build a TasmotaData with reasonable defaults for testing."""
    defaults = {
        "device_name": "au-plug-10",
        "friendly_name": "Tasmota",
        "hostname": "au-plug-10",
        "firmware_version": "14.4.1(tasmota)",
        "mqtt_host": "ha.welland.mithis.com",
        "mqtt_port": 1883,
        "mqtt_topic": "au-plug-10",
        "mqtt_client": "DVES_AABBCC",
        "mqtt_user": "tasmota",
        "mac": "AA:BB:CC:DD:EE:10",
        "ip": "10.1.90.10",
        "wifi_ssid": "IoT-Net",
        "wifi_rssi": 72,
        "wifi_signal": -58,
        "uptime": "3T12:34:56",
        "module": "Sonoff Basic",
        "mqtt_count": 1,
    }
    defaults.update(overrides)
    return TasmotaData(**defaults)


_TASMOTA_SECRET = "0123456789abcdef0123456789abcdef"


def _make_tasmota_config(**overrides):
    defaults = {
        "mqtt_secret": _TASMOTA_SECRET,
    }
    defaults.update(overrides)
    return TasmotaConfig(**defaults)


def _make_site():
    """Welland-shaped site: VLAN 10 (int) and VLAN 90 (iot)."""
    return Site(
        name="welland",
        domain="welland.mithis.com",
        site_octet=1,
        vlans={
            10: VLAN(id=10, name="int", subdomain="int"),
            90: VLAN(id=90, name="iot", subdomain="iot"),
        },
    )


def _make_sink(interfaces=None):
    """The syslog sink host (ten64) with one interface per VLAN."""
    if interfaces is None:
        interfaces = [
            NetworkInterface(
                name="int",
                mac=MACAddress.parse("aa:bb:cc:dd:ee:01"),
                ip_addresses=(IPv4Address("10.1.10.1"),),
                vlan_id=10,
            ),
            NetworkInterface(
                name="iot",
                mac=MACAddress.parse("aa:bb:cc:dd:ee:02"),
                ip_addresses=(IPv4Address("10.1.90.1"),),
                vlan_id=90,
            ),
        ]
    return Host(
        machine_name="ten64",
        hostname="ten64",
        sheet_type="Server",
        interfaces=interfaces,
    )


# Broker host/port now come from [homeassistant.mqtt]; these values match the
# old TasmotaConfig defaults so the drift expectations below are unchanged.
_MQTT = MqttBrokerConfig(host="ha.welland.mithis.com", port=1883)


# A realistic Tasmota Status 0 JSON response
SAMPLE_STATUS_0 = {
    "Status": {
        "Module": 1,
        "DeviceName": "au-plug-10",
        "FriendlyName": ["Tasmota"],
        "Topic": "au-plug-10",
        "ButtonTopic": "0",
        "Power": 1,
        "PowerOnState": 3,
        "LedState": 1,
        "LedMask": "FFFF",
        "SaveData": 1,
        "SaveState": 1,
        "SwitchTopic": "0",
        "SwitchMode": [0],
        "ButtonRetain": 0,
        "SwitchRetain": 0,
        "SensorRetain": 0,
        "PowerRetain": 0,
        "InfoRetain": 0,
        "StateRetain": 0,
    },
    "StatusPRM": {"Baudrate": 115200, "SerialConfig": "8N1"},
    "StatusFWR": {
        "Version": "14.4.1(tasmota)",
        "BuildDateTime": "2024-12-15T10:30:00",
        "Boot": 31,
        "Core": "2_7_4_9",
        "SDK": "2.2.2-dev(38a443e)",
        "CpuFrequency": 80,
        "Hardware": "ESP8266EX",
    },
    "StatusNET": {
        "Hostname": "au-plug-10",
        "IPAddress": "10.1.90.10",
        "Gateway": "10.1.90.1",
        "Subnetmask": "255.255.255.0",
        "DNSServer1": "10.1.10.1",
        "DNSServer2": "0.0.0.0",
        "Mac": "AA:BB:CC:DD:EE:10",
        "Webserver": 2,
        "WifiConfig": 2,
        "WifiPower": 17.0,
    },
    "StatusMQT": {
        "MqttHost": "ha.welland.mithis.com",
        "MqttPort": 1883,
        "MqttClientMask": "DVES_%06X",
        "MqttClient": "DVES_AABBCC",
        "MqttUser": "tasmota",
        "MAX_PACKET_SIZE": 1200,
        "KEEPALIVE": 30,
        "SOCKET_TIMEOUT": 4,
    },
    "StatusSTS": {
        "Time": "2025-01-15T14:30:00",
        "Uptime": "3T12:34:56",
        "UptimeSec": 303296,
        "Heap": 25,
        "SleepMode": "Dynamic",
        "Sleep": 50,
        "LoadAvg": 19,
        "MqttCount": 1,
        "POWER": "ON",
        "Wifi": {
            "AP": 1,
            "SSId": "IoT-Net",
            "BSSId": "AA:BB:CC:DD:EE:01",
            "Channel": 6,
            "Mode": "11n",
            "RSSI": 72,
            "Signal": -58,
            "LinkCount": 1,
            "Downtime": "0T00:00:03",
        },
    },
    "StatusLOG": {
        "SerialLog": 2,
        "WebLog": 2,
        "MqttLog": 0,
        "SysLog": 2,
        "LogHost": "10.1.90.1",
        "LogPort": 5514,
    },
}


# ---------------------------------------------------------------------------
# CLI registration
# ---------------------------------------------------------------------------

class TestTasmotaCLIRegistration:
    def test_tasmota_subcommand_in_help(self, capsys):
        try:
            main(["tasmota", "--help"])
        except SystemExit as e:
            assert e.code == 0
        captured = capsys.readouterr()
        assert "tasmota" in captured.out.lower()

    def test_tasmota_scan_in_help(self, capsys):
        try:
            main(["tasmota", "scan", "--help"])
        except SystemExit as e:
            assert e.code == 0
        captured = capsys.readouterr()
        assert "force" in captured.out.lower()

    def test_tasmota_configure_in_help(self, capsys):
        try:
            main(["tasmota", "configure", "--help"])
        except SystemExit as e:
            assert e.code == 0
        captured = capsys.readouterr()
        assert "dry-run" in captured.out.lower()

    def test_tasmota_ha_status_in_help(self, capsys):
        try:
            main(["tasmota", "ha-status", "--help"])
        except SystemExit as e:
            assert e.code == 0
        captured = capsys.readouterr()
        assert "home assistant" in captured.out.lower() or "ha" in captured.out.lower()


# ---------------------------------------------------------------------------
# TasmotaData model
# ---------------------------------------------------------------------------

class TestTasmotaDataModel:
    def test_frozen(self):
        td = _make_tasmota_data()
        with pytest.raises(AttributeError):
            td.device_name = "changed"

    def test_defaults(self):
        td = TasmotaData(
            device_name="test",
            friendly_name="Test",
            hostname="test",
            firmware_version="1.0",
            mqtt_host="broker",
            mqtt_port=1883,
            mqtt_topic="test",
            mqtt_client="client",
            mac="AA:BB:CC:DD:EE:FF",
            ip="10.1.90.1",
        )
        assert td.wifi_ssid == ""
        assert td.wifi_rssi == 0
        assert td.wifi_signal == 0
        assert td.uptime == ""
        assert td.module == ""
        assert td.controls == ()

    def test_controls_tuple(self):
        td = _make_tasmota_data(controls=("desktop", "monitor"))
        assert td.controls == ("desktop", "monitor")


# ---------------------------------------------------------------------------
# _unknown_key helper
# ---------------------------------------------------------------------------

class TestUnknownKey:
    def test_unknown_key(self):
        assert _unknown_key("aa:bb:cc:dd:ee:ff") == "_unknown/aa:bb:cc:dd:ee:ff"

    def test_prefix_constant(self):
        assert _UNKNOWN_PREFIX == "_unknown/"


# ---------------------------------------------------------------------------
# _parse_tasmota_status
# ---------------------------------------------------------------------------

class TestParseTasmotaStatus:
    def test_full_status_0(self):
        result = _parse_tasmota_status(SAMPLE_STATUS_0)
        assert result["device_name"] == "au-plug-10"
        assert result["friendly_name"] == "Tasmota"
        assert result["hostname"] == "au-plug-10"
        assert result["firmware_version"] == "14.4.1(tasmota)"
        assert result["mqtt_host"] == "ha.welland.mithis.com"
        assert result["mqtt_port"] == 1883
        assert result["mqtt_topic"] == "au-plug-10"
        assert result["mqtt_client"] == "DVES_AABBCC"
        assert result["mac"] == "AA:BB:CC:DD:EE:10"
        assert result["ip"] == "10.1.90.10"
        assert result["wifi_ssid"] == "IoT-Net"
        assert result["wifi_rssi"] == 72
        assert result["wifi_signal"] == -58
        assert result["uptime"] == "3T12:34:56"
        assert result["mqtt_count"] == 1

    def test_mqtt_count_missing_defaults_to_zero(self):
        """Missing MqttCount (e.g. older firmware) should default to 0."""
        result = _parse_tasmota_status({})
        assert result["mqtt_count"] == 0

    def test_friendly_name_as_string(self):
        """Some firmware versions return FriendlyName as a string."""
        data = {"Status": {"FriendlyName": "My Plug"}}
        result = _parse_tasmota_status(data)
        assert result["friendly_name"] == "My Plug"

    def test_friendly_name_as_list(self):
        data = {"Status": {"FriendlyName": ["Plug 1", "Plug 2"]}}
        result = _parse_tasmota_status(data)
        assert result["friendly_name"] == "Plug 1"

    def test_friendly_name_empty_list(self):
        data = {"Status": {"FriendlyName": []}}
        result = _parse_tasmota_status(data)
        assert result["friendly_name"] == ""

    def test_missing_sections(self):
        """Empty dict should produce defaults for all fields."""
        result = _parse_tasmota_status({})
        assert result["device_name"] == ""
        assert result["mqtt_host"] == ""
        assert result["mqtt_port"] == 1883
        assert result["wifi_rssi"] == 0
        assert result["uptime"] == ""

    def test_module_field(self):
        data = {"Status": {"Module": "Shelly 1"}}
        result = _parse_tasmota_status(data)
        assert result["module"] == "Shelly 1"

    def test_parse_syslog_fields(self):
        parsed = _parse_tasmota_status(SAMPLE_STATUS_0)
        assert parsed["syslog_level"] == 2
        assert parsed["log_host"] == "10.1.90.1"
        assert parsed["log_port"] == 5514

    def test_parse_missing_statuslog_defaults(self):
        parsed = _parse_tasmota_status({})
        assert parsed["syslog_level"] == 0
        assert parsed["log_host"] == ""
        assert parsed["log_port"] == 514

    def test_parse_partial_statuslog(self):
        parsed = _parse_tasmota_status({"StatusLOG": {"SysLog": 3}})
        assert parsed["syslog_level"] == 3
        assert parsed["log_host"] == ""
        assert parsed["log_port"] == 514


# ---------------------------------------------------------------------------
# _fetch_tasmota_status
# ---------------------------------------------------------------------------

class TestFetchTasmotaStatus:
    @patch("gdoc2netcfg.supplements.tasmota.urllib.request.urlopen")
    def test_success(self, mock_urlopen):
        import json
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(SAMPLE_STATUS_0).encode()
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        from gdoc2netcfg.supplements.tasmota import _fetch_tasmota_status

        result = _fetch_tasmota_status("10.1.90.10")
        assert result is not None
        assert result["Status"]["DeviceName"] == "au-plug-10"

    @patch("gdoc2netcfg.supplements.tasmota.urllib.request.urlopen")
    def test_timeout_returns_none(self, mock_urlopen):
        import urllib.error
        mock_urlopen.side_effect = urllib.error.URLError("timeout")

        from gdoc2netcfg.supplements.tasmota import _fetch_tasmota_status

        result = _fetch_tasmota_status("10.1.90.99")
        assert result is None

    @patch("gdoc2netcfg.supplements.tasmota.urllib.request.urlopen")
    def test_invalid_json_returns_none_with_warning(self, mock_urlopen, capsys):
        mock_resp = MagicMock()
        mock_resp.read.return_value = b"<html>Not Tasmota</html>"
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        from gdoc2netcfg.supplements.tasmota import _fetch_tasmota_status

        result = _fetch_tasmota_status("10.1.90.50")
        assert result is None
        captured = capsys.readouterr()
        assert "Warning" in captured.err
        assert "10.1.90.50" in captured.err

    @patch("gdoc2netcfg.supplements.tasmota.urllib.request.urlopen")
    def test_connection_refused_returns_none(self, mock_urlopen):
        mock_urlopen.side_effect = OSError("Connection refused")

        from gdoc2netcfg.supplements.tasmota import _fetch_tasmota_status

        result = _fetch_tasmota_status("10.1.90.1")
        assert result is None

    @pytest.mark.parametrize("error", [
        http.client.BadStatusLine("SSH-2.0-dropbear"),
        http.client.RemoteDisconnected("closed without response"),
    ], ids=["not-http", "closed"])
    @patch("gdoc2netcfg.supplements.tasmota.urllib.request.urlopen")
    def test_broken_http_answer_returns_none(self, mock_urlopen, error):
        # Whatever holds an address on the /24 must not end the scan.
        mock_urlopen.side_effect = error

        from gdoc2netcfg.supplements.tasmota import _fetch_tasmota_status

        assert _fetch_tasmota_status("10.1.90.1") is None

    @patch("gdoc2netcfg.supplements.tasmota.urllib.request.urlopen")
    def test_answer_cut_short_returns_none(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.read.side_effect = http.client.IncompleteRead(b'{"Sta')
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        from gdoc2netcfg.supplements.tasmota import _fetch_tasmota_status

        assert _fetch_tasmota_status("10.1.90.1") is None


# ---------------------------------------------------------------------------
# Cache I/O
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# enrich_hosts_with_tasmota
# ---------------------------------------------------------------------------

class TestEnrichHostsWithTasmota:
    def test_enrich_from_cache(self):
        host = _make_host()
        cache = {
            "au-plug-10": {
                "device_name": "au-plug-10",
                "friendly_name": "Tasmota",
                "hostname": "au-plug-10",
                "firmware_version": "14.4.1",
                "mqtt_host": "broker",
                "mqtt_port": 1883,
                "mqtt_topic": "au-plug-10",
                "mqtt_client": "DVES_AABBCC",
                "mac": "AA:BB:CC:DD:EE:10",
                "ip": "10.1.90.10",
            },
        }
        enrich_hosts_with_tasmota([host], cache)
        assert host.tasmota_data is not None
        assert host.tasmota_data.device_name == "au-plug-10"
        assert host.tasmota_data.firmware_version == "14.4.1"
        assert host.tasmota_data.mqtt_host == "broker"

    def test_no_cache_entry_leaves_none(self):
        host = _make_host()
        enrich_hosts_with_tasmota([host], {})
        assert host.tasmota_data is None

    def test_unknown_entries_ignored(self):
        """_unknown/{ip} entries should not match any host."""
        host = _make_host()
        cache = {"_unknown/10.1.90.50": {"device_name": "rogue", "ip": "10.1.90.50"}}
        enrich_hosts_with_tasmota([host], cache)
        assert host.tasmota_data is None

    def test_controls_parsed_from_extra(self):
        host = _make_host(extra={"Controls": "desktop, monitor, server"})
        cache = {
            "au-plug-10": {
                "device_name": "au-plug-10",
                "friendly_name": "Tasmota",
                "hostname": "au-plug-10",
                "firmware_version": "14.4.1",
                "mqtt_host": "broker",
                "mqtt_port": 1883,
                "mqtt_topic": "au-plug-10",
                "mqtt_client": "X",
                "mac": "AA:BB:CC:DD:EE:10",
                "ip": "10.1.90.10",
            },
        }
        enrich_hosts_with_tasmota([host], cache)
        assert host.tasmota_data is not None
        assert host.tasmota_data.controls == ("desktop", "monitor", "server")

    def test_controls_with_newlines(self):
        host = _make_host(extra={"Controls": "desktop\nmonitor\r\nserver"})
        cache = {
            "au-plug-10": _min_cache_entry(),
        }
        enrich_hosts_with_tasmota([host], cache)
        assert host.tasmota_data is not None
        assert host.tasmota_data.controls == ("desktop", "monitor", "server")

    def test_controls_empty_string(self):
        host = _make_host(extra={"Controls": ""})
        cache = {
            "au-plug-10": {
                "device_name": "x",
                "friendly_name": "x",
                "hostname": "x",
                "firmware_version": "x",
                "mqtt_host": "x",
                "mqtt_port": 1883,
                "mqtt_topic": "x",
                "mqtt_client": "x",
                "mac": "x",
                "ip": "x",
            },
        }
        enrich_hosts_with_tasmota([host], cache)
        assert host.tasmota_data.controls == ()

    def test_controls_no_controls_key(self):
        host = _make_host(extra={})
        cache = {
            "au-plug-10": {
                "device_name": "x",
                "friendly_name": "x",
                "hostname": "x",
                "firmware_version": "x",
                "mqtt_host": "x",
                "mqtt_port": 1883,
                "mqtt_topic": "x",
                "mqtt_client": "x",
                "mac": "x",
                "ip": "x",
            },
        }
        enrich_hosts_with_tasmota([host], cache)
        assert host.tasmota_data.controls == ()

    def test_enrich_defaults_for_missing_fields(self):
        """Cache entries with only some fields should use defaults."""
        host = _make_host()
        cache = {
            "au-plug-10": {
                "device_name": "plug",
                "friendly_name": "Plug",
                "hostname": "plug",
                "firmware_version": "1.0",
                "mqtt_host": "broker",
                "mqtt_port": 1883,
                "mqtt_topic": "plug",
                "mqtt_client": "c",
                "mac": "AA:BB:CC:DD:EE:10",
                "ip": "10.1.90.10",
                # wifi_ssid, wifi_rssi, wifi_signal, uptime, module omitted
            },
        }
        enrich_hosts_with_tasmota([host], cache)
        assert host.tasmota_data.wifi_ssid == ""
        assert host.tasmota_data.wifi_rssi == 0
        assert host.tasmota_data.uptime == ""
        assert host.tasmota_data.module == ""
        assert host.tasmota_data.mqtt_count == 0

    def test_enrich_mqtt_count_from_cache(self):
        """mqtt_count should be populated from cache when present."""
        host = _make_host()
        cache = {
            "au-plug-10": {
                **_min_cache_entry(),
                "mqtt_count": 7,
            },
        }
        enrich_hosts_with_tasmota([host], cache)
        assert host.tasmota_data.mqtt_count == 7

    def test_multiple_hosts(self):
        h1 = _make_host(hostname="plug-1", ip="10.1.90.1", mac="aa:bb:cc:dd:ee:01")
        h2 = _make_host(hostname="plug-2", ip="10.1.90.2", mac="aa:bb:cc:dd:ee:02")
        h3 = _make_host(hostname="plug-3", ip="10.1.90.3", mac="aa:bb:cc:dd:ee:03")
        cache = {
            "plug-1": _min_cache_entry(),
            "plug-3": _min_cache_entry(),
        }
        enrich_hosts_with_tasmota([h1, h2, h3], cache)
        assert h1.tasmota_data is not None
        assert h2.tasmota_data is None
        assert h3.tasmota_data is not None

    def test_enrich_carries_syslog_fields(self):
        host = _make_host(hostname="au-plug-10")
        enrich_hosts_with_tasmota([host], {"au-plug-10": {
            "syslog_level": 2, "log_host": "10.1.90.1", "log_port": 514,
            **_min_cache_entry(),
        }})
        assert host.tasmota_data.syslog_level == 2
        assert host.tasmota_data.log_host == "10.1.90.1"
        assert host.tasmota_data.log_port == 514

    def test_enrich_syslog_fields_default_when_absent(self):
        """Pre-v9 cached scans lack the keys — defaults mirror Tasmota
        factory defaults (unconfigured device)."""
        host = _make_host(hostname="au-plug-10")
        enrich_hosts_with_tasmota([host], {"au-plug-10": _min_cache_entry()})
        assert host.tasmota_data.syslog_level == 0
        assert host.tasmota_data.log_host == ""
        assert host.tasmota_data.log_port == 514


def _min_cache_entry():
    """Minimal cache entry with all required fields."""
    return {
        "device_name": "x",
        "friendly_name": "x",
        "hostname": "x",
        "firmware_version": "x",
        "mqtt_host": "x",
        "mqtt_port": 1883,
        "mqtt_topic": "x",
        "mqtt_client": "x",
        "mac": "x",
        "ip": "x",
    }



# ---------------------------------------------------------------------------
# scan_tasmota (mocked network)
# ---------------------------------------------------------------------------

class TestScanTasmota:
    @patch("gdoc2netcfg.supplements.tasmota._scan_subnet")
    @patch("gdoc2netcfg.supplements.tasmota._fetch_tasmota_status")
    def test_scan_known_hosts(self, mock_fetch, mock_sweep, tmp_path):
        from gdoc2netcfg.models.network import VLAN, Site

        mock_fetch.return_value = SAMPLE_STATUS_0
        mock_sweep.return_value = {}

        host = _make_host()
        site = Site(
            name="welland",
            domain="welland.mithis.com",
            site_octet=1,
            vlans={90: VLAN(id=90, name="iot", subdomain="iot")},
        )

        from gdoc2netcfg.supplements.tasmota import scan_tasmota

        result = scan_tasmota([host], {}, site)

        assert "au-plug-10" in result.data
        assert result.data["au-plug-10"]["device_name"] == "au-plug-10"

    @patch("gdoc2netcfg.supplements.tasmota._scan_subnet")
    @patch("gdoc2netcfg.supplements.tasmota._fetch_tasmota_status")
    def test_scan_discovers_unknown(self, mock_fetch, mock_sweep, tmp_path):
        from gdoc2netcfg.models.network import VLAN, Site

        mock_fetch.return_value = None  # Known host offline
        mock_sweep.return_value = {
            "10.1.90.50": {
                "device_name": "rogue",
                "mac": "FF:FF:FF:00:00:01",
                "ip": "10.1.90.50",
            },
        }

        host = _make_host()
        site = Site(
            name="welland",
            domain="welland.mithis.com",
            site_octet=1,
            vlans={90: VLAN(id=90, name="iot", subdomain="iot")},
        )

        from gdoc2netcfg.supplements.tasmota import scan_tasmota

        result = scan_tasmota([host], {}, site)

        assert "_unknown/ff:ff:ff:00:00:01" in result.data
        assert result.data["_unknown/ff:ff:ff:00:00:01"]["device_name"] == "rogue"

    @patch("gdoc2netcfg.supplements.tasmota._scan_subnet")
    @patch("gdoc2netcfg.supplements.tasmota._fetch_tasmota_status")
    def test_scan_skips_known_ip_in_sweep(self, mock_fetch, mock_sweep, tmp_path):
        """If a known host's IP appears in the sweep, don't duplicate it as _unknown."""
        from gdoc2netcfg.models.network import VLAN, Site

        mock_fetch.return_value = SAMPLE_STATUS_0
        # Sweep also finds the same IP — probe result wins (setdefault)
        mock_sweep.return_value = {
            "10.1.90.10": {
                "device_name": "au-plug-10", "ip": "10.1.90.10",
                "mac": "AA:BB:CC:DD:EE:10",
            },
        }

        host = _make_host()
        site = Site(
            name="welland",
            domain="welland.mithis.com",
            site_octet=1,
            vlans={90: VLAN(id=90, name="iot", subdomain="iot")},
        )

        from gdoc2netcfg.supplements.tasmota import scan_tasmota

        result = scan_tasmota([host], {}, site)

        assert "au-plug-10" in result.data
        assert "_unknown/aa:bb:cc:dd:ee:10" not in result.data

    @patch("gdoc2netcfg.supplements.tasmota._scan_subnet")
    @patch("gdoc2netcfg.supplements.tasmota._fetch_tasmota_status")
    def test_scan_skips_non_iot_hosts(self, mock_fetch, mock_sweep, tmp_path):
        from gdoc2netcfg.models.network import VLAN, Site

        mock_sweep.return_value = {}

        host = _make_host(sheet_type="Network")  # Not IoT
        site = Site(
            name="welland",
            domain="welland.mithis.com",
            site_octet=1,
            vlans={90: VLAN(id=90, name="iot", subdomain="iot")},
        )

        from gdoc2netcfg.supplements.tasmota import scan_tasmota

        scan_tasmota([host], {}, site)

        # Network host should not be probed
        mock_fetch.assert_not_called()

    @patch("gdoc2netcfg.supplements.tasmota._scan_subnet")
    @patch("gdoc2netcfg.supplements.tasmota._fetch_tasmota_status")
    def test_scan_clears_stale_unknowns(self, mock_fetch, mock_sweep):
        """A rescan drops stale _unknown/ baseline entries (not in valid_known)."""
        from gdoc2netcfg.models.network import VLAN, Site
        from gdoc2netcfg.supplements.tasmota import scan_tasmota

        host = _make_host(hostname="au-plug-10", ip="10.1.90.10",
                          mac="aa:bb:cc:dd:ee:10")
        # Baseline holds a stale _unknown entry from a previous scan
        baseline = {
            "au-plug-10": {"device_name": "known"},
            "_unknown/ff:ff:ff:00:00:01": {"device_name": "stale-rogue",
                                           "ip": "10.1.90.99"},
        }

        mock_fetch.return_value = None
        mock_sweep.return_value = {}  # Sweep finds nothing

        site = Site(
            name="welland",
            domain="welland.mithis.com",
            site_octet=1,
            vlans={90: VLAN(id=90, name="iot", subdomain="iot")},
        )

        result = scan_tasmota([host], baseline, site)

        # Known sheet host carried forward offline; stale _unknown/ dropped
        assert "au-plug-10" in result.data
        assert "_unknown/ff:ff:ff:00:00:01" not in result.data
        # The input baseline is not mutated.
        assert "_unknown/ff:ff:ff:00:00:01" in baseline

    @patch("gdoc2netcfg.supplements.tasmota._scan_subnet")
    @patch("gdoc2netcfg.supplements.tasmota._fetch_tasmota_status")
    def test_scan_no_iot_vlan(self, mock_fetch, mock_sweep, tmp_path):
        """When site has no 'iot' VLAN, phase 2 sweep is skipped."""
        from gdoc2netcfg.models.network import Site

        mock_fetch.return_value = SAMPLE_STATUS_0

        host = _make_host()
        site = Site(name="welland", domain="welland.mithis.com", site_octet=1)

        from gdoc2netcfg.supplements.tasmota import scan_tasmota

        scan_tasmota([host], {}, site)

        mock_sweep.assert_not_called()


# ---------------------------------------------------------------------------
# _scan_subnet (mocked network)
# ---------------------------------------------------------------------------

class TestScanSubnet:
    @patch("gdoc2netcfg.supplements.tasmota._fetch_tasmota_status")
    def test_finds_responding_hosts(self, mock_fetch):
        # The scanner calls the mock from worker threads, and
        # Mock.call_count increments are not atomic — counts get lost
        # under concurrency.  Track probed IPs with list.append (atomic
        # in CPython) instead.
        probed: list[str] = []

        def side_effect(ip, timeout):
            probed.append(ip)
            if ip == "10.1.90.10":
                return SAMPLE_STATUS_0
            return None

        mock_fetch.side_effect = side_effect

        from gdoc2netcfg.supplements.tasmota import _scan_subnet

        result = _scan_subnet("10.1.90.", max_workers=4)
        assert "10.1.90.10" in result
        assert result["10.1.90.10"]["device_name"] == "au-plug-10"
        # All 254 IPs were probed
        assert sorted(probed) == sorted(
            f"10.1.90.{n}" for n in range(1, 255)
        )

    @patch("gdoc2netcfg.supplements.tasmota._fetch_tasmota_status")
    def test_empty_subnet(self, mock_fetch):
        mock_fetch.return_value = None

        from gdoc2netcfg.supplements.tasmota import _scan_subnet

        result = _scan_subnet("10.1.90.", max_workers=4)
        assert result == {}


# ---------------------------------------------------------------------------
# ConfigDrift model
# ---------------------------------------------------------------------------

class TestConfigDrift:
    def test_frozen(self):
        drift = ConfigDrift(field="DeviceName", current="old", desired="new")
        with pytest.raises(AttributeError):
            drift.field = "changed"

    def test_fields(self):
        drift = ConfigDrift(field="MqttHost", current="old.host", desired="new.host")
        assert drift.field == "MqttHost"
        assert drift.current == "old.host"
        assert drift.desired == "new.host"


# ---------------------------------------------------------------------------
# compute_desired_config
# ---------------------------------------------------------------------------

class TestComputeDesiredConfig:
    def test_basic(self):
        host = _make_host(hostname="au-plug-10")
        config = _make_tasmota_config()
        desired = compute_desired_config(host, _MQTT, config)

        # Both DeviceName and FriendlyName = machine name.
        # When fn[0] == dn, HA uses just the device name as entity ID:
        # switch.{slugify(dn)} → switch.au_plug_10
        assert desired["DeviceName"] == "au-plug-10"
        assert desired["FriendlyName1"] == "au-plug-10"
        assert desired["Hostname"] == "au-plug-10"
        assert desired["Topic"] == "au-plug-10"
        assert desired["MqttHost"] == "ha.welland.mithis.com"
        assert desired["MqttPort"] == "1883"
        assert desired["MqttUser"] == username(PREFIX, host)
        assert desired["MqttPassword"] == password(_TASMOTA_SECRET, host)

    def test_names_always_machine_name(self):
        """Both names are machine_name regardless of Controls column."""
        host = _make_host(hostname="au-plug-10", extra={"Controls": "desktop"})
        config = _make_tasmota_config()
        desired = compute_desired_config(host, _MQTT, config)
        assert desired["DeviceName"] == "au-plug-10"
        assert desired["FriendlyName1"] == "au-plug-10"

    def test_non_plug_sets_names(self):
        """All devices get DeviceName and FriendlyName set."""
        host = _make_host(hostname="ir-ac-remote")
        config = _make_tasmota_config()
        desired = compute_desired_config(host, _MQTT, config)
        assert desired["DeviceName"] == "ir-ac-remote"
        assert desired["FriendlyName1"] == "ir-ac-remote"
        assert desired["Hostname"] == "ir-ac-remote"
        assert desired["MqttHost"] == "ha.welland.mithis.com"
        assert desired["Topic"] == "ir-ac-remote"

    def test_no_syslog_keys_when_disabled(self):
        host = _make_host()
        desired = compute_desired_config(host, _MQTT, _make_tasmota_config())
        assert "SysLog" not in desired
        assert "LogHost" not in desired
        assert "LogPort" not in desired

    def test_syslog_keys_from_target(self):
        host = _make_host()
        target = SyslogTarget(ip="10.1.90.1", port=514, level=2)
        desired = compute_desired_config(
            host, _MQTT, _make_tasmota_config(), syslog=target)
        assert desired["SysLog"] == "2"
        assert desired["LogHost"] == "10.1.90.1"
        assert desired["LogPort"] == "514"


# ---------------------------------------------------------------------------
# _get_current_value
# ---------------------------------------------------------------------------

class TestGetCurrentValue:
    def test_known_fields(self):
        td = _make_tasmota_data(
            device_name="plug",
            friendly_name="My Plug",
            hostname="plug.iot",
            mqtt_topic="plug",
            mqtt_host="broker",
            mqtt_port=1883,
        )
        assert _get_current_value("DeviceName", td) == "plug"
        assert _get_current_value("FriendlyName1", td) == "My Plug"
        assert _get_current_value("Hostname", td) == "plug.iot"
        assert _get_current_value("Topic", td) == "plug"
        assert _get_current_value("MqttHost", td) == "broker"
        assert _get_current_value("MqttPort", td) == "1883"

    def test_mqtt_user_returns_value(self):
        td = _make_tasmota_data(mqtt_user="myuser")
        assert _get_current_value("MqttUser", td) == "myuser"

    def test_mqtt_password_returns_empty(self):
        """MqttPassword can't be read back from devices."""
        td = _make_tasmota_data()
        assert _get_current_value("MqttPassword", td) == ""

    def test_unknown_field(self):
        td = _make_tasmota_data()
        assert _get_current_value("UnknownField", td) == ""

    def test_syslog_fields(self):
        td = _make_tasmota_data(syslog_level=2, log_host="10.1.90.1", log_port=514)
        assert _get_current_value("SysLog", td) == "2"
        assert _get_current_value("LogHost", td) == "10.1.90.1"
        assert _get_current_value("LogPort", td) == "514"


# ---------------------------------------------------------------------------
# compute_drift
# ---------------------------------------------------------------------------

class TestComputeDrift:
    def test_no_drift(self):
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user=username(PREFIX, host),  # derived per-device username
        )
        config = _make_tasmota_config()
        drifts = compute_drift(host, _MQTT, config)
        assert drifts == []

    def test_device_name_drift(self):
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="wrong-name",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user=username(PREFIX, host),  # derived, so no MqttUser drift
        )
        config = _make_tasmota_config()
        drifts = compute_drift(host, _MQTT, config)
        assert len(drifts) == 1
        assert drifts[0].field == "DeviceName"
        assert drifts[0].current == "wrong-name"
        assert drifts[0].desired == "au-plug-10"

    def test_mqtt_host_drift(self):
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="old-broker.local",
            mqtt_port=1883,
        )
        config = _make_tasmota_config()
        drifts = compute_drift(host, _MQTT, config)
        fields = {d.field for d in drifts}
        assert "MqttHost" in fields

    def test_multiple_drifts(self):
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="wrong",
            friendly_name="wrong",
            hostname="wrong",
            mqtt_topic="wrong",
            mqtt_host="wrong",
            mqtt_port=9999,
            mqtt_user="wrong",
        )
        config = _make_tasmota_config()
        drifts = compute_drift(host, _MQTT, config)
        # Should detect drift in DeviceName, FriendlyName1, Hostname, Topic,
        # MqttHost, MqttPort, MqttUser (but NOT MqttPassword — can't read back)
        assert len(drifts) == 7
        fields = {d.field for d in drifts}
        assert "MqttUser" in fields
        assert "MqttPassword" not in fields

    def test_no_tasmota_data_raises(self):
        host = _make_host()
        config = _make_tasmota_config()
        with pytest.raises(ValueError, match="no tasmota_data"):
            compute_drift(host, _MQTT, config)

    def test_topic_drift_no_mqtt_host_is_safe(self):
        """Topic change when mqtt_host is empty = initial setup, no warning."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="tasmota_AABBCC",  # Default Tasmota topic
            mqtt_host="",  # Not connected to any broker
            mqtt_port=1883,
        )
        config = _make_tasmota_config()
        drifts = compute_drift(host, _MQTT, config)
        topic_drifts = [d for d in drifts if d.field == "Topic"]
        assert len(topic_drifts) == 1
        assert topic_drifts[0].warning == ""

    def test_topic_drift_with_mqtt_host_warns(self):
        """Topic change when mqtt_host is set = HA-breaking, gets warning."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="old-topic",
            mqtt_host="ha.welland.mithis.com",  # Connected to broker
            mqtt_port=1883,
        )
        config = _make_tasmota_config()
        drifts = compute_drift(host, _MQTT, config)
        topic_drifts = [d for d in drifts if d.field == "Topic"]
        assert len(topic_drifts) == 1
        assert topic_drifts[0].warning != ""
        assert "orphan" in topic_drifts[0].warning.lower()
        assert "'old-topic'" in topic_drifts[0].warning  # Topic name
        assert "ha.welland.mithis.com" in topic_drifts[0].warning  # Broker

    def test_non_topic_drift_never_warns(self):
        """Non-Topic drifts should never have warnings."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="wrong",
            friendly_name="wrong",
            hostname="wrong",
            mqtt_topic="au-plug-10",  # Topic is correct
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
        )
        config = _make_tasmota_config()
        drifts = compute_drift(host, _MQTT, config)
        for d in drifts:
            assert d.warning == "", f"Unexpected warning on {d.field}"


# ---------------------------------------------------------------------------
# Syslog drift
# ---------------------------------------------------------------------------

class TestSyslogDrift:
    def test_unconfigured_device_drifts(self):
        """Factory-default device (SysLog 0, empty LogHost) drifts on
        SysLog + LogHost but not LogPort (514 == 514)."""
        host = _make_host()
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10", friendly_name="au-plug-10",
            hostname="au-plug-10", mqtt_topic="au-plug-10",
            mqtt_host=_MQTT.host, mqtt_port=1883,
            mqtt_user=username(PREFIX, host),
            syslog_level=0, log_host="", log_port=514,
        )
        target = SyslogTarget(ip="10.1.90.1", port=514, level=2)
        drifts = compute_drift(host, _MQTT, _make_tasmota_config(), syslog=target)
        fields = {d.field: d for d in drifts}
        assert fields["SysLog"].current == "0"
        assert fields["SysLog"].desired == "2"
        assert fields["LogHost"].desired == "10.1.90.1"
        assert "LogPort" not in fields

    def test_configured_device_has_no_syslog_drift(self):
        host = _make_host()
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10", friendly_name="au-plug-10",
            hostname="au-plug-10", mqtt_topic="au-plug-10",
            mqtt_host=_MQTT.host, mqtt_port=1883,
            mqtt_user=username(PREFIX, host),
            syslog_level=2, log_host="10.1.90.1", log_port=514,
        )
        target = SyslogTarget(ip="10.1.90.1", port=514, level=2)
        drifts = compute_drift(host, _MQTT, _make_tasmota_config(), syslog=target)
        assert not any(d.field in ("SysLog", "LogHost", "LogPort") for d in drifts)


# ---------------------------------------------------------------------------
# _send_tasmota_command
# ---------------------------------------------------------------------------

class TestSendTasmotaCommand:
    @patch("gdoc2netcfg.supplements.tasmota_configure.urllib.request.urlopen")
    def test_success(self, mock_urlopen):
        import json
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({"DeviceName": "plug"}).encode()
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        from gdoc2netcfg.supplements.tasmota_configure import _send_tasmota_command

        result = _send_tasmota_command("10.1.90.10", "DeviceName plug")
        assert result == {"DeviceName": "plug"}

    @patch("gdoc2netcfg.supplements.tasmota_configure.urllib.request.urlopen")
    def test_timeout_returns_none(self, mock_urlopen):
        mock_urlopen.side_effect = OSError("timeout")

        from gdoc2netcfg.supplements.tasmota_configure import _send_tasmota_command

        result = _send_tasmota_command("10.1.90.10", "DeviceName plug")
        assert result is None

    @patch("gdoc2netcfg.supplements.tasmota_configure.urllib.request.urlopen")
    def test_broken_http_answer_returns_none(self, mock_urlopen):
        mock_urlopen.side_effect = http.client.BadStatusLine("SSH-2.0-dropbear")

        from gdoc2netcfg.supplements.tasmota_configure import _send_tasmota_command

        assert _send_tasmota_command("10.1.90.10", "DeviceName plug") is None

    @patch("gdoc2netcfg.supplements.tasmota_configure.urllib.request.urlopen")
    def test_answer_cut_short_returns_none(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.read.side_effect = http.client.IncompleteRead(b'{"Dev')
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        from gdoc2netcfg.supplements.tasmota_configure import _send_tasmota_command

        assert _send_tasmota_command("10.1.90.10", "DeviceName plug") is None

    @patch("gdoc2netcfg.supplements.tasmota_configure.urllib.request.urlopen")
    def test_invalid_json_returns_none(self, mock_urlopen, capsys):
        mock_resp = MagicMock()
        mock_resp.read.return_value = b"not json"
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        from gdoc2netcfg.supplements.tasmota_configure import _send_tasmota_command

        result = _send_tasmota_command("10.1.90.10", "DeviceName plug")
        assert result is None
        captured = capsys.readouterr()
        assert "Warning" in captured.err


# ---------------------------------------------------------------------------
# configure_tasmota_device
# ---------------------------------------------------------------------------

class TestConfigureTasmotaDevice:
    def test_no_tasmota_data(self):
        host = _make_host()
        config = _make_tasmota_config()
        result = configure_tasmota_device(host, _MQTT, config)
        assert result is False

    def test_no_ip_in_tasmota_data(self):
        host = _make_host()
        host.tasmota_data = _make_tasmota_data(ip="")
        config = _make_tasmota_config()
        result = configure_tasmota_device(host, _MQTT, config)
        assert result is False

    def test_no_drift_returns_true(self):
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user=username(PREFIX, host),  # derived, so no MqttUser drift
        )
        config = _make_tasmota_config()
        result = configure_tasmota_device(host, _MQTT, config)
        assert result is True

    def test_dry_run_does_not_send(self):
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(device_name="wrong")
        config = _make_tasmota_config()

        with patch("gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command") as mock_send:
            result = configure_tasmota_device(host, _MQTT, config, dry_run=True)
            assert result is True
            mock_send.assert_not_called()

    @patch("gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command")
    def test_apply_sends_only_drifted_fields_when_mqtt_connected(self, mock_send):
        """When MQTT is connected (MqttCount > 0), only drifted fields are pushed."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="wrong-name",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user=username(PREFIX, host),  # derived, so no MqttUser drift
            mqtt_count=3,
        )
        config = _make_tasmota_config()
        mock_send.return_value = {"DeviceName": "au-plug-10"}

        result = configure_tasmota_device(host, _MQTT, config)
        assert result is True

        # Should send only DeviceName (the drifted field)
        sent_fields = [call.args[1].split(" ")[0] for call in mock_send.call_args_list]
        assert "DeviceName" in sent_fields
        # Credentials should NOT be pushed — MQTT is connected, password is fine
        assert "MqttPassword" not in sent_fields
        assert "MqttUser" not in sent_fields
        # Should NOT send other unchanged fields
        assert "Hostname" not in sent_fields
        assert "MqttHost" not in sent_fields

    @patch("gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command")
    def test_apply_sends_mqtt_password_with_mqtt_user_drift(self, mock_send):
        """A MqttUser change (migration) on a connected device pushes BOTH
        MqttUser and MqttPassword — the new user must get its new password, or
        the device would authenticate with the old password and drop off the
        broker. (MqttPassword can't be read back, so it's never a detected drift
        and must ride along with any MqttUser change.)"""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user="wrong-user",
            mqtt_count=3,  # connected
        )
        config = _make_tasmota_config()
        mock_send.return_value = {}

        result = configure_tasmota_device(host, _MQTT, config)
        assert result is True

        sent_fields = [call.args[1].split(" ")[0] for call in mock_send.call_args_list]
        assert "MqttUser" in sent_fields
        assert "MqttPassword" in sent_fields

    @patch("gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command")
    def test_apply_failure(self, mock_send):
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(device_name="wrong")
        config = _make_tasmota_config()
        mock_send.return_value = None  # All commands fail

        result = configure_tasmota_device(host, _MQTT, config)
        assert result is False

    @patch("gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command")
    def test_topic_rename_on_ha_device_skipped_without_force(self, mock_send):
        """Topic change on HA-connected device should NOT be pushed without --force."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="old-topic",
            mqtt_host="ha.welland.mithis.com",  # Connected to broker
            mqtt_port=1883,
        )
        config = _make_tasmota_config()
        mock_send.return_value = {"Topic": "au-plug-10"}

        result = configure_tasmota_device(host, _MQTT, config)
        assert result is True

        # Topic should NOT have been sent
        sent_fields = [call.args[1].split(" ")[0] for call in mock_send.call_args_list]
        assert "Topic" not in sent_fields

    @patch("gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command")
    def test_topic_rename_on_ha_device_applied_with_force(self, mock_send):
        """Topic change on HA-connected device SHOULD be pushed with --force."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="old-topic",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
        )
        config = _make_tasmota_config()
        mock_send.return_value = {"Topic": "au-plug-10"}

        result = configure_tasmota_device(host, _MQTT, config, force=True)
        assert result is True

        sent_fields = [call.args[1].split(" ")[0] for call in mock_send.call_args_list]
        assert "Topic" in sent_fields

    @patch("gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command")
    def test_topic_initial_setup_applied_without_force(self, mock_send):
        """Topic change when mqtt_host is empty = initial setup, no --force needed."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="tasmota_AABBCC",  # Default topic
            mqtt_host="",  # Not connected
            mqtt_port=1883,
        )
        config = _make_tasmota_config()
        mock_send.return_value = {"Topic": "au-plug-10"}

        result = configure_tasmota_device(host, _MQTT, config)
        assert result is True

        sent_fields = [call.args[1].split(" ")[0] for call in mock_send.call_args_list]
        assert "Topic" in sent_fields


# ---------------------------------------------------------------------------
# MqttCount diagnostic in configure
# ---------------------------------------------------------------------------

class TestConfigureMqttCountDiagnostic:
    """Tests for MqttCount == 0 diagnostic handling in configure."""

    def test_mqtt_disconnected_no_drift_pushes_credentials(self):
        """MqttCount=0 with no config drift should still push MqttUser + MqttPassword."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user=username(PREFIX, host),  # derived, so no MqttUser drift
            mqtt_count=0,
        )
        config = _make_tasmota_config()

        with patch("gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command") as mock_send:
            mock_send.return_value = {}
            result = configure_tasmota_device(host, _MQTT, config)
            assert result is True

            sent_fields = [call.args[1].split(" ")[0] for call in mock_send.call_args_list]
            assert "MqttUser" in sent_fields
            assert "MqttPassword" in sent_fields

    def test_mqtt_disconnected_no_drift_dry_run_shows_warning(self, capsys):
        """MqttCount=0 in dry-run should show warning but return True (no commands sent)."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user=username(PREFIX, host),  # derived, so no MqttUser drift
            mqtt_count=0,
        )
        config = _make_tasmota_config()
        result = configure_tasmota_device(host, _MQTT, config, dry_run=True, verbose=True)
        assert result is True
        captured = capsys.readouterr()
        assert "MqttCount=0" in captured.err

    def test_mqtt_disconnected_with_drift_pushes_credentials(self):
        """MqttCount=0 with other drifts should push credentials along with fixes."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="wrong-name",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_count=0,
        )
        config = _make_tasmota_config()

        with patch("gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command") as mock_send:
            mock_send.return_value = {}
            result = configure_tasmota_device(host, _MQTT, config)
            assert result is True

            sent_fields = [call.args[1].split(" ")[0] for call in mock_send.call_args_list]
            assert "DeviceName" in sent_fields
            assert "MqttUser" in sent_fields
            assert "MqttPassword" in sent_fields

    def test_mqtt_connected_no_drift_does_not_push(self):
        """MqttCount > 0 with no drift should not push anything."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user=username(PREFIX, host),  # derived, so no MqttUser drift
            mqtt_count=5,
        )
        config = _make_tasmota_config()
        result = configure_tasmota_device(host, _MQTT, config)
        assert result is True

    @patch("gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command")
    def test_mqtt_disconnected_warned_drift_pushes_only_credentials(self, mock_send):
        """MqttCount=0 + warned Topic drift (no --force): push credentials, skip Topic."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="old-topic",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user=username(PREFIX, host),  # derived, so no MqttUser drift
            mqtt_count=0,
        )
        config = _make_tasmota_config()
        mock_send.return_value = {}

        result = configure_tasmota_device(host, _MQTT, config)
        assert result is True

        sent_fields = [call.args[1].split(" ")[0] for call in mock_send.call_args_list]
        # Credentials pushed because MqttCount=0
        assert "MqttUser" in sent_fields
        assert "MqttPassword" in sent_fields
        # Topic NOT pushed — it's a warned drift and --force was not given
        assert "Topic" not in sent_fields

    def test_mqtt_disconnected_verbose_shows_warning(self, capsys):
        """MqttCount=0 should produce a visible warning in verbose output."""
        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10",
            friendly_name="au-plug-10",
            hostname="au-plug-10",
            mqtt_topic="au-plug-10",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user=username(PREFIX, host),  # derived, so no MqttUser drift
            mqtt_count=0,
        )
        config = _make_tasmota_config()
        configure_tasmota_device(host, _MQTT, config, dry_run=True, verbose=True)
        captured = capsys.readouterr()
        assert "MqttCount=0" in captured.err
        assert "never connected" in captured.err.lower()


# ---------------------------------------------------------------------------
# configure_all_tasmota_devices
# ---------------------------------------------------------------------------

class TestConfigureAllTasmotaDevices:
    def test_counts(self):
        h1 = _make_host(hostname="plug-1", ip="10.1.90.1", mac="aa:bb:cc:dd:ee:01")
        h1.tasmota_data = _make_tasmota_data(
            device_name="plug-1",
            friendly_name="plug-1",
            hostname="plug-1",
            mqtt_topic="plug-1",
            mqtt_host="ha.welland.mithis.com",
            mqtt_port=1883,
            mqtt_user=username(PREFIX, h1),  # derived, so no MqttUser drift
            ip="10.1.90.1",
        )
        h2 = _make_host(hostname="plug-2", ip="10.1.90.2", mac="aa:bb:cc:dd:ee:02")
        # h2 has no tasmota_data -> will fail
        config = _make_tasmota_config()

        success, fail = configure_all_tasmota_devices(
            [h1, h2], _MQTT, config, _make_site(), [h1, h2])
        assert success == 1
        assert fail == 1


# ---------------------------------------------------------------------------
# syslog push
# ---------------------------------------------------------------------------

class TestConfigureSyslogPush:
    def _drifted_host(self):
        """Device correct except for factory-default syslog settings."""
        host = _make_host()
        host.tasmota_data = _make_tasmota_data(
            device_name="au-plug-10", friendly_name="au-plug-10",
            hostname="au-plug-10", mqtt_topic="au-plug-10",
            mqtt_host=_MQTT.host, mqtt_port=1883,
            mqtt_user=username(PREFIX, host), mqtt_count=1,
            syslog_level=0, log_host="", log_port=514,
        )
        return host

    def test_pushes_syslog_commands(self):
        host = self._drifted_host()
        target = SyslogTarget(ip="10.1.90.1", port=514, level=2)
        with patch(
            "gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command",
            return_value={},
        ) as send:
            ok = configure_tasmota_device(
                host, _MQTT, _make_tasmota_config(), syslog=target)
        assert ok
        commands = [c.args[1] for c in send.call_args_list]
        assert "SysLog 2" in commands
        assert "LogHost 10.1.90.1" in commands
        assert "LogPort 514" not in commands  # 514 == 514, no drift

    def test_all_resolves_per_device(self):
        host = self._drifted_host()
        config = _make_tasmota_config(syslog_host="ten64")
        sink = _make_sink()
        with patch(
            "gdoc2netcfg.supplements.tasmota_configure._send_tasmota_command",
            return_value={},
        ) as send:
            success, fail = configure_all_tasmota_devices(
                [host], _MQTT, config, _make_site(), [host, sink])
        assert (success, fail) == (1, 0)
        commands = [c.args[1] for c in send.call_args_list]
        assert "LogHost 10.1.90.1" in commands

    def test_all_resolution_failure_raises(self):
        """A bogus sheet value or missing sink aborts loudly."""
        host = self._drifted_host()
        config = _make_tasmota_config(syslog_host="no-such-host")
        with pytest.raises(ValueError, match="no-such-host"):
            configure_all_tasmota_devices(
                [host], _MQTT, config, _make_site(), [host])


# ---------------------------------------------------------------------------
# _slug_for_host
# ---------------------------------------------------------------------------

class TestSlugForHost:
    def test_basic(self):
        host = _make_host(hostname="au-plug-10")
        assert _slug_for_host(host) == "au_plug_10"

    def test_dashes_to_underscores(self):
        host = _make_host(hostname="au-plug-big-server")
        assert _slug_for_host(host) == "au_plug_big_server"

    def test_dots_to_underscores(self):
        host = _make_host(hostname="ir-ac-remote.iot")
        host.machine_name = "ir-ac-remote"
        assert _slug_for_host(host) == "ir_ac_remote"


# ---------------------------------------------------------------------------
# check_ha_status (mocked)
# ---------------------------------------------------------------------------

class TestCheckHAStatus:
    @patch("gdoc2netcfg.supplements.tasmota_ha._fetch_all_states")
    def test_found_switch_entity(self, mock_fetch):
        mock_fetch.return_value = [
            {"entity_id": "switch.au_plug_10", "state": "on",
             "last_changed": "2025-01-15T14:30:00Z", "attributes": {}},
            {"entity_id": "sensor.au_plug_10_energy_power", "state": "42",
             "last_changed": "2025-01-15T14:30:00Z", "attributes": {}},
        ]

        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(mqtt_topic="au-plug-10")
        ha_config = HomeAssistantConfig(url="http://ha:8123", token="test")

        results = check_ha_status([host], ha_config)
        assert "au-plug-10" in results
        assert results["au-plug-10"]["exists"] is True
        assert results["au-plug-10"]["state"] == "on"
        assert results["au-plug-10"]["entity_count"] == 2

    @patch("gdoc2netcfg.supplements.tasmota_ha._fetch_all_states")
    def test_found_sensor_only(self, mock_fetch):
        """Relay-less devices (IR blasters) with only sensors are found."""
        mock_fetch.return_value = [
            {"entity_id": "sensor.ir_ac_remote_ssid", "state": "my-wifi",
             "last_changed": "2025-01-15T14:30:00Z", "attributes": {}},
            {"entity_id": "sensor.ir_ac_remote_rssi", "state": "80",
             "last_changed": "2025-01-15T14:30:00Z", "attributes": {}},
        ]

        host = _make_host(hostname="ir-ac-remote.iot")
        host.machine_name = "ir-ac-remote"
        host.tasmota_data = _make_tasmota_data(mqtt_topic="ir-ac-remote")
        ha_config = HomeAssistantConfig(url="http://ha:8123", token="test")

        results = check_ha_status([host], ha_config)
        assert results["ir-ac-remote.iot"]["exists"] is True
        assert results["ir-ac-remote.iot"]["state"] == "2 sensors"

    @patch("gdoc2netcfg.supplements.tasmota_ha._fetch_all_states")
    def test_missing_entity(self, mock_fetch):
        mock_fetch.return_value = []

        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(mqtt_topic="au-plug-10")
        ha_config = HomeAssistantConfig(url="http://ha:8123", token="test")

        results = check_ha_status([host], ha_config)
        assert results["au-plug-10"]["exists"] is False

    @patch("gdoc2netcfg.supplements.tasmota_ha._fetch_all_states")
    def test_missing_entity_mqtt_disconnected_hint(self, mock_fetch, capsys):
        """NOT FOUND with MqttCount=0 should include MQTT hint in verbose output."""
        mock_fetch.return_value = []

        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(mqtt_topic="au-plug-10", mqtt_count=0)
        ha_config = HomeAssistantConfig(url="http://ha:8123", token="test")

        check_ha_status([host], ha_config, verbose=True)
        captured = capsys.readouterr()
        assert "NOT FOUND" in captured.err
        assert "MqttCount=0" in captured.err

    @patch("gdoc2netcfg.supplements.tasmota_ha._fetch_all_states")
    def test_missing_entity_mqtt_connected_no_hint(self, mock_fetch, capsys):
        """NOT FOUND with MqttCount > 0 should not include MQTT hint."""
        mock_fetch.return_value = []

        host = _make_host(hostname="au-plug-10")
        host.tasmota_data = _make_tasmota_data(mqtt_topic="au-plug-10", mqtt_count=3)
        ha_config = HomeAssistantConfig(url="http://ha:8123", token="test")

        check_ha_status([host], ha_config, verbose=True)
        captured = capsys.readouterr()
        assert "NOT FOUND" in captured.err
        assert "MqttCount" not in captured.err

    @patch("gdoc2netcfg.supplements.tasmota_ha._fetch_all_states")
    def test_skips_hosts_without_tasmota_data(self, mock_fetch):
        host = _make_host(hostname="au-plug-10")
        # No tasmota_data
        ha_config = HomeAssistantConfig(url="http://ha:8123", token="test")

        results = check_ha_status([host], ha_config)
        assert results == {}
        mock_fetch.assert_not_called()

    @patch("gdoc2netcfg.supplements.tasmota_ha._fetch_all_states")
    def test_multiple_hosts(self, mock_fetch):
        """Verify all hosts are matched from a single bulk fetch."""
        mock_fetch.return_value = [
            {"entity_id": f"switch.plug_{i}", "state": "on",
             "last_changed": "", "attributes": {}}
            for i in range(5)
        ]

        hosts = []
        for i in range(5):
            h = _make_host(
                hostname=f"plug-{i}",
                ip=f"10.1.90.{i+1}",
                mac=f"aa:bb:cc:dd:ee:{i:02x}",
            )
            h.tasmota_data = _make_tasmota_data(mqtt_topic=f"plug-{i}")
            hosts.append(h)

        ha_config = HomeAssistantConfig(url="http://ha:8123", token="test")
        results = check_ha_status(hosts, ha_config)
        assert len(results) == 5
        assert all(r["exists"] for r in results.values())
        mock_fetch.assert_called_once()


# ---------------------------------------------------------------------------
# _fetch_all_states (mocked HTTP)
# ---------------------------------------------------------------------------

class TestFetchAllStates:
    @patch("gdoc2netcfg.supplements.tasmota_ha.urllib.request.urlopen")
    def test_fetches_and_parses(self, mock_urlopen):
        import json
        body = json.dumps([
            {"entity_id": "switch.au_plug_10", "state": "on"},
        ]).encode()
        mock_resp = MagicMock()
        mock_resp.read.return_value = body
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        from gdoc2netcfg.supplements.tasmota_ha import _fetch_all_states

        ha_config = HomeAssistantConfig(url="http://ha:8123", token="test-token")
        result = _fetch_all_states(ha_config)

        assert len(result) == 1
        assert result[0]["entity_id"] == "switch.au_plug_10"

        # Verify auth header was set
        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        assert req.get_header("Authorization") == "Bearer test-token"

    @patch("gdoc2netcfg.supplements.tasmota_ha.urllib.request.urlopen")
    def test_url_trailing_slash_stripped(self, mock_urlopen):
        import json
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps([]).encode()
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        from gdoc2netcfg.supplements.tasmota_ha import _fetch_all_states

        ha_config = HomeAssistantConfig(url="http://ha:8123/", token="t")
        _fetch_all_states(ha_config)

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        assert "//" not in req.full_url.replace("http://", "")


def _parsed(mac="24:ec:4a:b0:a9:b0", ip="10.1.90.63", name="dev", **kw):
    """A parsed Tasmota dict matching _parse_tasmota_status output."""
    d = {
        "device_name": name, "friendly_name": name,
        "hostname": f"tasmota-{name}", "firmware_version": "13.1.0",
        "mqtt_host": "ha", "mqtt_port": 1883, "mqtt_topic": name,
        "mqtt_client": "DVES_X", "mqtt_user": "DVES_USER", "mac": mac,
        "ip": ip, "wifi_ssid": "iot", "wifi_rssi": 80, "wifi_signal": -55,
        "uptime": "1T00:00:00", "module": 1, "mqtt_count": 1,
    }
    d.update(kw)
    return d


def _raw(mac, ip, name="dev"):
    """A minimal raw Status 0 response (what _fetch_tasmota_status returns)."""
    return {
        "Status": {"DeviceName": name, "FriendlyName": [name],
                   "Topic": name, "Module": 1},
        "StatusNET": {"Hostname": f"tasmota-{name}", "Mac": mac,
                      "IPAddress": ip},
        "StatusMQT": {"MqttHost": "ha", "MqttPort": 1883,
                      "MqttClient": "DVES_X", "MqttUser": "DVES_USER"},
        "StatusFWR": {"Version": "13.1.0"},
        "StatusSTS": {"Uptime": "1T00:00:00", "MqttCount": 1,
                      "Wifi": {"SSId": "iot", "RSSI": 80, "Signal": -55}},
    }


def _iot_site(prefix="10.1.90."):
    site = MagicMock()
    site.ip_prefix_for_vlan.return_value = prefix
    return site


@patch("gdoc2netcfg.supplements.tasmota._scan_subnet")
@patch("gdoc2netcfg.supplements.tasmota._fetch_tasmota_status")
class TestScanTasmotaMacIdentity:
    def test_match_by_mac_despite_ip_change(self, mock_fetch, mock_sweep):
        from gdoc2netcfg.supplements.tasmota import scan_tasmota
        host = _make_host("au-plug-13", ip="10.1.90.63",
                          mac="24:ec:4a:b0:a9:b0")
        mock_fetch.return_value = None  # not at its sheet IP
        mock_sweep.return_value = {
            "10.1.90.99": _parsed(mac="24:EC:4A:B0:A9:B0", ip="10.1.90.99",
                                  name="au-plug-13"),
        }
        result = scan_tasmota([host], None, _iot_site())
        assert "au-plug-13" in result.data
        assert result.data["au-plug-13"]["ip"] == "10.1.90.99"
        assert any(d.kind == "ip_mismatch" for d in result.discrepancies)

    def test_match_ignores_self_reported_name(self, mock_fetch, mock_sweep):
        from gdoc2netcfg.supplements.tasmota import scan_tasmota
        host = _make_host("au-plug-13", ip="10.1.90.63",
                          mac="24:ec:4a:b0:a9:b0")
        mock_fetch.return_value = None
        mock_sweep.return_value = {
            "10.1.90.63": _parsed(mac="24:EC:4A:B0:A9:B0", ip="10.1.90.63",
                                  name="bogus-self-name"),
        }
        result = scan_tasmota([host], None, _iot_site())
        assert "au-plug-13" in result.data
        assert "_unknown/24:ec:4a:b0:a9:b0" not in result.data
        assert not result.discrepancies  # at sheet IP, MAC matches

    def test_unknown_device_keyed_by_mac(self, mock_fetch, mock_sweep):
        from gdoc2netcfg.supplements.tasmota import scan_tasmota
        host = _make_host("au-plug-13", ip="10.1.90.63",
                          mac="24:ec:4a:b0:a9:b0")
        mock_fetch.return_value = None
        mock_sweep.return_value = {
            "10.1.90.149": _parsed(mac="7C:2C:67:D7:D3:CC", ip="10.1.90.149",
                                   name="au-plug-10"),
        }
        result = scan_tasmota([host], None, _iot_site())
        assert "_unknown/7c:2c:67:d7:d3:cc" in result.data
        assert any(d.kind == "unknown_device" for d in result.discrepancies)

    def test_carry_forward_offline_in_sheet_host(self, mock_fetch, mock_sweep):
        from gdoc2netcfg.supplements.tasmota import scan_tasmota
        host = _make_host("au-plug-13", ip="10.1.90.63",
                          mac="24:ec:4a:b0:a9:b0")
        mock_fetch.return_value = None
        mock_sweep.return_value = {}
        baseline = {"au-plug-13": _parsed(name="au-plug-13")}
        result = scan_tasmota([host], baseline, _iot_site())
        assert result.data == {"au-plug-13": baseline["au-plug-13"]}

    def test_removed_from_sheet_host_dropped(self, mock_fetch, mock_sweep):
        from gdoc2netcfg.supplements.tasmota import scan_tasmota
        host = _make_host("au-plug-13", ip="10.1.90.63",
                          mac="24:ec:4a:b0:a9:b0")
        mock_fetch.return_value = None
        mock_sweep.return_value = {}
        baseline = {
            "au-plug-13": _parsed(name="au-plug-13"),
            "old-plug": _parsed(name="old-plug"),
        }
        result = scan_tasmota([host], baseline, _iot_site())
        assert "old-plug" not in result.data
        assert "au-plug-13" in result.data

    def test_duplicate_sheet_mac(self, mock_fetch, mock_sweep):
        from gdoc2netcfg.supplements.tasmota import scan_tasmota
        h1 = _make_host("plug-a", ip="10.1.90.10", mac="aa:bb:cc:dd:ee:01")
        h2 = _make_host("plug-b", ip="10.1.90.11", mac="aa:bb:cc:dd:ee:01")
        mock_fetch.return_value = None
        mock_sweep.return_value = {}
        result = scan_tasmota([h1, h2], None, _iot_site())
        assert any(d.kind == "duplicate_sheet_mac" for d in result.discrepancies)

    def test_duplicate_network_mac(self, mock_fetch, mock_sweep):
        from gdoc2netcfg.supplements.tasmota import scan_tasmota
        host = _make_host("plug-a", ip="10.1.90.10", mac="aa:bb:cc:dd:ee:01")
        mock_fetch.return_value = None
        mock_sweep.return_value = {
            "10.1.90.10": _parsed(mac="AA:BB:CC:DD:EE:01", ip="10.1.90.10"),
            "10.1.90.20": _parsed(mac="AA:BB:CC:DD:EE:01", ip="10.1.90.20"),
        }
        result = scan_tasmota([host], None, _iot_site())
        assert any(d.kind == "duplicate_network_mac"
                   for d in result.discrepancies)
        assert "plug-a" not in result.data  # ambiguous, not auto-keyed

    def test_unparseable_mac_is_unidentifiable(self, mock_fetch, mock_sweep):
        from gdoc2netcfg.supplements.tasmota import scan_tasmota
        host = _make_host("plug-a", ip="10.1.90.10", mac="aa:bb:cc:dd:ee:01")
        mock_fetch.return_value = None
        mock_sweep.return_value = {"10.1.90.55": _parsed(mac="", ip="10.1.90.55")}
        result = scan_tasmota([host], None, _iot_site())
        assert any(d.kind == "unidentifiable" for d in result.discrepancies)
        assert result.data == {}  # not stored under a fabricated key

    def test_known_ip_probe_path(self, mock_fetch, mock_sweep):
        from gdoc2netcfg.supplements.tasmota import scan_tasmota
        host = _make_host("plug-a", ip="10.1.90.10", mac="aa:bb:cc:dd:ee:01")
        mock_fetch.return_value = _raw("AA:BB:CC:DD:EE:01", "10.1.90.10",
                                       "plug-a")
        mock_sweep.return_value = {}
        result = scan_tasmota([host], None, _iot_site())
        assert "plug-a" in result.data
        assert not result.discrepancies

    def test_dedupe_probe_and_sweep(self, mock_fetch, mock_sweep):
        from gdoc2netcfg.supplements.tasmota import scan_tasmota
        host = _make_host("plug-a", ip="10.1.90.10", mac="aa:bb:cc:dd:ee:01")
        mock_fetch.return_value = _raw("AA:BB:CC:DD:EE:01", "10.1.90.10",
                                       "plug-a")
        mock_sweep.return_value = {
            "10.1.90.10": _parsed(mac="AA:BB:CC:DD:EE:01", ip="10.1.90.10"),
        }
        result = scan_tasmota([host], None, _iot_site())
        assert "plug-a" in result.data
        assert not any(d.kind == "duplicate_network_mac"
                       for d in result.discrepancies)


class TestTasmotaCliHelpers:
    def test_report_discrepancies_returns_one_and_prints(self, capsys):
        from gdoc2netcfg.cli.main import _report_tasmota_discrepancies
        from gdoc2netcfg.supplements.tasmota import TasmotaDiscrepancy
        d = TasmotaDiscrepancy("unknown_device", "aa:bb:cc:dd:ee:ff",
                               "10.1.90.9", "", "not in this site's sheet")
        rc = _report_tasmota_discrepancies([d])
        assert rc == 1
        err = capsys.readouterr().err
        assert "ERROR" in err
        assert "unknown_device" in err

    def test_report_no_discrepancies_returns_zero(self, capsys):
        from gdoc2netcfg.cli.main import _report_tasmota_discrepancies
        assert _report_tasmota_discrepancies([]) == 0

    def test_save_tasmota_to_db_tombstones_vanished(self, tmp_path):
        from gdoc2netcfg.cli.main import _save_tasmota_to_db
        from gdoc2netcfg.storage.discovery_db import DiscoveryDB
        config = MagicMock()
        config.cache.discovery_db_path = tmp_path / "discovery.db"

        _save_tasmota_to_db(config, {
            "plug1": _parsed(name="plug1"), "plug2": _parsed(name="plug2"),
        })
        _save_tasmota_to_db(config, {"plug1": _parsed(name="plug1")})

        with DiscoveryDB(config.cache.discovery_db_path) as db:
            assert set(db.load_latest_tasmota()) == {"plug1"}


class TestCmdTasmotaScan:
    # Smoke tests that actually execute cmd_tasmota_scan's body, so a broken
    # import or mis-wired return value can't pass unnoticed (Task 4's rewrite
    # broke this command and nothing caught it). Patch targets follow Python's
    # import semantics: function-level `from X import name` resolves from the
    # SOURCE module at call time, so scan_tasmota is patched at its source.
    @patch("gdoc2netcfg.cli.main._save_tasmota_to_db")
    @patch("gdoc2netcfg.supplements.tasmota.scan_tasmota")
    @patch("gdoc2netcfg.cli.main._load_latest_from_db", return_value=None)
    @patch("gdoc2netcfg.cli.main._fresh_scan_age", return_value=None)
    @patch("gdoc2netcfg.derivations.host_builder.build_hosts", return_value=[])
    @patch("gdoc2netcfg.cli.main._enrich_site_from_sheets")
    @patch("gdoc2netcfg.cli.main._load_cached_csvs", return_value=[])
    @patch("gdoc2netcfg.cli.main._load_config")
    def test_scan_exit_nonzero_on_discrepancies(
        self, m_cfg, m_fetch, m_enrich_site, m_build, m_age, m_latest,
        m_scan, m_save,
    ):
        from gdoc2netcfg.cli.main import cmd_tasmota_scan
        from gdoc2netcfg.supplements.tasmota import (
            TasmotaDiscrepancy,
            TasmotaScanResult,
        )
        m_cfg.return_value.tasmota.web_secret = ""
        m_scan.return_value = TasmotaScanResult(
            data={"plug1": _parsed(name="plug1")},
            discrepancies=[
                TasmotaDiscrepancy("unknown_device", "m", "i", "", "d"),
            ],
        )
        rc = cmd_tasmota_scan(MagicMock(force=True))
        assert rc == 1
        m_save.assert_called_once()

    @patch("gdoc2netcfg.cli.main._save_tasmota_to_db")
    @patch("gdoc2netcfg.supplements.tasmota.scan_tasmota")
    @patch("gdoc2netcfg.cli.main._load_latest_from_db", return_value=None)
    @patch("gdoc2netcfg.cli.main._fresh_scan_age", return_value=None)
    @patch("gdoc2netcfg.derivations.host_builder.build_hosts", return_value=[])
    @patch("gdoc2netcfg.cli.main._enrich_site_from_sheets")
    @patch("gdoc2netcfg.cli.main._load_cached_csvs", return_value=[])
    @patch("gdoc2netcfg.cli.main._load_config")
    def test_scan_exit_zero_when_clean(
        self, m_cfg, m_fetch, m_enrich_site, m_build, m_age, m_latest,
        m_scan, m_save,
    ):
        from gdoc2netcfg.cli.main import cmd_tasmota_scan
        from gdoc2netcfg.supplements.tasmota import TasmotaScanResult
        m_cfg.return_value.tasmota.web_secret = ""
        m_scan.return_value = TasmotaScanResult(
            data={"plug1": _parsed(name="plug1")}, discrepancies=[],
        )
        rc = cmd_tasmota_scan(MagicMock(force=True))
        assert rc == 0
        m_save.assert_called_once()


class TestTasmotaDiscrepancy:
    def test_format_includes_kind_and_detail(self):
        from gdoc2netcfg.supplements.tasmota import TasmotaDiscrepancy
        d = TasmotaDiscrepancy(
            kind="unknown_device", mac="aa:bb:cc:dd:ee:ff",
            ip="10.1.90.9", hostname="", detail="not in this site's sheet",
        )
        text = d.format()
        assert "unknown_device" in text
        assert "not in this site's sheet" in text
        # falls back to mac when there's no hostname
        assert "aa:bb:cc:dd:ee:ff" in text

    def test_scan_result_holds_data_and_discrepancies(self):
        from gdoc2netcfg.supplements.tasmota import (
            TasmotaDiscrepancy,
            TasmotaScanResult,
        )
        r = TasmotaScanResult(data={"plug1": {}}, discrepancies=[])
        assert r.data == {"plug1": {}}
        assert r.discrepancies == []
        r2 = TasmotaScanResult(
            data={},
            discrepancies=[TasmotaDiscrepancy("ip_mismatch", "m", "i", "h", "d")],
        )
        assert r2.discrepancies[0].kind == "ip_mismatch"


class TestResolveSyslogTarget:
    def _device(self, ip="10.1.90.10", extra=None):
        host = _make_host(hostname="au-plug-10", extra=extra)
        host.tasmota_data = _make_tasmota_data(ip=ip)
        return host

    def test_disabled_returns_none(self):
        config = _make_tasmota_config()  # syslog_host defaults to ""
        host = self._device()
        assert resolve_syslog_target(
            host, [host, _make_sink()], _make_site(), config) is None

    def test_resolves_sink_ip_on_device_vlan(self):
        config = _make_tasmota_config(syslog_host="ten64")
        host = self._device(ip="10.1.90.10")
        target = resolve_syslog_target(
            host, [host, _make_sink()], _make_site(), config)
        assert target == SyslogTarget(ip="10.1.90.1", port=514, level=2)

    def test_sink_matched_by_machine_name_or_hostname(self):
        config = _make_tasmota_config(syslog_host="ten64")
        sink = _make_sink()
        sink.hostname = "ten64.int"  # hostname differs; machine_name matches
        host = self._device()
        target = resolve_syslog_target(host, [host, sink], _make_site(), config)
        assert target.ip == "10.1.90.1"

    def test_unknown_sink_raises(self):
        config = _make_tasmota_config(syslog_host="no-such-host")
        host = self._device()
        with pytest.raises(ValueError, match="no-such-host"):
            resolve_syslog_target(host, [host, _make_sink()], _make_site(), config)

    def test_device_ip_without_vlan_raises(self):
        config = _make_tasmota_config(syslog_host="ten64")
        host = self._device(ip="10.9.9.9")  # matches no VLAN
        with pytest.raises(ValueError, match="no known VLAN"):
            resolve_syslog_target(host, [host, _make_sink()], _make_site(), config)

    def test_sink_without_interface_on_vlan_raises(self):
        config = _make_tasmota_config(syslog_host="ten64")
        sink = _make_sink(interfaces=[
            NetworkInterface(
                name="int",
                mac=MACAddress.parse("aa:bb:cc:dd:ee:01"),
                ip_addresses=(IPv4Address("10.1.10.1"),),
                vlan_id=10,
            ),
        ])
        host = self._device(ip="10.1.90.10")
        with pytest.raises(ValueError, match="on VLAN 90"):
            resolve_syslog_target(host, [host, sink], _make_site(), config)

    def test_host_without_tasmota_ip_raises(self):
        config = _make_tasmota_config(syslog_host="ten64")
        host = _make_host(hostname="au-plug-10")  # no tasmota_data
        with pytest.raises(ValueError, match="no Tasmota IP"):
            resolve_syslog_target(host, [host, _make_sink()], _make_site(), config)

    def test_level_override_from_sheet_column(self):
        config = _make_tasmota_config(syslog_host="ten64")
        host = self._device(extra={"Syslog Level": "0"})
        target = resolve_syslog_target(
            host, [host, _make_sink()], _make_site(), config)
        assert target.level == 0

    def test_blank_override_uses_site_default(self):
        config = _make_tasmota_config(syslog_host="ten64", syslog_level=3)
        host = self._device(extra={"Syslog Level": "  "})
        target = resolve_syslog_target(
            host, [host, _make_sink()], _make_site(), config)
        assert target.level == 3

    def test_invalid_override_raises(self):
        config = _make_tasmota_config(syslog_host="ten64")
        host = self._device(extra={"Syslog Level": "9"})
        with pytest.raises(ValueError, match="Syslog Level"):
            resolve_syslog_target(host, [host, _make_sink()], _make_site(), config)

    def test_ipv6_only_interface_on_vlan_raises(self):
        config = _make_tasmota_config(syslog_host="ten64")
        sink = _make_sink(interfaces=[
            NetworkInterface(
                name="iot",
                mac=MACAddress.parse("aa:bb:cc:dd:ee:02"),
                ip_addresses=(IPv6Address("2404:e80:a137:190::1", "2404:e80:a137:"),),
                vlan_id=90,
            ),
        ])
        host = self._device(ip="10.1.90.10")
        with pytest.raises(ValueError, match="no interface with an IPv4"):
            resolve_syslog_target(host, [host, sink], _make_site(), config)

    def test_skips_ipv6_only_interface_for_ipv4_sibling(self):
        config = _make_tasmota_config(syslog_host="ten64")
        sink = _make_sink(interfaces=[
            NetworkInterface(
                name="iot6",
                mac=MACAddress.parse("aa:bb:cc:dd:ee:03"),
                ip_addresses=(IPv6Address("2404:e80:a137:190::1", "2404:e80:a137:"),),
                vlan_id=90,
            ),
            NetworkInterface(
                name="iot",
                mac=MACAddress.parse("aa:bb:cc:dd:ee:02"),
                ip_addresses=(IPv4Address("10.1.90.1"),),
                vlan_id=90,
            ),
        ])
        host = self._device(ip="10.1.90.10")
        target = resolve_syslog_target(host, [host, sink], _make_site(), config)
        assert target.ip == "10.1.90.1"
