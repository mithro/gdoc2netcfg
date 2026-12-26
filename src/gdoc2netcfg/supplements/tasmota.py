"""Supplement: Tasmota IoT device discovery and status collection.

Discovers Tasmota-based WiFi smart plugs on the IoT VLAN by querying
their HTTP API (Status 0). Two-phase scanning: first probe known IoT
hosts by IP, then sweep the full IoT subnet to find unregistered devices.
Results are cached in tasmota.json.

This is a read-only supplement — configuration push lives in
tasmota_configure.py.
"""

from __future__ import annotations

import http.client
import json
import sys
import urllib.error
import urllib.request
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import TYPE_CHECKING

from gdoc2netcfg.derivations.console_adapters import is_console_adapter
from gdoc2netcfg.derivations.mqtt_credentials import web_password
from gdoc2netcfg.models.addressing import MACAddress
from gdoc2netcfg.models.host import TasmotaData
from gdoc2netcfg.supplements.tasmota_http import (
    AUTH_REQUIRED,
    UNREACHABLE,
    AdapterSession,
    TasmotaAdapterError,
    _is_legacy_auth_warning,
    tasmota_request,
)
from gdoc2netcfg.utils.controls import parse_controls_cell

if TYPE_CHECKING:
    from gdoc2netcfg.models.host import Host
    from gdoc2netcfg.models.network import Site

_UNKNOWN_PREFIX = "_unknown/"


@dataclass(frozen=True)
class TasmotaDiscrepancy:
    """A mismatch between the network and the golden spreadsheet.

    kind is one of: "unknown_device", "ip_mismatch", "duplicate_sheet_mac",
    "duplicate_network_mac", "unidentifiable", "adapter_unreadable" (a
    console adapter answered but could not be read: it wants a web password
    that is not configured or does not match, or it answered with an HTTP
    error or with something that is not a Status 0 reply),
    "password_protected" (a Tasmota device that is no console adapter at
    its sheet address answered 401: it has a web password, so it cannot be
    read or even identified, and the scan offers it none). A console
    adapter with firmware 0.1.1 that is NOT at its sheet address is not
    among these: the sweep sends no Referer, and that firmware leaves such
    a request unanswered, 401 included, so the sweep does not see it.
    """

    kind: str
    mac: str
    ip: str
    hostname: str  # sheet hostname when known, else ""
    detail: str

    def format(self) -> str:
        loc = self.hostname or self.mac or self.ip or "?"
        return f"[{self.kind}] {loc}: {self.detail}"


@dataclass(frozen=True)
class TasmotaScanResult:
    """Outcome of a Tasmota scan: per-device data plus discrepancies."""

    data: dict[str, dict]
    discrepancies: list[TasmotaDiscrepancy]


def _unknown_key(mac: str) -> str:
    """Storage key for a device not in the sheet, by its normalized MAC."""
    return f"{_UNKNOWN_PREFIX}{mac}"


class TasmotaPasswordRequired(Exception):
    """A Tasmota device answered the plain Status 0 probe with its 401."""


def _is_tasmota_401(exc: urllib.error.HTTPError) -> bool:
    """Whether an HTTP error is Tasmota asking for its web password.

    Tasmota's 401 carries ``{"WARNING":"Need user=<username>&password=
    <password>"}``. Any other 401 (a camera, a printer) is not a device
    this scan is about. The text is that of the English firmware build; a
    build in another language words it differently and is not recognised.
    """
    if exc.code != 401:
        return False
    try:
        data = json.loads(exc.read())
    except (OSError, ValueError, AttributeError):
        return False
    return isinstance(data, dict) and _is_legacy_auth_warning(data)


def _fetch_tasmota_status(ip: str, timeout: float = 3.0) -> dict | None:
    """Fetch Status 0 from a Tasmota device via HTTP.

    Args:
        ip: IPv4 address of the device.
        timeout: HTTP request timeout in seconds.

    Returns:
        Parsed JSON dict from Status 0 response, or None on failure.

    Raises:
        TasmotaPasswordRequired: a Tasmota device is there but wants a
            web password. No password is ever sent from here.
    """
    url = f"http://{ip}/cm?cmnd=Status%200"
    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
    except urllib.error.HTTPError as exc:
        if _is_tasmota_401(exc):
            raise TasmotaPasswordRequired(ip) from None
        return None
    except (
        urllib.error.URLError, OSError, TimeoutError,
        http.client.HTTPException,
    ):
        # http.client's own errors (an answer cut short is IncompleteRead,
        # one that is not HTTP is BadStatusLine) are no URLError or OSError;
        # uncaught, one such host on the /24 would end the whole scan.
        return None
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        # Device responded but returned non-JSON — log as warning since
        # this indicates an unexpected device or firmware issue.
        print(
            f"Warning: {ip} responded but returned invalid JSON",
            file=sys.stderr,
        )
        return None


def _fetch_adapter_status(
    ip: str, password: str | None, timeout: float = 3.0,
) -> tuple[dict | None, str]:
    """Fetch Status 0 from a console adapter, with its web password if asked.

    Console adapters are the only devices given a WebPassword, and Tasmota
    answers 401 without it. The adapter is asked without a password first
    (it works before the password is set) and with the derived one on 401.
    Requests carry the Referer the adapter firmware insists on.

    Args:
        ip: The adapter's sheet IPv4 address. The password is only ever
            sent to this address, never to a device found by the sweep.
        password: The derived WebPassword, or None when no ``web_secret``
            is configured.
        timeout: HTTP request timeout in seconds.

    Returns:
        (status, "") on success; (None, "") when the adapter did not
        answer at all (offline, like any other device); (None, reason)
        when it answered but could not be read (refused password, HTTP
        error, not JSON, or JSON that is not a Status 0 reply), which the
        caller reports.
    """
    # Tell "offline" from "refused" first: only the latter is an error.
    probe = tasmota_request(ip, "Status 0", timeout=timeout)
    if probe.status == UNREACHABLE:
        return None, ""
    if probe.status != AUTH_REQUIRED:
        if probe.data is None:
            return None, f"adapter at {ip} answered Status 0 badly ({probe.detail})"
        data = probe.data
    elif password is None:
        return None, (
            f"adapter at {ip} asks for a web password, but [tasmota] "
            "web_secret is not set, so none can be derived"
        )
    else:
        # It has just asked for the password: send it straight away.
        session = AdapterSession(ip, password, timeout=timeout, password_set=True)
        try:
            data = session.command("Status 0")
        except TasmotaAdapterError as exc:
            return None, str(exc)
    if not isinstance(data.get("StatusNET"), dict):
        # A JSON object, but with no MAC to identify anything by: reported
        # for this adapter, not as a nameless "unidentifiable" device.
        return None, (
            f"adapter at {ip} answered Status 0 with JSON that is not a "
            "Status 0 reply (it has no StatusNET section)"
        )
    return data, ""


def _parse_tasmota_status(data: dict) -> dict:
    """Extract relevant fields from a Tasmota Status 0 response.

    The Status 0 response contains nested sections:
      Status.DeviceName, Status.FriendlyName
      StatusNET.Hostname, StatusNET.Mac, StatusNET.IPAddress
      StatusMQT.MqttHost, MqttPort, MqttClient, MqttUser
      StatusFWR.Version
      StatusSTS.UptimeSec, Uptime, MqttCount
      StatusSTS.Wifi.SSId, RSSI, Signal
      StatusLOG.SysLog, LogHost, LogPort

    Args:
        data: Raw JSON dict from Status 0.

    Returns:
        Flattened dict with extracted fields.
    """
    status = data.get("Status", {})
    net = data.get("StatusNET", {})
    mqtt = data.get("StatusMQT", {})
    fwr = data.get("StatusFWR", {})
    sts = data.get("StatusSTS", {})
    wifi = sts.get("Wifi", {})
    log = data.get("StatusLOG", {})

    # FriendlyName can be a list or a string
    friendly = status.get("FriendlyName", [""])
    if isinstance(friendly, list):
        friendly = friendly[0] if friendly else ""

    return {
        "device_name": status.get("DeviceName", ""),
        "friendly_name": friendly,
        "hostname": net.get("Hostname", ""),
        "firmware_version": fwr.get("Version", ""),
        "mqtt_host": mqtt.get("MqttHost", ""),
        "mqtt_port": mqtt.get("MqttPort", 1883),
        "mqtt_topic": status.get("Topic", ""),
        "mqtt_client": mqtt.get("MqttClient", ""),
        "mqtt_user": mqtt.get("MqttUser", ""),
        "mac": net.get("Mac", ""),
        "ip": net.get("IPAddress", ""),
        "wifi_ssid": wifi.get("SSId", ""),
        "wifi_rssi": wifi.get("RSSI", 0),
        "wifi_signal": wifi.get("Signal", 0),
        "uptime": sts.get("Uptime", ""),
        "module": status.get("Module", ""),
        "mqtt_count": sts.get("MqttCount", 0),
        "syslog_level": log.get("SysLog", 0),
        "log_host": log.get("LogHost", ""),
        "log_port": log.get("LogPort", 514),
    }


def _scan_subnet(
    subnet_prefix: str,
    max_workers: int = 32,
    timeout: float = 2.0,
    verbose: bool = False,
    refused: list[str] | None = None,
) -> dict[str, dict]:
    """Probe all 254 IPs on a /24 subnet for Tasmota devices.

    Note: Assumes a /24 subnet. The IoT VLAN is expected to be a single
    /24 (e.g. 10.1.90.0/24). If the VLAN spans multiple /24s, this
    function would need to be called once per third-octet.

    Args:
        subnet_prefix: First three octets with trailing dot (e.g. "10.1.90.").
        max_workers: Concurrent HTTP requests.
        timeout: Per-request timeout.
        verbose: Print progress to stderr.
        refused: Filled with the addresses where a Tasmota device asked
            for a web password (it cannot be read or identified).

    Returns:
        Mapping of IP address to parsed status dict for responding devices.
    """
    results: dict[str, dict] = {}
    if refused is None:
        refused = []

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures: list[tuple[str, Future[dict | None]]] = []
        for host_num in range(1, 255):
            ip = f"{subnet_prefix}{host_num}"
            futures.append((ip, pool.submit(_fetch_tasmota_status, ip, timeout)))

        for ip, future in futures:
            try:
                data = future.result()
            except TasmotaPasswordRequired:
                refused.append(ip)
                if verbose:
                    print(f"  Tasmota at {ip} wants a web password",
                          file=sys.stderr)
                continue
            if data is not None:
                parsed = _parse_tasmota_status(data)
                results[ip] = parsed
                if verbose:
                    name = parsed.get("device_name", "?")
                    print(f"  Found Tasmota at {ip}: {name}", file=sys.stderr)

    return results


def scan_tasmota(
    hosts: list[Host],
    baseline: dict[str, dict] | None,
    site: Site,
    *,
    verbose: bool = False,
    web_secret: str = "",
) -> TasmotaScanResult:
    """Scan the IoT VLAN and identify devices by their spreadsheet MAC.

    Identity comes from the sheet: a device whose MAC matches a sheet IoT
    host is keyed by that host's hostname (regardless of its IP or self-
    reported name); a device whose MAC is not in this site's sheet is keyed
    ``_unknown/<mac>``.  Sheet hosts not seen this scan are carried forward
    from *baseline* (offline hosts keep last-known data) if still in the
    sheet.  Discrepancies (unknown devices, IP mismatches, duplicate MACs,
    unidentifiable devices) are collected, not hidden.

    Console adapters (``Console Of`` rows) may have a WebPassword; they are
    probed at their sheet IP with the password derived from *web_secret*
    when they ask for one.  An adapter that answers but cannot be read is an
    ``adapter_unreadable`` discrepancy, never a silent miss.  The sweep
    stays unauthenticated: a derived password is not offered to whatever
    device happens to hold an address.  A Tasmota device that answers the
    sweep, or the plain probe of a sheet address, with 401 is a
    ``password_protected`` discrepancy.  The sweep also sends no Referer,
    so an adapter whose firmware checks it (0.1.1 does) gives the sweep no
    answer, with or without a password: away from its sheet address it is
    not seen at all, and only its sheet address going quiet shows it.

    Returns a TasmotaScanResult(data, discrepancies).  The caller persists
    ``data`` and tombstones whatever is absent from it.
    """
    baseline = baseline or {}
    discrepancies: list[TasmotaDiscrepancy] = []

    # Build the sheet MAC -> hostname index for this site's IoT hosts.
    mac_to_host: dict[str, str] = {}
    valid_known: set[str] = set()
    host_by_name: dict[str, Host] = {}
    known_ips: list[str] = []
    adapters: dict[str, Host] = {}  # sheet IP -> console adapter
    for host in hosts:
        if host.sheet_type != "IoT":
            continue
        valid_known.add(host.hostname)
        host_by_name[host.hostname] = host
        if host.first_ipv4 is not None:
            known_ips.append(str(host.first_ipv4))
            if is_console_adapter(host):
                adapters[str(host.first_ipv4)] = host
        for mac in host.all_macs:
            key = str(mac)
            existing = mac_to_host.get(key)
            if existing is not None and existing != host.hostname:
                discrepancies.append(TasmotaDiscrepancy(
                    kind="duplicate_sheet_mac", mac=key, ip="",
                    hostname=host.hostname,
                    detail=f"MAC also on sheet host {existing}",
                ))
                continue
            mac_to_host[key] = host.hostname

    # Probe known sheet IPs (reliable) and sweep the IoT /24 (discovery);
    # collect every responder keyed by IP.
    found: dict[str, dict] = {}
    refused: list[str] = []  # addresses where a Tasmota answered 401
    if verbose:
        print(f"Probing {len(known_ips)} known IoT IP(s)...", file=sys.stderr)
    with ThreadPoolExecutor(max_workers=32) as pool:
        futures: dict[str, Future[dict | None]] = {
            ip: pool.submit(_fetch_tasmota_status, ip, 3.0)
            for ip in known_ips if ip not in adapters
        }
        adapter_futures: dict[str, Future[tuple[dict | None, str]]] = {
            ip: pool.submit(
                _fetch_adapter_status, ip,
                web_password(web_secret, host) if web_secret else None, 3.0,
            )
            for ip, host in adapters.items()
        }
        for ip, future in futures.items():
            try:
                raw = future.result()
            except TasmotaPasswordRequired:
                refused.append(ip)
                continue
            if raw is not None:
                found[ip] = _parse_tasmota_status(raw)
        for ip, adapter_future in adapter_futures.items():
            raw, problem = adapter_future.result()
            if raw is not None:
                found[ip] = _parse_tasmota_status(raw)
            elif problem:
                host = adapters[ip]
                discrepancies.append(TasmotaDiscrepancy(
                    kind="adapter_unreadable",
                    mac=str(host.all_macs[0]) if host.all_macs else "",
                    ip=ip, hostname=host.hostname, detail=problem,
                ))

    iot_prefix = site.ip_prefix_for_vlan("iot")
    if iot_prefix is not None:
        if verbose:
            print(f"Sweeping {iot_prefix}0/24...", file=sys.stderr)
        for ip, parsed in _scan_subnet(
            iot_prefix, max_workers=32, timeout=2.0, verbose=verbose,
            refused=refused,
        ).items():
            found.setdefault(ip, parsed)  # probe result wins on duplicate IP
    elif verbose:
        print("Sweep skipped — no 'iot' VLAN in site config.", file=sys.stderr)

    # A Tasmota that answers 401 has a web password. A console adapter at
    # its sheet address was asked with its derived password above and has
    # its own outcome. Anything else cannot be read, nor identified (the
    # MAC is behind the password, and none is offered to an address the
    # sheet does not vouch for): say so instead of calling it absent.
    sheet_host_at = {
        str(h.first_ipv4): h.hostname
        for h in host_by_name.values() if h.first_ipv4 is not None
    }
    for ip in sorted(set(refused) - set(adapters) - set(found)):
        hostname = sheet_host_at.get(ip, "")
        discrepancies.append(TasmotaDiscrepancy(
            kind="password_protected", mac="", ip=ip, hostname=hostname,
            detail=(
                f"sheet device at {ip} asks for a web password; only "
                "console adapters are given one, so it cannot be read"
                if hostname else
                f"a Tasmota device at {ip}, which is no sheet address, "
                "asks for a web password, so it cannot be identified (not "
                "a console adapter with firmware 0.1.1 off its sheet "
                "address: that gives the sweep no answer at all, unless "
                "its Referer check was switched off with SetOption128 1)"
            ),
        ))

    # Group responders by normalized MAC.
    by_mac: dict[str, list[tuple[str, dict]]] = {}
    for ip, parsed in found.items():
        raw_mac = parsed.get("mac", "")
        try:
            mac = str(MACAddress.parse(raw_mac))
        except ValueError:
            discrepancies.append(TasmotaDiscrepancy(
                kind="unidentifiable", mac=raw_mac, ip=ip, hostname="",
                detail=f"device reported an unparseable MAC {raw_mac!r}",
            ))
            continue
        by_mac.setdefault(mac, []).append((ip, parsed))

    data: dict[str, dict] = {}
    seen_hosts: set[str] = set()
    for mac, sightings in sorted(by_mac.items()):
        if len(sightings) > 1:
            ips = ", ".join(sorted(ip for ip, _ in sightings))
            discrepancies.append(TasmotaDiscrepancy(
                kind="duplicate_network_mac", mac=mac, ip=ips, hostname="",
                detail=f"same MAC answered at multiple IPs: {ips}",
            ))
            continue
        ip, parsed = sightings[0]
        matched = mac_to_host.get(mac)
        if matched is not None:
            data[matched] = parsed
            seen_hosts.add(matched)
            host = host_by_name[matched]
            sheet_ip = str(host.first_ipv4) if host.first_ipv4 is not None else ""
            if sheet_ip and parsed.get("ip", "") != sheet_ip:
                discrepancies.append(TasmotaDiscrepancy(
                    kind="ip_mismatch", mac=mac, ip=parsed.get("ip", ""),
                    hostname=matched,
                    detail=f"device at {parsed.get('ip', '?')}, "
                           f"sheet says {sheet_ip}",
                ))
        else:
            data[_unknown_key(mac)] = parsed
            discrepancies.append(TasmotaDiscrepancy(
                kind="unknown_device", mac=mac, ip=ip, hostname="",
                detail=f"device {parsed.get('device_name', '?')!r} at {ip} "
                       f"not in this site's sheet",
            ))

    # Carry forward offline hosts still in the sheet (keep last-known data).
    # Baseline keys not in the sheet (removed hosts) and stale _unknown/ keys
    # are intentionally dropped so the caller tombstones them.
    for key, info in baseline.items():
        if key in valid_known and key not in seen_hosts:
            data[key] = info

    return TasmotaScanResult(data=data, discrepancies=discrepancies)


def enrich_hosts_with_tasmota(
    hosts: list[Host],
    tasmota_cache: dict[str, dict] | None,
) -> None:
    """Attach cached Tasmota data to Host objects.

    Modifies hosts in-place by setting host.tasmota_data. Also parses
    the Controls column from host.extra into a tuple of controlled
    hostnames.

    Args:
        hosts: All hosts from the pipeline.
        tasmota_cache: Mapping of hostname to Tasmota data dict.
    """
    tasmota_cache = tasmota_cache or {}
    for host in hosts:
        info = tasmota_cache.get(host.hostname)
        if info is None:
            continue

        # Parse controls from spreadsheet extra column (comma or newline separated)
        controls = parse_controls_cell(host.extra.get("Controls", ""))

        host.tasmota_data = TasmotaData(
            device_name=info.get("device_name", ""),
            friendly_name=info.get("friendly_name", ""),
            hostname=info.get("hostname", ""),
            firmware_version=info.get("firmware_version", ""),
            mqtt_host=info.get("mqtt_host", ""),
            mqtt_port=info.get("mqtt_port", 1883),
            mqtt_topic=info.get("mqtt_topic", ""),
            mqtt_client=info.get("mqtt_client", ""),
            mqtt_user=info.get("mqtt_user", ""),
            mac=info.get("mac", ""),
            ip=info.get("ip", ""),
            wifi_ssid=info.get("wifi_ssid", ""),
            wifi_rssi=info.get("wifi_rssi", 0),
            wifi_signal=info.get("wifi_signal", 0),
            uptime=info.get("uptime", ""),
            module=info.get("module", ""),
            mqtt_count=info.get("mqtt_count", 0),
            syslog_level=info.get("syslog_level", 0),
            log_host=info.get("log_host", ""),
            log_port=info.get("log_port", 514),
            controls=controls,
        )


