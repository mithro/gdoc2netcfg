"""Tasmota device configuration push.

This module handles the write-side of Tasmota management: computing
the desired configuration from host data + pipeline config, detecting
drift against actual device state, and pushing corrections via HTTP.

Separated from tasmota.py (read-only scan/cache/enrich) to maintain
the supplement pattern where supplements are read-only.
"""

from __future__ import annotations

import dataclasses
import http.client
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING

from gdoc2netcfg.derivations.console_adapters import (
    console_adapter_for,
    is_console_adapter,
)
from gdoc2netcfg.derivations.mqtt_credentials import (
    password,
    require_strong_secret,
    username,
    web_password,
)
from gdoc2netcfg.derivations.tasmota_credentials import PREFIX
from gdoc2netcfg.derivations.vlan import ip_to_vlan_id
from gdoc2netcfg.models.addressing import IPv4Address
from gdoc2netcfg.supplements.tasmota_http import (
    AdapterSession,
    TasmotaAdapterError,
    TasmotaAuthError,
    reply_value,
)

if TYPE_CHECKING:
    from gdoc2netcfg.config import MqttBrokerConfig, TasmotaConfig
    from gdoc2netcfg.models.host import Host
    from gdoc2netcfg.models.network import Site


@dataclass(frozen=True)
class ConfigDrift:
    """A single configuration field that differs from desired state.

    Attributes:
        field: Tasmota command name (e.g. "DeviceName", "MqttHost").
        current: Current value on the device.
        desired: Desired value from pipeline config.
        warning: Non-empty if this change requires manual attention
            (e.g. Topic rename on an HA-connected device).
    """

    field: str
    current: str
    desired: str
    warning: str = ""


# Sheet column carrying a per-device SysLog level override (0-4).
_SYSLOG_LEVEL_COLUMN = "Syslog Level"


@dataclass(frozen=True)
class SyslogTarget:
    """Resolved remote-syslog settings for one device.

    Attributes:
        ip: Syslog sink IPv4 on the device's VLAN (pushed as LogHost).
        port: Syslog UDP port (pushed as LogPort).
        level: SysLog verbosity 0-4 (pushed as SysLog).
    """

    ip: str
    port: int
    level: int


def _syslog_level(host: Host, tasmota_config: TasmotaConfig) -> int:
    """Per-device SysLog level: sheet column override or site default."""
    raw = host.extra.get(_SYSLOG_LEVEL_COLUMN, "").strip()
    if not raw:
        return tasmota_config.syslog_level
    if raw not in ("0", "1", "2", "3", "4"):
        raise ValueError(
            f"{host.hostname}: invalid {_SYSLOG_LEVEL_COLUMN!r} value "
            f"{raw!r} (must be 0-4)"
        )
    return int(raw)


def _sink_ipv4_on_device_vlan(
    host: Host,
    all_hosts: list[Host],
    site: Site,
    name: str,
    key: str,
    purpose: str,
) -> str:
    """IPv4 of the host called *name* on the VLAN *host*'s Tasmota IP is on.

    Shared by the syslog sink (``LogHost``) and the console server
    (``ConAllow``): both are a router leg the device reaches, or is reached
    from, on its own network. Inventory data only, never live DNS.

    Args:
        name: Inventory hostname or machine name, from ``[tasmota] <key>``.
        key: The toml key, for error messages.
        purpose: What is being resolved (``"a syslog target"``).

    Raises:
        ValueError: if the device has no Tasmota IP, the IP maps to no
            VLAN, *name* is not in the inventory, or it has no interface
            with an IPv4 address on the device's VLAN.
    """
    if host.tasmota_data is None or not host.tasmota_data.ip:
        raise ValueError(
            f"{host.hostname}: no Tasmota IP to resolve {purpose} for"
        )
    device_ip = IPv4Address(host.tasmota_data.ip)
    vlan_id = ip_to_vlan_id(device_ip, site)
    if vlan_id is None:
        raise ValueError(
            f"{host.hostname}: Tasmota IP {device_ip} maps to no known VLAN"
        )
    sink = next(
        (h for h in all_hosts if name in (h.hostname, h.machine_name)), None,
    )
    if sink is None:
        raise ValueError(
            f"[tasmota] {key} {name!r} not found in the inventory"
        )
    for iface in sink.interfaces:
        if iface.vlan_id != vlan_id:
            continue
        ipv4 = next(
            (ip for ip in iface.ip_addresses if isinstance(ip, IPv4Address)),
            None,
        )
        if ipv4 is not None:
            return str(ipv4)
    raise ValueError(
        f"[tasmota] {key} {name!r} has no interface with an IPv4 "
        f"address on VLAN {vlan_id} (device {host.hostname} @ {device_ip})"
    )


def resolve_syslog_target(
    host: Host,
    all_hosts: list[Host],
    site: Site,
    tasmota_config: TasmotaConfig,
) -> SyslogTarget | None:
    """Resolve the syslog sink IP on *host*'s network.

    The configured ``[tasmota] syslog_host`` names the sink by hostname;
    devices must log to the sink's address on their own VLAN, so the
    sink's interfaces are matched against the VLAN of the device's live
    Tasmota IP (inventory data, never live DNS).

    Returns:
        None when syslog configuration is disabled (empty syslog_host).

    Raises:
        ValueError: if the device has no Tasmota IP, the IP maps to no
            VLAN, the sink is not in the inventory, or the sink has no
            interface with an IPv4 address on the device's VLAN.
    """
    if not tasmota_config.syslog_host:
        return None
    return SyslogTarget(
        ip=_sink_ipv4_on_device_vlan(
            host, all_hosts, site, tasmota_config.syslog_host,
            "syslog_host", "a syslog target",
        ),
        port=tasmota_config.syslog_port,
        level=_syslog_level(host, tasmota_config),
    )


# The adapter's console port and protocol (1 = telnet): what the conserver
# generator's default block connects with.
_CONSOLE_PORT = 4001
_CONSOLE_PROTOCOL = 1

# Console settings in the order they are read, compared and pushed.
_CONSOLE_FIELDS = ("ConName", "ConAllow", "ConPort", "ConProtocol", "ConSyslog")

# Drift entry for the web password. Its value is never in a ConfigDrift:
# the entry only says that one will be set.
_WEB_PASSWORD_FIELD = "WebPassword"
_WEB_PASSWORD_NOT_SET = "(not set)"
_WEB_PASSWORD_DERIVED = "(derived)"

# Commands after which Tasmota restarts (restart_flag = 2 in the source of
# 16.1.0). A setting that arrives in the last moment before the restart can
# be lost, so for adapters these go last, passwords first among them, and
# the result is read back once the adapter has returned.
_RESTARTING_FIELDS = (
    "MqttPassword", "MqttUser", "MqttHost", "MqttPort", "Topic", "Hostname",
)

# Passwords are set with the index-2 form (WebPassword2, MqttPassword2): it
# answers with asterisks, where the plain form answers with the password,
# and that answer is also logged by the device (and so sent to syslog).
# They are sent in a POST body, so they are in no URL either.
_MASKED_FIELDS = frozenset({"MqttPassword", _WEB_PASSWORD_FIELD})

# Tasmota logs every command it runs, argument included, at debug level:
# ``CMD: Grp 0, Cmd 'WEBPASSWORD', Idx 2, Len 64, Pld -99, Data '<password>'``
# (16.1.0, support_command.ino, CommandHandler; the …2 forms only mask the
# ANSWER). With SysLog at 3 or 4 that line leaves the device by UDP. So a
# password is only sent to an adapter whose SysLog level is below 3, and a
# level of 3 or more is set again only after a restart: the syslog sender
# reads the in-memory log buffer and filters by the level of the moment it
# runs (support.ino, SyslogAsync), so raising the level in the same boot
# could still send a buffered line.
_SYSLOG_DEBUG_LEVEL = 3
_SYSLOG_QUIET_LEVEL = 2

# How long an adapter may take to come back after a restart.
_RESTART_SETTLE_SECONDS = 5.0
_RESTART_WAIT_SECONDS = 60.0
_RESTART_POLL_SECONDS = 2.0

# A restart is proven by ``StatusPRM.BootCount`` having gone up. Tasmota
# adds one per boot, in flash, and nothing else changes it but ``Reset 99``
# (16.1.0, support_tasmota.ino, PerformEverySecond). The uptime is no proof:
# an adapter 3 s old that restarts is 5 s old afterwards, and once the
# adapter has the time, ``UptimeSec`` is the clock minus the start time
# (support_rtc.ino, UpTime), which a clock correction can lower. But a
# boot is only counted when it is ``BOOT_LOOP_TIME`` = 10 s old
# (tasmota.h), so a count read from a younger boot does not include that
# boot yet. A count is therefore only read from an adapter that has been
# up for this long, three times that margin, and waited for otherwise.
_BOOT_COUNTED_SECONDS = 30
_BOOT_COUNT_ATTEMPTS = 3

# How often an adapter is asked whether it requires its web password before
# "it did not say" becomes a failure.
_PASSWORD_CHECK_ATTEMPTS = 4


@dataclass(frozen=True)
class ConsoleTarget:
    """Resolved console settings for one adapter.

    Attributes:
        name: Console name, the wired machine's name (pushed as ConName).
        allow_ip: The console server's IPv4 on the adapter's VLAN, the
            only address allowed to connect (pushed as ConAllow).
        web_password: The adapter's derived WebPassword. Never shown.
    """

    name: str
    allow_ip: str
    web_password: str = dataclasses.field(repr=False)


def adapter_web_password(
    host: Host, tasmota_config: TasmotaConfig,
) -> str | None:
    """The WebPassword to offer *host* when it asks for one.

    None for a host that is no console adapter (no other device is given
    a WebPassword), and for an adapter while ``[tasmota] web_secret`` is
    empty.

    Raises:
        ValueError: ``web_secret`` is set but too weak to derive from.
    """
    if not is_console_adapter(host) or not tasmota_config.web_secret:
        return None
    require_strong_secret(tasmota_config.web_secret, "web_secret")
    return web_password(tasmota_config.web_secret, host)


def adapter_address(host: Host) -> str:
    """The one address a console adapter is talked to at: its sheet IPv4.

    ``host.tasmota_data.ip`` is what the device reported at the last scan,
    and the scan identifies devices by MAC wherever they answer. The
    derived web password must not follow a device-reported address, so an
    adapter is configured at its sheet address or not at all.

    Raises:
        ValueError: the adapter has no sheet IPv4, or the last scan found
            it at a different address.
    """
    sheet_ip = host.first_ipv4
    if sheet_ip is None:
        raise ValueError("console adapter with no IPv4 address in the sheet")
    seen_ip = host.tasmota_data.ip if host.tasmota_data is not None else ""
    if seen_ip != str(sheet_ip):
        raise ValueError(
            f"the last scan found this console adapter at {seen_ip or '?'}, "
            f"but the sheet says {sheet_ip}. Its web password is only sent "
            "to the sheet address, so nothing was sent. Get the adapter "
            "onto its sheet address (is its DHCP reservation deployed?), "
            "then run `tasmota scan` and configure again"
        )
    return str(sheet_ip)


def resolve_console_target(
    host: Host,
    all_hosts: list[Host],
    site: Site,
    tasmota_config: TasmotaConfig,
) -> ConsoleTarget | None:
    """Resolve the console settings for *host*, if it is a console adapter.

    conserver runs on the site router, so the adapter sees its connection
    from the router's address on the adapter's own VLAN. ``[tasmota]
    console_host`` names that host; like the syslog sink it is resolved
    from inventory data, never DNS.

    Returns:
        None when *host* is not a console adapter, or console
        configuration is disabled (empty console_host).

    Raises:
        ValueError: ``web_secret`` is missing or weak, the wired machine
            does not resolve, or the console server has no address on the
            adapter's VLAN.
    """
    if not is_console_adapter(host) or not tasmota_config.console_host:
        return None
    require_strong_secret(tasmota_config.web_secret, "web_secret")
    entry = console_adapter_for(host, all_hosts)
    assert entry is not None
    return ConsoleTarget(
        name=entry.name,
        allow_ip=_sink_ipv4_on_device_vlan(
            host, all_hosts, site, tasmota_config.console_host,
            "console_host", "a console server address",
        ),
        web_password=web_password(tasmota_config.web_secret, host),
    )


class TargetResolutionError(ValueError):
    """Some device's syslog or console target does not resolve.

    Raised by ``resolve_targets`` before any device is touched; the
    message lists every problem and is safe to print.
    """


@dataclass(frozen=True)
class DeviceTargets:
    """What ``configure_tasmota_device`` needs resolved for one device.

    Attributes:
        syslog: Remote-syslog target, or None when disabled.
        console: Console settings of a console adapter, else None.
        web_password: The adapter's derived WebPassword to answer a 401
            with when *console* is None. Never shown.
    """

    syslog: SyslogTarget | None = None
    console: ConsoleTarget | None = None
    web_password: str | None = dataclasses.field(default=None, repr=False)


def resolve_targets(
    hosts: list[Host],
    all_hosts: list[Host],
    site: Site,
    tasmota_config: TasmotaConfig,
) -> dict[str, DeviceTargets]:
    """Resolve the targets of every host in *hosts*, by hostname.

    Done for all of them before the first device is talked to: a
    ``console_host`` or ``syslog_host`` that is missing from the inventory
    or has no leg on a device's VLAN, or a bad ``Syslog Level`` cell, is a
    configuration error, and finding it halfway through would leave some
    devices configured and the rest not.

    A console adapter the last scan found away from its sheet address
    gets empty targets here: ``configure_tasmota_device`` refuses that one
    host itself (``adapter_address``), which must not stop the others.

    Raises:
        TargetResolutionError: listing each distinct problem once.
    """
    targets: dict[str, DeviceTargets] = {}
    problems: list[str] = []
    for host in hosts:
        try:
            web = adapter_web_password(host, tasmota_config)
            if host.tasmota_data is None or not host.tasmota_data.ip:
                targets[host.hostname] = DeviceTargets(web_password=web)
                continue
            if is_console_adapter(host):
                try:
                    adapter_address(host)
                except ValueError:
                    targets[host.hostname] = DeviceTargets(web_password=web)
                    continue
            targets[host.hostname] = DeviceTargets(
                syslog=resolve_syslog_target(
                    host, all_hosts, site, tasmota_config),
                console=resolve_console_target(
                    host, all_hosts, site, tasmota_config),
                web_password=web,
            )
        except ValueError as exc:
            problems.append(str(exc))
    if problems:
        raise TargetResolutionError("\n".join(dict.fromkeys(problems)))
    return targets


def console_desired_config(console: ConsoleTarget) -> dict[str, str]:
    """The console settings an adapter should have, by command name."""
    return {
        "ConName": console.name,
        "ConAllow": console.allow_ip,
        "ConPort": str(_CONSOLE_PORT),
        "ConProtocol": str(_CONSOLE_PROTOCOL),
        "ConSyslog": "1",
    }


def parse_conconfig(reply: dict) -> dict[str, str] | None:
    """Console settings from a ``ConConfig`` reply, or None if unusable.

    The format is the one ``CmndConConfig`` prints in the adapter firmware
    (``mithro/esp32-to-uart``, ``firmware/driver/
    xdrv_41_0_console_bridge.ino``, read on its main branch at 9d11f8c):
    every setting under the name of its own command, the allow list as
    ``"none"`` when it is empty::

        {"ConConfig":{"ConName":"desktop","ConAllow":"10.1.90.1",
         "ConPort":4001,"ConProtocol":1,"ConWrite":1,"ConReplay":0,
         "ConSyslog":1,"ConBaud":115200,"ConSerial":"8N1","ConFlow":0,
         "ConResetMode":0}}

    Only the settings this project manages (``_CONSOLE_FIELDS``) are
    returned. Firmware without the command answers ``{"Command":
    "Unknown"}``; that, and any reply that is not this shape, returns None
    and the caller reads each setting with its own command instead.
    """
    inner = None
    for key, value in reply.items():
        if key.lower() == "conconfig":
            inner = value
    if not isinstance(inner, dict):
        return None
    settings: dict[str, str] = {}
    for command in _CONSOLE_FIELDS:
        value = inner.get(command)
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            return None
        settings[command] = str(value)
    if not settings["ConAllow"]:
        return None  # the firmware writes "none", never an empty string
    return settings


def read_console_settings(session: AdapterSession) -> dict[str, str]:
    """Read an adapter's current console settings, live.

    The cached Status 0 scan does not carry them. ``ConConfig`` returns
    them in one answer; on firmware without it, or when its reply
    is not understood, each setting is read with its own command.

    Raises:
        TasmotaAdapterError: the adapter cannot be reached or
            authenticated to, or does not know a console command (it is
            not running the console-bridge firmware).
    """
    settings = parse_conconfig(session.command("ConConfig"))
    if settings is not None:
        return settings
    settings = {}
    for command in _CONSOLE_FIELDS:
        value = reply_value(session.command(command), command)
        if value is None:
            raise TasmotaAdapterError(
                f"{session.ip} does not answer {command}: is it running "
                "the console-bridge firmware?"
            )
        settings[command] = value
    return settings


def compute_console_drift(
    console: ConsoleTarget, current: dict[str, str], password_set: bool,
) -> list[ConfigDrift]:
    """Console settings (and the web password) that need pushing.

    Args:
        console: Desired settings.
        current: Live settings from ``read_console_settings``.
        password_set: Whether the adapter already enforces the derived
            WebPassword (it cannot be read back; this is known from
            whether the adapter asked for it).
    """
    drifts = [
        ConfigDrift(field=name, current=current[name], desired=value)
        for name, value in console_desired_config(console).items()
        if current[name] != value
    ]
    if not password_set:
        drifts.append(ConfigDrift(
            field=_WEB_PASSWORD_FIELD,
            current=_WEB_PASSWORD_NOT_SET,
            desired=_WEB_PASSWORD_DERIVED,
        ))
    return drifts


def compute_desired_config(
    host: Host,
    mqtt_config: MqttBrokerConfig,
    tasmota_config: TasmotaConfig,
    syslog: SyslogTarget | None = None,
) -> dict[str, str]:
    """Derive the desired Tasmota configuration for a host.

    Args:
        host: Host object with tasmota_data and extra columns.
        mqtt_config: HA Mosquitto broker connection (MqttHost/MqttPort).
        tasmota_config: Tasmota credential secret (derives MqttUser/MqttPassword).
        syslog: Resolved remote-syslog target, or None when syslog
            configuration is disabled.

    Returns:
        Mapping of Tasmota command name to desired value.
    """
    desired: dict[str, str] = {}

    # When fn[0] == dn, the HA Tasmota integration uses just the device
    # name as the entity ID: switch.{slugify(dn)}. Setting both to the
    # machine name gives predictable IDs like switch.au_plug_4.
    desired["DeviceName"] = host.machine_name
    desired["FriendlyName1"] = host.machine_name

    desired.update({
        "Hostname": host.machine_name,
        "Topic": host.machine_name,
        "MqttHost": mqtt_config.host,
        "MqttPort": str(mqtt_config.port),
        "MqttUser": username(PREFIX, host),
        "MqttPassword": password(tasmota_config.mqtt_secret, host),
    })

    if syslog is not None:
        desired.update({
            "SysLog": str(syslog.level),
            "LogHost": syslog.ip,
            "LogPort": str(syslog.port),
        })

    return desired


# Tasmota command -> the TasmotaData attribute (and parsed-status key)
# that holds its current value.
_STATUS_KEYS: dict[str, str | None] = {
    "DeviceName": "device_name",
    "FriendlyName1": "friendly_name",
    "Hostname": "hostname",
    "Topic": "mqtt_topic",
    "MqttHost": "mqtt_host",
    "MqttPort": "mqtt_port",
    "MqttUser": "mqtt_user",
    "MqttPassword": None,  # Can't be read back from device
    "SysLog": "syslog_level",
    "LogHost": "log_host",
    "LogPort": "log_port",
}


def _get_current_value(field: str, tasmota_data) -> str:
    """Extract the current value for a Tasmota command from device data.

    Maps Tasmota command names to TasmotaData field values.
    """
    attr = _STATUS_KEYS.get(field)
    if attr is None:
        return ""
    return str(getattr(tasmota_data, attr, ""))


def compute_drift(
    host: Host,
    mqtt_config: MqttBrokerConfig,
    tasmota_config: TasmotaConfig,
    syslog: SyslogTarget | None = None,
) -> list[ConfigDrift]:
    """Compare actual device state against desired configuration.

    Args:
        host: Host with tasmota_data attached.
        mqtt_config: HA Mosquitto broker connection (MqttHost/MqttPort).
        tasmota_config: Tasmota credential secret (derives MqttUser/MqttPassword).
        syslog: Resolved remote-syslog target, or None when syslog
            configuration is disabled.

    Returns:
        List of ConfigDrift entries for fields that need updating.
    """
    if host.tasmota_data is None:
        raise ValueError(f"Host {host.hostname} has no tasmota_data")

    desired = compute_desired_config(host, mqtt_config, tasmota_config, syslog)
    drifts: list[ConfigDrift] = []

    for field, desired_value in desired.items():
        current = _get_current_value(field, host.tasmota_data)
        # Skip fields we can't read back from the device
        if field == "MqttPassword":
            continue
        if current != desired_value:
            warning = ""
            if field == "Topic" and host.tasmota_data.mqtt_host:
                # Device is already connected to an MQTT broker, so HA
                # has entities registered under the current topic.
                # Changing it would orphan those entities.
                warning = (
                    f"Device is connected to MQTT broker "
                    f"({host.tasmota_data.mqtt_host}); changing Topic "
                    f"will orphan HA entities under topic "
                    f"'{current}'"
                )
            drifts.append(ConfigDrift(
                field=field,
                current=current,
                desired=desired_value,
                warning=warning,
            ))

    return drifts


def _send_tasmota_command(
    ip: str,
    command: str,
    timeout: float = 5.0,
) -> dict | None:
    """Send a command to a Tasmota device via HTTP.

    Args:
        ip: Device IPv4 address.
        command: Tasmota command string (e.g. "DeviceName my-device").
        timeout: HTTP request timeout.

    Returns:
        Parsed JSON response, or None on failure.
    """
    encoded = urllib.parse.quote(command, safe="")
    url = f"http://{ip}/cm?cmnd={encoded}"
    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
    except (
        urllib.error.URLError, OSError, TimeoutError,
        http.client.HTTPException,
    ):
        # http.client's own errors (IncompleteRead, BadStatusLine) are no
        # URLError or OSError; uncaught, one device would end the run.
        return None
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        print(
            f"Warning: {ip} returned invalid JSON for command",
            file=sys.stderr,
        )
        return None


def configure_tasmota_device(
    host: Host,
    mqtt_config: MqttBrokerConfig,
    tasmota_config: TasmotaConfig,
    dry_run: bool = False,
    verbose: bool = False,
    force: bool = False,
    syslog: SyslogTarget | None = None,
    console: ConsoleTarget | None = None,
    web_password: str | None = None,
) -> bool:
    """Push desired configuration to a single Tasmota device.

    Computes drift, sends corrective commands, and verifies the result.

    A console adapter (``Console Of`` row) is handled differently in three
    ways, and no other device is: it is talked to through an
    ``AdapterSession`` (Referer header, web password when it asks for
    one), and only at its sheet address (``adapter_address``: a scan that
    found it elsewhere makes this host fail); its console settings are
    read LIVE, also under ``dry_run``,
    because the cached scan does not carry them (reads only: a dry run
    still changes nothing, and says so truthfully or fails); and its
    pushes are ordered and read back (see ``_push_to_adapter``).

    Args:
        host: Host with tasmota_data attached.
        mqtt_config: HA Mosquitto broker connection (MqttHost/MqttPort).
        tasmota_config: Tasmota credential secret (derives MqttUser/MqttPassword).
        dry_run: If True, show changes without applying.
        verbose: Print progress to stderr.
        force: If True, apply changes that would break HA integration
            (e.g. Topic rename on an HA-connected device).
        syslog: Resolved remote-syslog target for this device, or None
            when disabled.
        console: Resolved console settings for a console adapter, or None
            (not an adapter, or console configuration disabled).
        web_password: The adapter's derived WebPassword when *console* is
            None but the adapter may already have one set.

    Returns:
        True if all changes were applied (or no changes needed).
    """
    if host.tasmota_data is None:
        if verbose:
            print(f"  {host.hostname}: no Tasmota data, skipping", file=sys.stderr)
        return False

    ip = host.tasmota_data.ip
    if not ip:
        if verbose:
            print(f"  {host.hostname}: no IP in Tasmota data", file=sys.stderr)
        return False

    session: AdapterSession | None = None
    if is_console_adapter(host):
        try:
            ip = adapter_address(host)
        except ValueError as exc:
            # Always printed, also under --dry-run: nothing is read from
            # or sent to an adapter that is not where the sheet puts it.
            print(f"  {host.hostname}: ERROR: {exc}", file=sys.stderr)
            return False

    drifts = compute_drift(host, mqtt_config, tasmota_config, syslog)

    if is_console_adapter(host):
        session = AdapterSession(
            ip, console.web_password if console is not None else web_password,
        )
        if console is not None:
            try:
                current = read_console_settings(session)
            except TasmotaAdapterError as exc:
                # Always printed: an adapter that cannot be read is never
                # reported as "no drift", with or without --dry-run.
                print(f"  {host.hostname} ({ip}): ERROR: {exc}", file=sys.stderr)
                return False
            drifts += compute_console_drift(
                console, current, bool(session.password_set),
            )

    # MqttCount == 0 means the device has never connected to the MQTT
    # broker since boot.  This is a diagnostic signal — likely the
    # password is wrong (it can't be read back, so drift detection
    # can't catch it).  Flag it prominently and ensure credentials
    # are pushed even when there is no other drift.
    mqtt_disconnected = host.tasmota_data.mqtt_count == 0

    if not drifts and not mqtt_disconnected:
        if verbose:
            print(f"  {host.hostname}: OK (no drift)", file=sys.stderr)
        return True

    # Separate safe drifts from those requiring --force
    safe_drifts = [d for d in drifts if not d.warning]
    warned_drifts = [d for d in drifts if d.warning]

    if verbose:
        if drifts:
            print(f"  {host.hostname} ({ip}):", file=sys.stderr)
        for d in safe_drifts:
            print(
                f"    {d.field}: {d.current!r} → {d.desired!r}",
                file=sys.stderr,
            )
        for d in warned_drifts:
            if force:
                print(
                    f"    {d.field}: {d.current!r} → {d.desired!r} (forced)",
                    file=sys.stderr,
                )
            else:
                print(
                    f"    {d.field}: {d.current!r} → {d.desired!r} "
                    f"(SKIPPED: {d.warning} — use --force to apply)",
                    file=sys.stderr,
                )
        if mqtt_disconnected:
            if not drifts:
                print(f"  {host.hostname} ({ip}):", file=sys.stderr)
            print(
                f"    WARNING: MqttCount=0 — device has never connected "
                f"to MQTT broker since boot (uptime {host.tasmota_data.uptime}). "
                f"Pushing MqttUser + MqttPassword.",
                file=sys.stderr,
            )

    if dry_run:
        return True

    # Determine which drifts to actually apply.
    # Skipped (warned) drifts are not counted as failures — they are
    # expected to be resolved by the user via --force or HA reconfiguration.
    drifts_to_apply = safe_drifts
    if force:
        drifts_to_apply = drifts  # All drifts including warned ones

    # Apply drifted fields.  MqttPassword can never be read back, so it is never
    # in the drift list — but it MUST be pushed alongside any MqttUser change
    # (otherwise the new user authenticates with the old user's password and a
    # previously-working device drops off the broker on migration), and also when
    # MqttCount == 0 (never connected — wrong/absent credentials are the usual
    # cause).
    all_ok = True
    desired = compute_desired_config(host, mqtt_config, tasmota_config, syslog)
    fields_to_push = {d.field: d.desired for d in drifts_to_apply}
    if mqtt_disconnected or "MqttUser" in fields_to_push:
        fields_to_push["MqttUser"] = desired["MqttUser"]
        fields_to_push["MqttPassword"] = desired["MqttPassword"]

    if session is not None:
        return _push_to_adapter(
            host, session, fields_to_push, console, verbose=verbose,
        )

    for field, value in fields_to_push.items():
        # Mask credentials in log output
        if field == "MqttPassword":
            log_display = f"{field} ****"
        else:
            log_display = f"{field} {value}"
        command = f"{field} {value}"
        result = _send_tasmota_command(ip, command)
        if result is None:
            if verbose:
                print(f"    FAILED: {log_display}", file=sys.stderr)
            all_ok = False
        elif verbose:
            print(f"    Applied: {log_display}", file=sys.stderr)

    return all_ok


def _wait_for_adapter(session: AdapterSession) -> dict:
    """Status 0 from an adapter once it is back from a restart.

    Raises:
        TasmotaAdapterError: it did not come back in time, or came back
            refusing the derived password.
    """
    # Let the restart begin: an answer from before it proves nothing.
    time.sleep(_RESTART_SETTLE_SECONDS)
    waited = _RESTART_SETTLE_SECONDS
    while True:
        try:
            return session.command("Status 0")
        except TasmotaAuthError:
            raise  # waiting cannot fix a refused password
        except TasmotaAdapterError:
            if waited >= _RESTART_WAIT_SECONDS:
                raise
        time.sleep(_RESTART_POLL_SECONDS)
        waited += _RESTART_POLL_SECONDS


def _password_enforced(session: AdapterSession) -> bool:
    """Whether the adapter refuses a request without its web password.

    One lost request must not decide this either way, so the adapter is
    asked up to ``_PASSWORD_CHECK_ATTEMPTS`` times.

    Raises:
        TasmotaAdapterError: it never gave an answer to tell from.
    """
    for attempt in range(1, _PASSWORD_CHECK_ATTEMPTS + 1):
        try:
            return session.requires_password()
        except TasmotaAdapterError:
            if attempt == _PASSWORD_CHECK_ATTEMPTS:
                raise
        time.sleep(_RESTART_POLL_SECONDS)
    raise AssertionError("unreachable")


def _status_int(reply: dict, section: str, key: str, ip: str) -> int:
    """An integer from a ``Status 0`` reply, e.g. StatusLOG / SysLog.

    Raises:
        TasmotaAdapterError: the reply does not carry it.
    """
    part = reply.get(section)
    value = part.get(key) if isinstance(part, dict) else None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TasmotaAdapterError(f"{ip}: Status 0 has no {section}.{key} number")
    return value


def _counted_boots(session: AdapterSession, reply: dict | None = None) -> int:
    """The adapter's BootCount, read once it includes the current boot.

    Args:
        reply: A ``Status 0`` reply just received, to start from.

    Raises:
        TasmotaAdapterError: it could not be read, or the adapter did not
            stay up long enough for the count to mean anything.
    """
    for _attempt in range(_BOOT_COUNT_ATTEMPTS):
        if reply is None:
            reply = session.command("Status 0")
        uptime = _status_int(reply, "StatusSTS", "UptimeSec", session.ip)
        if uptime >= _BOOT_COUNTED_SECONDS:
            return _status_int(reply, "StatusPRM", "BootCount", session.ip)
        time.sleep(_BOOT_COUNTED_SECONDS - uptime + 1)
        reply = None
    raise TasmotaAdapterError(
        f"{session.ip}: not up for {_BOOT_COUNTED_SECONDS} s after "
        f"{_BOOT_COUNT_ATTEMPTS} waits, so its boot count says nothing yet"
    )


def _push_to_adapter(
    host: Host,
    session: AdapterSession,
    fields: dict[str, str],
    console: ConsoleTarget | None,
    *,
    verbose: bool,
) -> bool:
    """Push *fields* to a console adapter, in a safe order, and verify.

    0. When a password is among them, or a SysLog level of 3 or 4: the
       adapter's SysLog level is read live. The device logs a password
       command, password included, at level 3 and above (see
       ``_SYSLOG_DEBUG_LEVEL``), so before a password is sent a level of 3
       or 4 on the device is lowered, to the wanted level if that is below
       3 and else to 2, and read back; if the level cannot be read or
       lowered, no password is sent. A level of 3 or 4 that is to be SET
       (the one being pushed, or the one found and lowered) is held back
       until step 4, **whether or not this run sends a password**: an
       earlier run may have sent one and ended without a restart, the
       adapter's log buffer still holds that command, and nothing on this
       side remembers. So the rule is kept by every run on its own: a
       level of 3 or 4 is only ever set after a restart this same run has
       proven, with no password command after it.
    1. Settings that do not restart the adapter. A console setting's
       answer must echo the value sent.
    2. The web password, as ``WebPassword2`` (answers asterisks). Then it
       is proven: a request without it must be refused and one with it
       accepted. If that fails, nothing further is sent.
    3. Settings that restart the adapter, the MQTT password first (as
       ``MqttPassword2``) and Hostname last, so no password is the
       setting that arrives in the last moment before the restart. Then
       the adapter is waited for and the readable ones are read back.
    4. A SysLog level held back in step 0, now that the restart has
       emptied the log buffer that may hold password commands. If nothing
       in step 3 restarted the adapter, ``Restart 1`` does. The restart is
       proven by the boot count having gone up (``_counted_boots``; the
       count before is read after the web password and just before the
       first command of step 3, and if it cannot be read nothing that
       restarts the adapter is sent). Without that proof the level stays
       where it is and the run fails. SysLog itself restarts nothing, so
       this last setting is not one a restart can lose.

    Failures are always printed, whatever *verbose* says. A password is
    never printed: not in a command, an answer or an error.
    """
    from gdoc2netcfg.supplements.tasmota import _parse_tasmota_status

    def report_failure(shown: str, why: str) -> None:
        print(f"  {host.hostname} ({session.ip}): FAILED: {shown} ({why})",
              file=sys.stderr)

    def push(name: str, value: str) -> bool:
        masked = name in _MASKED_FIELDS
        command = f"{name}2 {value}" if masked else f"{name} {value}"
        shown = f"{name} ****" if masked else f"{name} {value}"
        try:
            # A password goes in a POST body, never in the URL.
            reply = session.command(command, in_body=masked)
        except TasmotaAdapterError as exc:
            report_failure(shown, str(exc))
            return False
        if masked and reply_value(reply, name) is None:
            # The …2 form answers {"<Command>":"****"}. Anything else means
            # the adapter did not run the command.
            report_failure(shown, "the adapter did not acknowledge it")
            return False
        if name in _CONSOLE_FIELDS:
            answered = reply_value(reply, name)
            if answered != value:
                report_failure(shown, f"the adapter answered {answered!r}")
                return False
        if verbose:
            print(f"    Applied: {shown}", file=sys.stderr)
        return True

    fields = dict(fields)
    raise_syslog_to: str | None = None   # step 4's level, when held back
    boots_before = 0
    syslog_now = ""

    def fail() -> bool:
        if raise_syslog_to is not None:
            print(
                f"  {host.hostname} ({session.ip}): SysLog is left at "
                f"{syslog_now}, not the wanted {raise_syslog_to}: run "
                "`tasmota scan`, then configure again (that run restarts "
                "the adapter before it raises the level)",
                file=sys.stderr,
            )
        return False

    sends_password = any(name in _MASKED_FIELDS for name in fields)
    sets_debug_level = int(fields.get("SysLog", 0)) >= _SYSLOG_DEBUG_LEVEL
    if sends_password or sets_debug_level:
        try:
            before = session.command("Status 0")
            level = _status_int(before, "StatusLOG", "SysLog", session.ip)
            wanted = int(fields.get("SysLog", level))
        except TasmotaAdapterError as exc:
            if sends_password:
                report_failure(
                    "passwords",
                    f"no password was sent: SysLog level not known: {exc}",
                )
            else:
                report_failure(
                    f"SysLog {fields['SysLog']}",
                    f"nothing was sent: SysLog level not known: {exc}",
                )
            return False
        hold_back = wanted >= _SYSLOG_DEBUG_LEVEL
        if hold_back:
            fields.pop("SysLog", None)
            if not sends_password and level == wanted:
                # Already there (the cached scan was behind) and nothing
                # lowers it in this run: there is no level to set.
                hold_back = False
        if sends_password and level >= _SYSLOG_DEBUG_LEVEL:
            # Still in fields only when it is the wanted level, below 3.
            quiet = fields.pop("SysLog", str(_SYSLOG_QUIET_LEVEL))
            found = level
            # Three ways not to know that the level is low, told apart:
            # only the last leaves the adapter as it was found.
            state = ""
            if not push("SysLog", quiet):
                state = (
                    f"SysLog {quiet} was sent but not acknowledged: it "
                    f"was {found} and may be {quiet} now"
                )
            else:
                try:
                    level = _status_int(
                        session.command("Status 0"), "StatusLOG", "SysLog",
                        session.ip)
                except TasmotaAdapterError as exc:
                    state = (
                        f"SysLog {quiet} was acknowledged, but the level "
                        f"could not be read back ({exc}): it was {found} "
                        f"and is probably {quiet} now"
                    )
            if state or level >= _SYSLOG_DEBUG_LEVEL:
                report_failure(
                    "passwords",
                    "no password was sent: the adapter would log it to "
                    "syslog. " + (
                        state or
                        "Its SysLog level could not be lowered: it is "
                        f"still {level}"
                    ),
                )
                if state and quiet != str(wanted):
                    print(
                        f"  {host.hostname} ({session.ip}): SysLog may be "
                        f"left at {quiet}, not the wanted {wanted}: run "
                        "`tasmota scan`, then configure again",
                        file=sys.stderr,
                    )
                return False
        if hold_back:
            raise_syslog_to = str(wanted)
            syslog_now = str(level)
            if verbose:
                print(
                    f"    SysLog {wanted} is set last, after a restart "
                    f"(now {level})",
                    file=sys.stderr,
                )

    all_ok = True
    for name, value in fields.items():
        if name in _RESTARTING_FIELDS or name == _WEB_PASSWORD_FIELD:
            continue
        all_ok = push(name, value) and all_ok

    if _WEB_PASSWORD_FIELD in fields:
        if console is None:
            raise AssertionError("web password drift without a console target")
        if not push(_WEB_PASSWORD_FIELD, console.web_password):
            return fail()
        session.password_now_set()
        try:
            enforced = _password_enforced(session)
            session.command("Status 8")
        except TasmotaAdapterError as exc:
            report_failure("WebPassword ****", f"not accepted afterwards: {exc}")
            return fail()
        if not enforced:
            report_failure(
                "WebPassword ****",
                "the adapter still answers without a password",
            )
            return fail()
        if verbose:
            print("    Verified: WebPassword is enforced", file=sys.stderr)

    restarting = [name for name in _RESTARTING_FIELDS if name in fields]
    if raise_syslog_to is not None:
        try:
            boots_before = _counted_boots(session)
        except TasmotaAdapterError as exc:
            report_failure(
                f"SysLog {raise_syslog_to}",
                "nothing that restarts the adapter was sent: there is no "
                f"boot count to prove the restart by: {exc}",
            )
            return fail()
    for name in restarting:
        all_ok = push(name, fields[name]) and all_ok
    if not restarting:
        if raise_syslog_to is None:
            return all_ok
        if verbose:
            print("    Restarting the adapter to empty its log buffer",
                  file=sys.stderr)
        try:
            session.command("Restart 1")
        except TasmotaAdapterError as exc:
            report_failure("Restart 1", str(exc))
            return fail()

    try:
        back = _wait_for_adapter(session)
    except TasmotaAdapterError as exc:
        report_failure("restart", f"the adapter did not come back: {exc}")
        return fail()
    status = _parse_tasmota_status(back)
    try:
        still_enforced = (
            _password_enforced(session) if session.password_set else True
        )
    except TasmotaAdapterError as exc:
        report_failure("WebPassword ****", f"not checked after the restart: {exc}")
        return fail()
    for name in restarting:
        if name in _MASKED_FIELDS:
            continue  # cannot be read back
        after = str(status.get(_STATUS_KEYS[name], ""))
        if after != fields[name]:
            report_failure(
                f"{name} {fields[name]}",
                f"the adapter has {after!r} after its restart",
            )
            all_ok = False
    if not still_enforced:
        report_failure(
            "WebPassword ****", "no longer asked for after the restart",
        )
        all_ok = False
    if verbose and all_ok and restarting:
        print("    Verified: settings held across the restart", file=sys.stderr)

    if raise_syslog_to is not None:
        shown = f"SysLog {raise_syslog_to}"
        if verbose:
            print(
                "    Waiting until the adapter has been up for "
                f"{_BOOT_COUNTED_SECONDS} s: its boot count proves the restart",
                file=sys.stderr,
            )
        try:
            boots = _counted_boots(session, back)
        except TasmotaAdapterError as exc:
            report_failure(shown, f"restart not proven: {exc}")
            return fail()
        if boots <= boots_before:
            report_failure(
                shown,
                f"the adapter did not restart (boot count {boots}, and "
                f"{boots_before} before): its log buffer may still hold a "
                "password command",
            )
            return fail()
        if not push("SysLog", raise_syslog_to):
            return fail()
    return all_ok


def configure_all_tasmota_devices(
    hosts: list[Host],
    mqtt_config: MqttBrokerConfig,
    tasmota_config: TasmotaConfig,
    site: Site,
    all_hosts: list[Host],
    dry_run: bool = False,
    verbose: bool = False,
    force: bool = False,
) -> tuple[int, int]:
    """Push configuration to all Tasmota devices.

    Args:
        hosts: Hosts with tasmota_data attached.
        mqtt_config: HA Mosquitto broker connection (MqttHost/MqttPort).
        tasmota_config: Tasmota credential secret (derives MqttUser/MqttPassword).
        site: Site topology (VLAN definitions) for syslog target resolution.
        all_hosts: Full host list (the syslog sink is usually not a
            Tasmota device, so it is not in *hosts*).
        dry_run: If True, show changes without applying.
        verbose: Print progress to stderr.
        force: If True, apply HA-breaking changes (e.g. Topic rename).

    Returns:
        (success_count, fail_count) tuple.

    Raises:
        TargetResolutionError: a target does not resolve. Raised before
            the first device is touched.
    """
    targets = resolve_targets(hosts, all_hosts, site, tasmota_config)
    success = 0
    fail = 0
    for host in hosts:
        target = targets[host.hostname]
        ok = configure_tasmota_device(
            host, mqtt_config, tasmota_config, dry_run=dry_run, verbose=verbose,
            force=force, syslog=target.syslog, console=target.console,
            web_password=target.web_password,
        )
        if ok:
            success += 1
        else:
            fail += 1

    return success, fail
