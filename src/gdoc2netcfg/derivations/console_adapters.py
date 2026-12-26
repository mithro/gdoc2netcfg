"""ESP32 serial-console adapters: which host carries whose console.

An adapter is a Tasmota ESP32-C3 (firmware: mithro/esp32-to-uart) wired to
another machine's serial port. It serves that console on TCP 4001 and sends
each line by syslog. One IoT-sheet row describes an adapter; its
``Console Of`` cell names the machine it is wired to.

Pure. ``find_console_problems`` is the sheet contract (run by
``constraints.validators.validate_console_adapters`` at fetch);
``console_adapters`` is what the conserver generator and ``tasmota
configure`` consume, and raises on anything validation should have refused.

The console is named after the wired machine (its ``machine_name``), which
is the conserver console name and the adapter's ``ConName`` (the host name
on the console's syslog lines).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from gdoc2netcfg.models.host import Host

#: Sheet column that marks a row as a console adapter.
CONSOLE_OF_COLUMN = "Console Of"

#: The only sheet whose hosts ``tasmota scan``/``configure`` manage.
ADAPTER_SHEET_TYPE = "IoT"

#: What the firmware's ``ConName`` accepts: letters, digits, dot and dash,
#: at most 32 characters (``char name[33]``). The leading character is
#: narrowed to a letter or digit so the name is also a plain conserver word.
_CONSOLE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,31}")

#: ``ConName none`` resets the setting to the adapter's own host name.
_RESERVED_NAMES = frozenset({"none"})


@dataclass(frozen=True)
class ConsoleAdapter:
    """One adapter and the machine whose console it carries.

    Attributes:
        adapter: The adapter's own host (the IoT-sheet row).
        wired: The host named by the row's ``Console Of`` cell.
        name: Console name: the wired host's ``machine_name``.
    """

    adapter: Host
    wired: Host
    name: str


@dataclass(frozen=True)
class ConsoleProblem:
    """A ``Console Of`` cell the sheet contract refuses."""

    code: str
    hostname: str  # the adapter's hostname
    message: str


def console_of(host: Host) -> str:
    """The stripped ``Console Of`` cell; empty for a host that is no adapter."""
    return host.extra.get(CONSOLE_OF_COLUMN, "").strip()


def is_console_adapter(host: Host) -> bool:
    """True when the host's row marks it as a console adapter."""
    return bool(console_of(host))


def _resolve_wired(value: str, hosts: list[Host]) -> tuple[Host | None, str]:
    """The host *value* names, or (None, why not).

    An exact hostname wins (``desktop``, ``rpi5.iot``, ``bmc.big-storage``);
    otherwise the value must be the machine name of exactly one host.
    """
    by_hostname = [h for h in hosts if h.hostname == value]
    if len(by_hostname) == 1:
        return by_hostname[0], ""
    if len(by_hostname) > 1:
        return None, f"{value!r} is the hostname of {len(by_hostname)} hosts"
    by_machine = [h for h in hosts if h.machine_name == value]
    if len(by_machine) == 1:
        return by_machine[0], ""
    if not by_machine:
        return None, f"{value!r} is no host at this site"
    names = ", ".join(sorted(h.hostname for h in by_machine))
    return None, (
        f"{value!r} is the machine name of several hosts ({names}): "
        "write the hostname of the one that is wired"
    )


def _scan(hosts: list[Host]) -> tuple[list[ConsoleAdapter], list[ConsoleProblem]]:
    """Every adapter that resolves cleanly, and every problem found."""
    adapters: list[ConsoleAdapter] = []
    problems: list[ConsoleProblem] = []

    def problem(code: str, host: Host, message: str) -> None:
        problems.append(ConsoleProblem(code, host.hostname, message))

    for host in hosts:
        value = console_of(host)
        if not value:
            continue
        if host.sheet_type != ADAPTER_SHEET_TYPE:
            problem(
                "console_of_wrong_sheet", host,
                f"{CONSOLE_OF_COLUMN} {value!r} is set on a "
                f"{host.sheet_type}-sheet row; console adapters are Tasmota "
                f"devices and belong on the {ADAPTER_SHEET_TYPE} sheet",
            )
            continue
        wired, why = _resolve_wired(value, hosts)
        if wired is None:
            problem(
                "console_of_unresolved", host,
                f"{CONSOLE_OF_COLUMN}: {why}",
            )
            continue
        if wired is host:
            problem(
                "console_of_self", host,
                f"{CONSOLE_OF_COLUMN} {value!r} names the adapter itself",
            )
            continue
        name = wired.machine_name
        if not _CONSOLE_NAME_RE.fullmatch(name) or name.lower() in _RESERVED_NAMES:
            problem(
                "console_name_invalid", host,
                f"console name {name!r} (machine name of {wired.hostname}) "
                "is not usable as the adapter's ConName: letters, digits, "
                "dot and dash only, at most 32 characters, not 'none'",
            )
            continue
        adapters.append(ConsoleAdapter(adapter=host, wired=wired, name=name))

    # Two adapters on one machine, then two machines under one console name.
    by_wired: dict[str, list[ConsoleAdapter]] = {}
    for entry in adapters:
        by_wired.setdefault(entry.wired.hostname, []).append(entry)
    by_name: dict[str, list[ConsoleAdapter]] = {}
    for entry in adapters:
        by_name.setdefault(entry.name.lower(), []).append(entry)

    rejected: set[str] = set()
    for wired_hostname, entries in by_wired.items():
        if len(entries) < 2:
            continue
        names = ", ".join(sorted(e.adapter.hostname for e in entries))
        for entry in entries:
            rejected.add(entry.adapter.hostname)
            problem(
                "console_of_duplicate", entry.adapter,
                f"{wired_hostname} is claimed by several console adapters "
                f"({names}); one machine has one console",
            )
    for entries in by_name.values():
        if len({e.wired.hostname for e in entries}) < 2:
            continue
        detail = ", ".join(sorted(
            f"{e.adapter.hostname} -> {e.wired.hostname}" for e in entries
        ))
        for entry in entries:
            rejected.add(entry.adapter.hostname)
            problem(
                "console_name_collision", entry.adapter,
                f"console name {entry.name!r} would be used for different "
                f"machines ({detail})",
            )

    clean = [e for e in adapters if e.adapter.hostname not in rejected]
    return clean, problems


def find_console_problems(hosts: list[Host]) -> list[ConsoleProblem]:
    """Every ``Console Of`` cell that breaks the sheet contract."""
    return _scan(hosts)[1]


def console_adapters(hosts: list[Host]) -> list[ConsoleAdapter]:
    """This site's console adapters, sorted by console name.

    Raises:
        ValueError: on any problem ``find_console_problems`` reports.
            Validation refuses such a sheet at fetch, so reaching this
            means unvalidated data (``generate --force``): never emit a
            console for it.
    """
    adapters, problems = _scan(hosts)
    if problems:
        raise ValueError(
            "console adapters: "
            + "; ".join(f"{p.hostname}: {p.message}" for p in problems)
        )
    return sorted(adapters, key=lambda e: e.name)


def console_adapter_for(host: Host, hosts: list[Host]) -> ConsoleAdapter | None:
    """The adapter entry for *host*, or None when it is not an adapter."""
    if not is_console_adapter(host):
        return None
    for entry in console_adapters(hosts):
        if entry.adapter is host:
            return entry
    raise AssertionError(
        f"{host.hostname}: marked as a console adapter but not resolved"
    )
