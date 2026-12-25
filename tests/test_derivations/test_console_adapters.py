"""Tests for the console-adapter sheet marker and its contract."""

import pytest

from gdoc2netcfg.constraints.errors import Severity
from gdoc2netcfg.constraints.validators import validate_all, validate_console_adapters
from gdoc2netcfg.derivations.console_adapters import (
    console_adapter_for,
    console_adapters,
    find_console_problems,
    is_console_adapter,
)
from gdoc2netcfg.models.host import Host
from tests import console_adapters_fixture as fx


def _iot(*rows: str) -> str:
    return fx.IOT_HEADER + "".join(row + "\n" for row in rows)


def _summary(hosts):
    return [
        (e.name, e.adapter.hostname, e.wired.hostname, str(e.adapter.first_ipv4))
        for e in console_adapters(hosts)
    ]


class TestSiteHandling:
    """One sheet, three Site values, two sites."""

    def test_welland_sees_roam_and_welland_adapters(self):
        assert _summary(fx.hosts("welland")) == [
            ("desktop", "desktop-console.iot", "desktop", "10.1.90.42"),
            ("rpi5-8gb-portable", "rpi5-8gb-portable-console.iot",
             "rpi5-8gb-portable.iot", "10.1.90.41"),
        ]

    def test_monarto_sees_roam_and_monarto_adapters(self):
        assert _summary(fx.hosts("monarto")) == [
            ("rack-pi", "rack-pi-console.iot", "rack-pi", "10.2.90.43"),
            ("rpi5-8gb-portable", "rpi5-8gb-portable-console.iot",
             "rpi5-8gb-portable.iot", "10.2.90.41"),
        ]

    @pytest.mark.parametrize("site_name", ["welland", "monarto"])
    def test_the_whole_sheet_validates_at_each_site(self, site_name):
        records, hosts, inventory = fx.build(site_name)
        assert validate_all(records, hosts, inventory).violations == []

    def test_roam_adapter_of_a_single_site_machine_fails_at_the_other_site(self):
        # A roaming adapter is served at both sites, so the machine it is
        # wired to has to exist at both: 'desktop' is welland only.
        iot = _iot("lost-console,02:00:00:00:5a:60,10.X.90.60,,roam,desktop")
        assert find_console_problems(fx.hosts("welland", iot)) == []
        problems = find_console_problems(fx.hosts("monarto", iot))
        assert [(p.code, p.hostname) for p in problems] == [
            ("console_of_unresolved", "lost-console.iot"),
        ]
        assert "'desktop' is no host at this site" in problems[0].message


class TestMarker:
    def test_only_rows_with_the_cell_are_adapters(self):
        hosts = fx.hosts("welland")
        assert [h.hostname for h in hosts if is_console_adapter(h)] == [
            "rpi5-8gb-portable-console.iot", "desktop-console.iot",
        ]

    def test_blank_and_whitespace_cells_are_not_adapters(self):
        iot = _iot("thing,02:00:00:00:5a:61,10.1.90.61,,welland,   ")
        hosts = fx.hosts("welland", iot)
        assert not is_console_adapter(fx.by_hostname(hosts, "thing.iot"))
        assert console_adapters(hosts) == []

    def test_sheet_without_the_column_has_no_adapters(self):
        iot = ("Machine,MAC Address,IP,Interface,Site\n"
               "thing,02:00:00:00:5a:61,10.1.90.61,,welland\n")
        assert console_adapters(fx.hosts("welland", iot)) == []

    def test_cell_may_name_the_wired_host_by_hostname(self):
        iot = _iot(
            "pi,02:00:00:00:5a:62,10.1.90.62,,welland,",
            "pi-console,02:00:00:00:5a:63,10.1.90.63,,welland,pi.iot",
        )
        assert _summary(fx.hosts("welland", iot)) == [
            ("pi", "pi-console.iot", "pi.iot", "10.1.90.63"),
        ]

    def test_console_adapter_for(self):
        hosts = fx.hosts("welland")
        adapter = fx.by_hostname(hosts, "desktop-console.iot")
        entry = console_adapter_for(adapter, hosts)
        assert (entry.name, entry.wired.hostname) == ("desktop", "desktop")
        plug = fx.by_hostname(hosts, "au-plug-1.iot")
        assert console_adapter_for(plug, hosts) is None


class TestContract:
    def _codes(self, iot, site_name="welland"):
        return sorted(
            (p.code, p.hostname)
            for p in find_console_problems(fx.hosts(site_name, iot))
        )

    def test_unknown_machine(self):
        iot = _iot("a-console,02:00:00:00:5a:64,10.1.90.64,,welland,no-such-box")
        assert self._codes(iot) == [("console_of_unresolved", "a-console.iot")]

    def test_two_adapters_on_one_machine(self):
        iot = _iot(
            "a-console,02:00:00:00:5a:64,10.1.90.64,,welland,desktop",
            "b-console,02:00:00:00:5a:65,10.1.90.65,,welland,desktop",
        )
        assert self._codes(iot) == [
            ("console_of_duplicate", "a-console.iot"),
            ("console_of_duplicate", "b-console.iot"),
        ]

    def test_two_machines_under_one_console_name(self):
        # 'desktop' (Network sheet) and 'desktop.iot' are different hosts
        # with one machine name, so their consoles would share a name.
        iot = _iot(
            "desktop,02:00:00:00:5a:66,10.1.90.66,,welland,",
            "a-console,02:00:00:00:5a:64,10.1.90.64,,welland,desktop",
            "b-console,02:00:00:00:5a:65,10.1.90.65,,welland,desktop.iot",
        )
        assert self._codes(iot) == [
            ("console_name_collision", "a-console.iot"),
            ("console_name_collision", "b-console.iot"),
        ]

    def test_ambiguous_machine_name(self):
        # No host is called plain 'pi': it is the machine name of two, so
        # picking one would be a guess.
        hosts = fx.hosts(
            "welland",
            _iot("a-console,02:00:00:00:5a:64,10.1.90.64,,welland,pi"),
        )
        hosts += [
            Host(machine_name="pi", hostname="pi.int"),
            Host(machine_name="pi", hostname="bmc.pi", is_bmc=True),
        ]
        problems = find_console_problems(hosts)
        assert [p.code for p in problems] == ["console_of_unresolved"]
        assert "machine name of several hosts (bmc.pi, pi.int)" in problems[0].message

    def test_adapter_naming_itself(self):
        iot = _iot("a-console,02:00:00:00:5a:64,10.1.90.64,,welland,a-console")
        assert self._codes(iot) == [("console_of_self", "a-console.iot")]

    def test_marker_on_another_sheet(self):
        network = fx.NETWORK_CSV.replace(
            "Machine,MAC Address,IP,Interface,Site\n",
            "Machine,MAC Address,IP,Interface,Site,Console Of\n",
        ).replace(
            "desktop,02:00:00:00:0a:05,10.1.10.5,,welland\n",
            "desktop,02:00:00:00:0a:05,10.1.10.5,,welland,ten64\n",
        ).replace(",roam\n", ",roam,\n").replace(",monarto\n", ",monarto,\n")
        _records, hosts, _inv = fx.build("welland", _iot(), network)
        assert [(p.code, p.hostname) for p in find_console_problems(hosts)] == [
            ("console_of_wrong_sheet", "desktop"),
        ]

    @pytest.mark.parametrize("machine", ["bad_name", "x" * 33, "none"])
    def test_console_name_the_firmware_would_refuse(self, machine):
        iot = _iot(
            f"{machine},02:00:00:00:5a:67,10.1.90.67,,welland,",
            f"a-console,02:00:00:00:5a:64,10.1.90.64,,welland,{machine}",
        )
        assert self._codes(iot) == [("console_name_invalid", "a-console.iot")]

    def test_console_adapters_refuses_unvalidated_data(self):
        iot = _iot("a-console,02:00:00:00:5a:64,10.1.90.64,,welland,no-such-box")
        with pytest.raises(ValueError, match="a-console.iot.*no-such-box"):
            console_adapters(fx.hosts("welland", iot))


class TestValidator:
    def test_problems_are_errors(self):
        iot = _iot("a-console,02:00:00:00:5a:64,10.1.90.64,,welland,no-such-box")
        result = validate_console_adapters(fx.hosts("welland", iot))
        assert [(v.severity, v.code, v.record_id, v.field)
                for v in result.violations] == [
            (Severity.ERROR, "console_of_unresolved", "a-console.iot", "Console Of"),
        ]

    def test_validate_all_runs_it(self):
        iot = _iot(
            "a-console,02:00:00:00:5a:64,10.1.90.64,,welland,desktop",
            "b-console,02:00:00:00:5a:65,10.1.90.65,,welland,desktop",
        )
        records, hosts, inventory = fx.build("welland", iot)
        result = validate_all(records, hosts, inventory)
        assert result.has_errors
        assert {v.code for v in result.errors} == {"console_of_duplicate"}
