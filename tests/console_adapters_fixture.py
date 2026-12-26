"""Shared sheet data for the console-adapter tests.

Two sheets as the published CSVs would carry them, covering every Site
form an adapter row can take: ``roam`` with the ``10.X.`` placeholder (the
row is served at both sites, on each site's own addresses), ``welland``
only and ``monarto`` only. ``build(site_name)`` runs them through the real
parser, site filter and host builder, so the tests see exactly what
``generate`` and ``tasmota configure`` see at that site.
"""

from __future__ import annotations

from gdoc2netcfg.derivations.host_builder import build_hosts, build_inventory
from gdoc2netcfg.models.host import Host, NetworkInventory
from gdoc2netcfg.models.network import VLAN, Site
from gdoc2netcfg.sources.parser import parse_csv

NETWORK_CSV = """\
Machine,MAC Address,IP,Interface,Site
ten64,02:00:00:00:0a:01,10.X.10.1,br-int,roam
ten64,02:00:00:00:5a:01,10.X.90.1,br-iot,roam
desktop,02:00:00:00:0a:05,10.1.10.5,,welland
rack-pi,02:00:00:00:0a:06,10.2.10.6,,monarto
"""

IOT_HEADER = "Machine,MAC Address,IP,Interface,Site,Console Of\n"

IOT_ROWS = """\
rpi5-8gb-portable,02:00:00:00:5a:28,10.X.90.40,,roam,
rpi5-8gb-portable-console,02:00:00:00:5a:29,10.X.90.41,,roam,rpi5-8gb-portable
desktop-console,02:00:00:00:5a:2a,10.1.90.42,,welland,desktop
rack-pi-console,02:00:00:00:5a:2b,10.2.90.43,,monarto,rack-pi
au-plug-1,02:00:00:00:5a:32,10.X.90.50,,roam,
"""

IOT_CSV = IOT_HEADER + IOT_ROWS

SITE_OCTETS = {"welland": 1, "monarto": 2}


def site(name: str) -> Site:
    return Site(
        name=name,
        domain=f"{name}.mithis.com",
        site_octet=SITE_OCTETS[name],
        vlans={
            10: VLAN(id=10, name="int", subdomain="int", third_octets=(10,)),
            90: VLAN(id=90, name="iot", subdomain="iot", third_octets=(90,)),
        },
        network_subdomains={10: "int", 90: "iot"},
        all_sites=("welland", "monarto", "roam"),
    )


def build(
    site_name: str, iot_csv: str = IOT_CSV, network_csv: str = NETWORK_CSV,
):
    """(records, hosts, inventory) for one site, from the sheet text."""
    the_site = site(site_name)
    records = parse_csv(network_csv, "network") + parse_csv(iot_csv, "iot")
    hosts = build_hosts(records, the_site)
    return records, hosts, build_inventory(hosts, the_site)


def hosts(site_name: str, iot_csv: str = IOT_CSV) -> list[Host]:
    return build(site_name, iot_csv)[1]


def inventory(site_name: str, iot_csv: str = IOT_CSV) -> NetworkInventory:
    return build(site_name, iot_csv)[2]


def by_hostname(host_list: list[Host], hostname: str) -> Host:
    return next(h for h in host_list if h.hostname == hostname)
