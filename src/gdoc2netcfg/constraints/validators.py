"""Constraint predicates organized by scope.

Field Constraints — run on raw DeviceRecords after Source.
Record Constraints — run on Hosts after Field Derivations.
Cross-Record Constraints — run on NetworkInventory after Aggregate Derivations.
"""

from __future__ import annotations

import ipaddress
import re

from gdoc2netcfg.constraints.errors import (
    ConstraintViolation,
    Severity,
    ValidationResult,
)
from gdoc2netcfg.derivations.ipv6 import ipv4_to_ipv6_list
from gdoc2netcfg.derivations.vlan import ip_to_vlan_id
from gdoc2netcfg.models.addressing import IPv4Address, MACAddress
from gdoc2netcfg.models.host import Host, NetworkInventory
from gdoc2netcfg.models.network import Site
from gdoc2netcfg.sources.parser import DeviceRecord

_DHCP_NAME_RE = re.compile(r'^[a-z0-9.\-_]+$')


# ---------------------------------------------------------------------------
# Field Constraints (on raw DeviceRecords)
# ---------------------------------------------------------------------------

def validate_field_constraints(
    records: list[DeviceRecord], site: Site,
) -> ValidationResult:
    """Validate field-level constraints on raw device records.

    Checks:
    - MAC address must be present on every interface row (machine + IP),
      unless the MAC cell says ``none`` (DNS_ONLY_MARKER: a deliberately
      DNS-only interface) or the row is a cross-reference of a MAC'd row
      on the same IP.  ERROR — fetch refuses to cache the sheet set.
    - Machine name must be present (WARNING)
    - IP address must be present (WARNING)

    Every site's rows are checked, so either site's fetch refuses a
    contract-breaking sheet.  For this site's rows the cross-reference
    exemption is judged exactly as build_hosts judges it: over this site's
    records with 'X' resolved (#84 C).  Unresolved, an owner at another
    site exempted a row this site then built as a MAC-less host, and an
    owner spelled 10.1.* failed to exempt a 10.X.* cross-reference.
    Another site's rows keep the unresolved, all-records view; that
    site's own run applies its exact rule.
    """
    from gdoc2netcfg.derivations.host_builder import macced_ips
    from gdoc2netcfg.derivations.ip_remap import (
        filter_and_resolve_records,
        is_record_for_site,
        resolve_site_ip,
    )
    from gdoc2netcfg.sources.parser import DNS_ONLY_MARKER

    result = ValidationResult()
    claimed_anywhere = macced_ips(records)
    claimed_here = macced_ips(filter_and_resolve_records(records, site))

    def is_cross_reference(record: DeviceRecord) -> bool:
        if is_record_for_site(record, site):
            return resolve_site_ip(record.ip, site.site_octet) in claimed_here
        return record.ip in claimed_anywhere

    for record in records:
        record_id = f"{record.sheet_name}:{record.row_number}"

        if not record.mac_address and not record.dns_only:
            is_interface_row = bool(record.machine and record.ip)
            if is_interface_row and is_cross_reference(record):
                pass  # cross-reference row; host_builder skips it
            elif is_interface_row:
                result.add(ConstraintViolation(
                    severity=Severity.ERROR,
                    code="missing_mac",
                    message=(
                        f"No MAC address (machine={record.machine!r}, "
                        f"interface={record.interface!r}, ip={record.ip!r}); "
                        f"record the MAC, or put '{DNS_ONLY_MARKER}' in the "
                        f"MAC cell for a deliberately DNS-only interface"
                    ),
                    record_id=record_id,
                    field="mac_address",
                ))
            else:
                result.add(ConstraintViolation(
                    severity=Severity.WARNING,
                    code="missing_mac",
                    message=f"No MAC address (machine={record.machine!r})",
                    record_id=record_id,
                    field="mac_address",
                ))

        if not record.machine:
            result.add(ConstraintViolation(
                severity=Severity.WARNING,
                code="missing_machine",
                message=f"No machine name (ip={record.ip!r})",
                record_id=record_id,
                field="machine",
            ))

        if not record.ip:
            result.add(ConstraintViolation(
                severity=Severity.WARNING,
                code="missing_ip",
                message=f"No IP address (machine={record.machine!r})",
                record_id=record_id,
                field="ip",
            ))

    return result


# ---------------------------------------------------------------------------
# IPv6 Consistency Constraints (spreadsheet vs algorithmic derivation)
# ---------------------------------------------------------------------------

def _site_ipv4_records(
    records: list[DeviceRecord], site: Site,
) -> list[tuple[DeviceRecord, IPv4Address]]:
    """This site's records with an IP, 'X' resolved, paired with the IPv4.

    The same filter_and_resolve_records view build_hosts uses.  A record
    whose resolved IP does not parse is left out.
    """
    from gdoc2netcfg.derivations.ip_remap import filter_and_resolve_records

    pairs: list[tuple[DeviceRecord, IPv4Address]] = []
    for record in filter_and_resolve_records(records, site):
        if not record.ip:
            continue
        try:
            pairs.append((record, IPv4Address(record.ip)))
        except ValueError:
            continue
    return pairs


def _same_ipv6(a: str, b: str) -> bool:
    """Equal as IPv6 addresses (the cells are free text: ::0181 == ::181)."""
    try:
        return ipaddress.IPv6Address(a) == ipaddress.IPv6Address(b)
    except ValueError:
        return a == b


def validate_ipv6_consistency(
    records: list[DeviceRecord], site: Site
) -> ValidationResult:
    """Validate that explicit IPv6 addresses in the spreadsheet match
    the algorithmic derivation from IPv4.

    For each record with 'IPv6 A', 'IPv6 B', etc. columns, computes the
    expected IPv6 from the IPv4 address and checks for mismatches.

    Runs on this site's records with 'X' resolved (in the IPv4 and in the
    IPv6 cells), exactly what build_hosts builds from: before, every
    10.X.* row failed IPv4Address() and was skipped, so no multi-site
    device was ever checked (#84 B).  Other sites' rows are judged by
    their own site's run.
    """
    result = ValidationResult()

    for record, ipv4 in _site_ipv4_records(records, site):
        record_id = f"{record.sheet_name}:{record.row_number}"

        # Compute expected IPv6 addresses from algorithm
        expected = ipv4_to_ipv6_list(ipv4, site.active_ipv6_prefixes)
        expected_by_prefix = {addr.prefix: addr.address for addr in expected}

        for key, value in record.extra.items():
            if not key.startswith("IPv6 "):
                continue
            value = value.strip().replace("X", str(site.site_octet))
            if not value:
                continue

            # Find which prefix this address belongs to
            matched_prefix = None
            for prefix in site.ipv6_prefixes:
                if value.startswith(prefix.prefix):
                    matched_prefix = prefix
                    break

            if matched_prefix is None:
                result.add(ConstraintViolation(
                    severity=Severity.WARNING,
                    code="ipv6_unknown_prefix",
                    message=(
                        f"IPv6 address {value} ({key}) does not match any "
                        f"known prefix (machine={record.machine!r}, "
                        f"iface={record.interface!r})"
                    ),
                    record_id=record_id,
                    field=key,
                ))
                continue

            if not matched_prefix.enabled:
                # Disabled prefix — skip validation but don't warn
                continue

            algo_addr = expected_by_prefix.get(matched_prefix.prefix)
            if algo_addr is None:
                # Algorithm couldn't derive an address (non-10.x IP)
                # but spreadsheet has one — that's notable
                result.add(ConstraintViolation(
                    severity=Severity.WARNING,
                    code="ipv6_no_algorithmic",
                    message=(
                        f"Spreadsheet has {key}={value} but IPv4 {record.ip} "
                        f"has no algorithmic IPv6 mapping "
                        f"(machine={record.machine!r}, "
                        f"iface={record.interface!r})"
                    ),
                    record_id=record_id,
                    field=key,
                ))
            elif not _same_ipv6(algo_addr, value):
                result.add(ConstraintViolation(
                    severity=Severity.ERROR,
                    code="ipv6_mismatch",
                    message=(
                        f"IPv6 mismatch for {key}: spreadsheet has {value}, "
                        f"algorithm expects {algo_addr} "
                        f"(machine={record.machine!r}, "
                        f"iface={record.interface!r})"
                    ),
                    record_id=record_id,
                    field=key,
                ))

    return result


# ---------------------------------------------------------------------------
# Record Constraints (on Hosts after derivations)
# ---------------------------------------------------------------------------

def validate_record_constraints(hosts: list[Host], site: Site) -> ValidationResult:
    """Validate record-level constraints on derived Host objects.

    Checks:
    - DHCP names must match [a-z0-9.\\-_]+ pattern
    - BMC hosts must be on Network Management network (e.g. 10.1.5.X)
      unless they are on a global VLAN (e.g. 10.41.X.X)
    - Global-VLAN BMCs must be on the 10.X.1.X subnet
    """
    result = ValidationResult()

    # Derive the management network prefix from the site config
    net_prefix = site.ip_prefix_for_vlan("net")

    for host in hosts:
        for iface in host.interfaces:
            # DHCP name validation
            if iface.dhcp_name and not _DHCP_NAME_RE.match(iface.dhcp_name):
                result.add(ConstraintViolation(
                    severity=Severity.ERROR,
                    code="invalid_dhcp_name",
                    message=(
                        f"Invalid characters in DHCP name: {iface.dhcp_name!r} "
                        f"(host={host.hostname})"
                    ),
                    record_id=host.hostname,
                    field="dhcp_name",
                ))

            # BMC placement validation.  Keyed on host.is_bmc: build_hosts
            # splits each BMC row into its own host and strips the
            # interface name, so iface.name never says "bmc" (#84 A).
            if host.is_bmc:
                ip_str = str(iface.ipv4)
                a, b, c, d = iface.ipv4.octets

                # Check if BMC is on a global VLAN (second octet != site_octet)
                is_on_global_vlan = a == 10 and any(
                    v.is_global and b == v.id
                    for v in site.vlans.values()
                )

                if is_on_global_vlan:
                    # Global-VLAN BMC: must be on 10.X.1.X subnet
                    if c != 1:
                        result.add(ConstraintViolation(
                            severity=Severity.ERROR,
                            code="bmc_wrong_subnet",
                            message=(
                                f"Test-hardware BMC must be on 10.X.1.X subnet! "
                                f"{iface.dhcp_name} has IP {ip_str}, expected 10.{b}.1.X"
                            ),
                            record_id=host.hostname,
                            field="ip",
                        ))
                elif net_prefix and not ip_str.startswith(net_prefix):
                    # Regular BMC: must be on Network Management
                    result.add(ConstraintViolation(
                        severity=Severity.ERROR,
                        code="bmc_not_management",
                        message=(
                            f"BMC not on Network Management network! "
                            f"{iface.dhcp_name} has IP {ip_str}, expected {net_prefix}X"
                        ),
                        record_id=host.hostname,
                        field="ip",
                    ))

    return result


# ---------------------------------------------------------------------------
# Cross-Record Constraints (on NetworkInventory)
# ---------------------------------------------------------------------------

#: The sheet_types of a cross-sheet mirror: an IP Allocation (Network)
#: row and its wifi-tab formula copy.
_MIRROR_SHEET_TYPES = frozenset({"Network", "WiFi"})


def _is_cross_sheet_mirror(
    macs: list[tuple[MACAddress, str]],
    ip_str: str,
    mac_to_hosts: dict[str, list[Host]],
    ip_hostnames: set[str],
) -> bool:
    """Is this IP's MAC collision a deliberate cross-sheet mirror?

    A mirror is an IP Allocation row and a wifi-tab formula row recording
    the SAME device twice under two hostnames (e.g. "wisp" from the
    Network sheet, "wisp.wifi" from the WiFi sheet) — permanent by design,
    not a data-entry error. It holds when every colliding record for this
    IP pairs the identical MAC, and the owning hosts — restricted to hosts
    that actually own an interface with that MAC on THIS ip_str, not
    merely hosts that share the MAC via some other IP — share one
    machine_name with exactly one owner per sheet_type (equivalently: as
    many distinct hostnames as distinct sheet_types).

    The per-sheet_type-one-owner requirement is what makes this
    "cross-sheet" and excludes a same-sheet machine_name split, e.g. a BMC
    row sharing machine_name with its parent (both sheet_type "Network",
    see CLAUDE.md 'BMC Handling') — a copy-paste error giving a BMC its
    parent's exact MAC+IP must still error, even when an unrelated
    genuine mirror also happens to exist for the same machine_name+IP.

    The per-IP restriction (rather than a MAC-global owner lookup) avoids
    two failure modes: a genuine same-IP duplicate getting masked by an
    unrelated host that merely reuses the MAC elsewhere, and a genuine
    same-IP mirror getting wrongly rejected by such an unrelated host.

    Two further requirements keep the carve-out to exactly that pair:

    - *ip_hostnames* (the hosts on ip_str the caller judges: every host
      for the DNS-level check, the MAC'd ones for the DHCP-level one) must
      be the mirror's hosts and nothing else.  *macs* comes from
      ip_to_macs, which omits DNS-only interfaces, so without this a
      MAC-less third host on a mirror's IP was waved through.
    - The pair is one Network-sheet host and one WiFi-sheet host, as
      CLAUDE.md defines the mirrors (and the rsyslog generator assumes):
      an IoT + WiFi copy of one MAC+IP is a copy-paste error.
    """
    unique_macs = {str(mac) for mac, _ in macs}
    if len(unique_macs) != 1:
        return False

    # Host isn't hashable (mutable dataclass with list fields), so dedupe
    # by identity rather than using a set[Host].
    owning_hosts: dict[int, Host] = {}
    for mac_str in unique_macs:
        for host in mac_to_hosts.get(mac_str, []):
            if any(
                str(iface.mac) == mac_str and str(iface.ipv4) == ip_str
                for iface in host.interfaces
            ):
                owning_hosts[id(host)] = host

    hostnames = {h.hostname for h in owning_hosts.values()}
    machine_names = {h.machine_name for h in owning_hosts.values()}
    sheet_types = {h.sheet_type for h in owning_hosts.values()}
    return (
        len(machine_names) == 1
        and sheet_types == _MIRROR_SHEET_TYPES
        and len(hostnames) == len(sheet_types)
        and hostnames == ip_hostnames
    )


def validate_cross_record_constraints(inventory: NetworkInventory) -> ValidationResult:
    """Validate cross-record constraints on the full inventory.

    Checks:
    - MAC address must not be assigned to multiple different IPs
    - IP address uniqueness: multiple MACs on the same non-roaming IP are
      allowed only when (a) all MACs belong to one host (e.g. a puck's
      wan+lan interfaces sharing one fixed IP), or (b) the collision is a
      deliberate cross-sheet mirror — see _is_cross_sheet_mirror() for the
      exact predicate. Multiple MACs are always allowed in the roaming
      range.
    """
    result = ValidationResult()

    # Derive roaming prefix from site config
    roam_prefix = inventory.site.ip_prefix_for_vlan("roam")

    # MAC → IP uniqueness (DNS-only interfaces have no MAC to collide)
    mac_to_ips: dict[str, list[tuple[str, str]]] = {}  # mac → [(ip, dhcp_name)]
    for host in inventory.hosts:
        for iface in host.interfaces:
            if iface.mac is None:
                continue
            mac_str = str(iface.mac)
            ip_str = str(iface.ipv4)
            if mac_str not in mac_to_ips:
                mac_to_ips[mac_str] = []
            mac_to_ips[mac_str].append((ip_str, iface.dhcp_name))

    for mac, entries in mac_to_ips.items():
        unique_ips = set(ip for ip, _ in entries)
        if len(unique_ips) > 1:
            ip_list = ", ".join(f"{ip} ({name})" for ip, name in entries)
            result.add(ConstraintViolation(
                severity=Severity.ERROR,
                code="mac_duplicate_ip",
                message=f"MAC {mac} assigned to multiple IPs: {ip_list}",
                record_id=mac,
                field="mac_address",
            ))

    # mac → hosts that own an interface with this MAC (normally exactly
    # one, but a sheet copy-paste error can list the same MAC on two
    # different hosts — track the full list, not last-writer-wins, so the
    # collision is visible to the checks below).
    mac_to_hosts: dict[str, list[Host]] = {}
    for host in inventory.hosts:
        for iface in host.interfaces:
            mac_to_hosts.setdefault(str(iface.mac), []).append(host)

    # ip → every host with an interface on it (ip_to_hosts), and the hosts
    # with a MAC'd interface on it (ip_to_macced_hosts).  The mirror
    # carve-out must see exactly the pair on the IP: the DHCP-level check
    # below judges the MAC'd owners, the DNS-level one every owner.
    ip_to_hosts: dict[str, set[str]] = {}
    ip_to_macced_hosts: dict[str, set[str]] = {}
    for host in inventory.hosts:
        for iface in host.interfaces:
            ip_to_hosts.setdefault(str(iface.ipv4), set()).add(host.hostname)
            if iface.mac is not None:
                ip_to_macced_hosts.setdefault(
                    str(iface.ipv4), set()).add(host.hostname)

    # Multiple MACs per IP: allowed in the roaming range, or when all MACs
    # belong to one host (e.g. a multi-port endpoint like a puck's wan+lan
    # interfaces sharing one fixed IP — this owner check stays MAC-global,
    # matching a host across all its interfaces regardless of IP), or when
    # the collision is a deliberate cross-sheet mirror (per-IP owners only
    # — see _is_cross_sheet_mirror()).
    for ip_str, macs in inventory.ip_to_macs.items():
        is_roaming = roam_prefix and ip_str.startswith(roam_prefix)
        if len(macs) <= 1 or is_roaming:
            continue
        owning_hostnames: set[str] = set()
        has_unowned_mac = False
        for mac, _ in macs:
            hosts = mac_to_hosts.get(str(mac))
            if not hosts:
                has_unowned_mac = True
            else:
                owning_hostnames.update(h.hostname for h in hosts)
        if not has_unowned_mac and len(owning_hostnames) == 1:
            continue
        if _is_cross_sheet_mirror(
            macs, ip_str, mac_to_hosts,
            ip_to_macced_hosts.get(ip_str, set()),
        ):
            continue
        mac_list = ", ".join(f"{mac} ({name})" for mac, name in macs)
        result.add(ConstraintViolation(
            severity=Severity.ERROR,
            code="ip_multiple_macs",
            message=(
                f"Multiple MACs for non-roaming IP {ip_str}: {mac_list}"
            ),
            record_id=ip_str,
            field="ip",
        ))

    # Cross-host IP sharing (DNS-level, MAC-independent): the same IPv4 on
    # two different hosts is always a data error — this catches stale rows
    # (e.g. a replaced switch's old row keeping the new switch's address)
    # even when one side has no MAC and so dodges the DHCP-keyed checks.
    # No roaming-range exemption here: ip_multiple_macs lets one roaming
    # device's wired+wifi MACs share its address, but two different hosts
    # on one roam IP is an error too (decision 2026-10-22; the rsyslog
    # generator relies on no cross-host shared IP but the mirrors).
    for ip_str, hostnames in sorted(ip_to_hosts.items()):
        # Same cross-sheet-mirror carve-out as ip_multiple_macs: an IP
        # Allocation row and its wifi-tab formula row share one MAC+IP by
        # design. A MAC-less duplicate never qualifies: the predicate
        # requires the IP's hosts to be exactly the MAC'd mirror pair, so
        # a DNS-only host on the IP (alone or beside a genuine mirror) and
        # the stale-row cases this check exists for still error.
        if _is_cross_sheet_mirror(
            inventory.ip_to_macs.get(ip_str, []), ip_str, mac_to_hosts,
            hostnames,
        ):
            continue
        if len(hostnames) > 1:
            result.add(ConstraintViolation(
                severity=Severity.ERROR,
                code="ip_multiple_hosts",
                message=(
                    f"IP {ip_str} assigned to multiple hosts: "
                    f"{', '.join(sorted(hostnames))}"
                ),
                record_id=ip_str,
                field="ip",
            ))

    # Cross-host IPv6 sharing: explicit 'IPv6 A' cells are unioned with the
    # derived address, so an explicit ::181 on one host can collide with
    # another host's derived ::181 while every IPv4 stays unique. Keyed on
    # the exploded form — the cells are free text (::0181 == ::181).
    # Colliding interfaces that all share ONE IPv4 are left to the IPv4
    # check above, which already errors or applies the mirror carve-out;
    # only collisions across distinct IPv4s are reported here.
    v6_owners: dict[str, list[tuple[str, str]]] = {}  # exploded → [(host, ipv4)]
    v6_display: dict[str, str] = {}
    for host in inventory.hosts:
        for iface in host.interfaces:
            for addr in iface.ipv6_addresses:
                key = addr.exploded
                v6_display.setdefault(
                    key, str(ipaddress.IPv6Address(addr.address)))
                v6_owners.setdefault(key, []).append(
                    (host.hostname, str(iface.ipv4)))
    for key, owners in sorted(v6_owners.items()):
        if len({hostname for hostname, _ in owners}) <= 1:
            continue
        if len({ipv4 for _, ipv4 in owners}) == 1:
            continue
        owner_list = ", ".join(
            f"{hostname} ({ipv4})" for hostname, ipv4 in sorted(set(owners)))
        result.add(ConstraintViolation(
            severity=Severity.ERROR,
            code="ipv6_multiple_hosts",
            message=(
                f"IPv6 {v6_display[key]} assigned to multiple hosts: "
                f"{owner_list}"
            ),
            record_id=v6_display[key],
            field="ipv6",
        ))

    return result


def validate_vlan_consistency(
    records: list[DeviceRecord], site: Site
) -> ValidationResult:
    """Validate that the spreadsheet VLAN column matches the IP-derived VLAN.

    For each record with a 'VLAN' extra column, derives the expected VLAN
    from the IP address and checks for mismatches. Skips non-numeric VLAN
    values (e.g. 'N/A', 'Q', empty).

    Runs on this site's records with 'X' resolved, like
    validate_ipv6_consistency (#84 B).
    """
    result = ValidationResult()

    for record, ipv4 in _site_ipv4_records(records, site):
        vlan_str = record.extra.get("VLAN", "").strip()
        if not vlan_str:
            continue

        # Skip non-numeric VLAN values
        try:
            sheet_vlan = int(vlan_str)
        except ValueError:
            continue

        record_id = f"{record.sheet_name}:{record.row_number}"

        derived_vlan = ip_to_vlan_id(ipv4, site)
        if derived_vlan is not None and derived_vlan != sheet_vlan:
            result.add(ConstraintViolation(
                severity=Severity.ERROR,
                code="vlan_mismatch",
                message=(
                    f"VLAN mismatch: spreadsheet says VLAN {sheet_vlan}, "
                    f"IP {record.ip} maps to VLAN {derived_vlan} "
                    f"(machine={record.machine!r}, iface={record.interface!r})"
                ),
                record_id=record_id,
                field="VLAN",
            ))

    return result


_LOCATION_KEYS = ("Physical Location", "Location")


def _record_location(record: DeviceRecord) -> str:
    for key in _LOCATION_KEYS:
        val = record.extra.get(key)
        if val:
            return val
    return ""


def validate_locations(records: list[DeviceRecord]) -> ValidationResult:
    """Confusable location spellings are an ERROR to reconcile (sheet contract).

    Two cells that normalise to one key but differ in raw form (e.g.
    ``Sound Proof Rack`` vs ``Soundproof Rack``) name one place two ways; the
    location hierarchy cannot group them, so the fix is to make them identical.
    Detection only — the raw values are never silently merged.
    """
    from gdoc2netcfg.utils.location import location_key, parse_location_path

    result = ValidationResult()
    by_key: dict[str, set[str]] = {}
    first_seen: dict[str, DeviceRecord] = {}
    for r in records:
        loc = _record_location(r)
        if not loc:
            continue
        key = location_key(loc)
        if not key:
            continue
        # Compare the CANONICAL hierarchy path the renderer actually groups by
        # (parse_location_path strips each segment), not the raw cell — else a
        # value differing only in leading/trailing/separator whitespace is
        # flagged as confusable and blocks generate, while the tree groups them
        # as one. Only genuinely distinct parsed paths under a shared key remain.
        canon = " - ".join(parse_location_path(loc))
        by_key.setdefault(key, set()).add(canon)
        first_seen.setdefault(key, r)

    for key, raws in by_key.items():
        if len(raws) > 1:
            r = first_seen[key]
            result.add(ConstraintViolation(
                severity=Severity.ERROR,
                code="location_confusable",
                message=("Confusable location spellings for one place: "
                         + ", ".join(sorted(repr(x) for x in raws))
                         + " — make them identical"),
                record_id=f"{r.sheet_name}:{r.row_number}",
                field="Location",
            ))
    return result


def validate_sites(records: list[DeviceRecord], site: Site) -> ValidationResult:
    """Every device row must carry a Site value known to the Sites sheet.

    A blank Site (site_missing) or a value not in the Sites sheet
    (site_unknown) is an ERROR, the same as other sheet-contract problems —
    the graceful replacement for the former hard ValueError in ip_remap, which
    crashed the whole run (and the daemon) on the first bad cell. Rows without
    a machine name (spacers/section headers) are skipped: they never become
    hosts and often carry section labels in the Site column.

    Runs on the UNFILTERED record set (every sheet, every site), because an
    unrecognised value is dropped by per-site filtering at *every* site — so
    only a pre-filter check catches it before it silently vanishes.

    Gated on ``site.all_sites`` (the Sites sheet): with no Sites sheet
    configured, all_sites is empty and site validation is skipped entirely —
    the documented historical opt-out (see cli.main._enrich_all_sites_from_sheet
    and the former ip_remap guard). Production always has a non-empty Sites
    sheet (an empty configured one is already a hard error), so the mandatory
    Site rule is in full force there.
    """
    result = ValidationResult()
    if not site.all_sites:
        return result
    for r in records:
        if not getattr(r, "machine", ""):
            continue
        if not r.site:
            result.add(ConstraintViolation(
                severity=Severity.ERROR, code="site_missing",
                message="device row has no Site value",
                record_id=f"{r.sheet_name}:{r.row_number}", field="Site"))
        elif r.site.lower() not in site.all_sites:
            result.add(ConstraintViolation(
                severity=Severity.ERROR, code="site_unknown",
                message=(f"Site {r.site!r} is not a known site; valid: "
                         + ", ".join(site.all_sites)),
                record_id=f"{r.sheet_name}:{r.row_number}", field="Site"))
    return result


def validate_controls(
    records: list[DeviceRecord],
    hosts: list[Host],
    site: Site,
) -> ValidationResult:
    """Every Controls target must resolve to a known node (ERROR, sheet contract).

    The power topology treats an IoT/Zigbee ``Controls`` cell as power-delivery
    edges; a value that names no host, plug, or declared infra node is a
    data-entry error that would otherwise surface only as a silent gap.
    """
    from gdoc2netcfg.supplements.power_topology import NameResolver
    from gdoc2netcfg.utils.controls import appliance_name, parse_controls_cell

    result = ValidationResult()
    node_ids = {r.machine for r in records if getattr(r, "machine", "")}
    for h in hosts:
        node_ids.add(h.machine_name)
        node_ids.add(h.hostname)
    resolver = NameResolver(node_ids, site.domain)

    for r in records:
        for raw in parse_controls_cell(r.extra.get("Controls", "")):
            if appliance_name(raw) is not None:
                continue  # a declared non-network appliance load; always valid
            if resolver.resolve(raw) is None:
                result.add(ConstraintViolation(
                    severity=Severity.ERROR,
                    code="controls_unresolved",
                    message=(f"Controls target {raw!r} (from {r.machine!r}) "
                             f"matches no known host/plug/infra node"),
                    record_id=f"{r.sheet_name}:{r.row_number}",
                    field="Controls",
                ))
    return result


def validate_console_adapters(hosts: list[Host]) -> ValidationResult:
    """Every ``Console Of`` cell must name one machine, once (ERROR).

    A console adapter's row names the machine it is wired to. The conserver
    generator and ``tasmota configure`` both act on that, so a cell naming
    no host at this site, a machine claimed by two adapters, or two
    machines that would share a console name is refused here, at fetch.
    The rules live in ``derivations.console_adapters``.
    """
    from gdoc2netcfg.derivations.console_adapters import (
        CONSOLE_OF_COLUMN,
        find_console_problems,
    )

    result = ValidationResult()
    for problem in find_console_problems(hosts):
        result.add(ConstraintViolation(
            severity=Severity.ERROR,
            code=problem.code,
            message=problem.message,
            record_id=problem.hostname,
            field=CONSOLE_OF_COLUMN,
        ))
    return result


def validate_all(
    records: list[DeviceRecord],
    hosts: list[Host],
    inventory: NetworkInventory,
) -> ValidationResult:
    """Run all constraints at the appropriate scope.

    Returns a combined ValidationResult with all violations.
    """
    combined = ValidationResult()

    for result in [
        validate_field_constraints(records, inventory.site),
        validate_ipv6_consistency(records, inventory.site),
        validate_vlan_consistency(records, inventory.site),
        validate_record_constraints(hosts, inventory.site),
        validate_cross_record_constraints(inventory),
        validate_controls(records, hosts, inventory.site),
        validate_locations(records),
        validate_sites(records, inventory.site),
        validate_console_adapters(hosts),
    ]:
        for violation in result.violations:
            combined.add(violation)

    return combined
