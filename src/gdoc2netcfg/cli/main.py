"""CLI entry point for gdoc2netcfg.

Subcommands:
    fetch          Download CSVs from Google Sheets to local cache.
    generate       Run the pipeline and produce output config files.
    validate       Run constraint checks on the data.
    info           Show pipeline configuration.
    reachability   Host reachability scanning and MQTT publishing.
        scan       Ping all hosts and report which are up/down (default).
        publish    Publish reachability to Home Assistant via MQTT.
    sshfp          Scan hosts for SSH fingerprints.
    known-hosts    Scan hosts for SSH host keys (for known_hosts generation).
    ssl-certs      Scan hosts for SSL/TLS certificates.
    snmp-host      Scan hosts for SNMP system info and interfaces.
    bmc-firmware   Scan BMCs for firmware info.
    snmp-switch    Scan switches for bridge/topology data via SNMP.
    bridge         Unified switch data (scan, show).
    nsdp           NSDP switch discovery (scan, show).
    password       Look up device credentials by hostname, IP, or MAC.
"""

from __future__ import annotations

import argparse
import difflib
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING

from gdoc2netcfg import deploy_map

if TYPE_CHECKING:
    from gdoc2netcfg.config import PipelineConfig
    from gdoc2netcfg.models.host import Host
    from gdoc2netcfg.models.switch_data import SwitchData
    from gdoc2netcfg.supplements.reachability import HostReachability


# Sheets that are not device-record sources — the VLAN Allocations and Sites
# tabs.  Every host builder skips these so their rows are never parsed as
# devices.  Single source of truth shared by _build_hosts_from_csvs and
# _build_pipeline, so the exclusion can't drift between the two.
_NON_DEVICE_SHEETS = frozenset({"vlan_allocations", "sites", "zigbee"})


def _load_config(args: argparse.Namespace):
    """Load pipeline config, handling errors."""
    from gdoc2netcfg.config import load_config

    config_path = getattr(args, "config", None)
    try:
        return load_config(config_path)
    except FileNotFoundError:
        path = config_path or "gdoc2netcfg.toml"
        print(f"Error: config file not found: {path}", file=sys.stderr)
        sys.exit(1)


#: Wall-clock budget (seconds) for the whole sheet-fetch step of ``fetch``.
#: Five sheets at a 60 s socket timeout each is the worst honest case; past
#: this the remaining sheets are failed loud instead of attempted.
FETCH_JOB_DEADLINE_SECONDS = 300.0


def _load_cached_csvs(config):
    """Read every configured sheet from the cache `fetch` maintains.

    Returns list of (name, csv_text) tuples, one per configured sheet.
    Nothing here fetches: `fetch` is the only path that validates a sheet
    set and strips its credential columns before caching it, so reading
    anything else would bypass both (#84 H). A configured sheet with no
    cached copy raises RuntimeError rather than being dropped, which would
    build an inventory missing every host on it.
    """
    from gdoc2netcfg.sources.cache import CSVCache

    cache = CSVCache(config.cache.directory)
    results = []
    for sheet in config.sheets:
        if not cache.has(sheet.name):
            raise RuntimeError(
                f"sheet {sheet.name!r}: no cached copy; run 'gdoc2netcfg fetch'"
            )
        results.append((sheet.name, cache.read(sheet.name)))
    return results


def _enrich_site_from_sheets(config, csv_data: list[tuple[str, str]]) -> None:
    """Enrich config.site from fetched sheets.

    Coordinator: populates VLANs/subdomains from the VLAN Allocations sheet
    and the valid-site list (all_sites) from the Sites sheet.  The two run
    independently so a missing VLAN sheet never skips the site list.
    """
    _enrich_vlans_from_sheet(config, csv_data)
    _enrich_all_sites_from_sheet(config, csv_data)


def _enrich_vlans_from_sheet(config, csv_data: list[tuple[str, str]]) -> None:
    """Parse the VLAN Allocations sheet and populate site VLANs/subdomains.

    Finds the 'vlan_allocations' CSV in csv_data, parses it, builds
    VLAN objects and network_subdomains, and updates config.site in place.

    Like the Sites sheet: if one is configured under [sheets] but is
    unavailable or has no VLAN rows, that is a hard error — without VLANs
    the vlan_mismatch check and the roaming and BMC net-prefix logic go
    quiet (#84 E).  If none is configured at all, VLANs stay unset (the
    historical optional behaviour, with a warning).
    """
    from gdoc2netcfg.derivations.vlan import build_network_subdomains, build_vlans_from_definitions
    from gdoc2netcfg.sources.vlan_parser import parse_vlan_allocations

    vlan_csv = None
    for name, text in csv_data:
        if name == "vlan_allocations":
            vlan_csv = text
            break

    if vlan_csv is None:
        if any(s.name == "vlan_allocations" for s in config.sheets):
            raise ValueError(
                "VLAN Allocations sheet is configured under [sheets] but "
                "unavailable (fetch failed and no cache); VLAN validation "
                "and naming depend on it."
            )
        print("Warning: no vlan_allocations sheet configured, VLANs not configured",
              file=sys.stderr)
        return

    definitions = parse_vlan_allocations(vlan_csv)
    if not definitions:
        raise ValueError(
            "VLAN Allocations sheet has no VLAN rows (VLANs would be empty)."
        )

    vlans = build_vlans_from_definitions(definitions, config.site.site_octet)
    subdomains = build_network_subdomains(vlans)

    config.site.vlans = vlans
    config.site.network_subdomains = subdomains


def _enrich_all_sites_from_sheet(config, csv_data: list[tuple[str, str]]) -> None:
    """Set Site.all_sites from the Sites sheet (the source of truth).

    No TOML fallback.  If a Sites sheet is configured under [sheets] but is
    unavailable or empty, that is a hard error — an empty all_sites would
    silently disable site validation (see constraints.validators.validate_sites).
    If no Sites sheet is configured at all, all_sites is left empty and site
    validation is simply skipped (the historical optional behaviour).
    """
    from gdoc2netcfg.sources.sites_parser import parse_sites, site_config_drift, site_names

    sites_csv = None
    for name, text in csv_data:
        if name == "sites":
            sites_csv = text
            break

    if sites_csv is None:
        if any(s.name == "sites" for s in config.sheets):
            raise ValueError(
                "Sites sheet is configured under [sheets] but unavailable "
                "(fetch failed and no cache); it is the source of truth for all_sites."
            )
        return  # Not configured: all_sites stays empty, site validation skipped.

    sites = parse_sites(sites_csv)
    if not sites:
        raise ValueError("Sites sheet has no valid site rows (all_sites would be empty).")

    config.site.all_sites = site_names(sites)

    # Shadow-check the per-site TOML against the sheet (not yet authoritative).
    info = next((s for s in sites if s.shortname == config.site.name.lower()), None)
    if info is None:
        print(
            f"Warning: site {config.site.name!r} not found in the Sites sheet",
            file=sys.stderr,
        )
        return
    for d in site_config_drift(config.site, info):
        print(f"Warning: {config.site.name} TOML/sheet drift — {d}", file=sys.stderr)


def _build_hosts_from_csvs(config, csv_data: list[tuple[str, str]]):
    """Parse cached CSVs and build hosts — the shared fetch/password/scan
    host builder.

    ``cmd_fetch`` (to key credentials by hostname), ``cmd_password`` (to
    match a query) and the device-scan commands all build hosts through
    here, so the credential store's keys line up with every lookup and
    merge.  Skips non-device sheets (``_NON_DEVICE_SHEETS``) so the Sites
    and VLAN Allocations tabs are never parsed as devices — the same
    exclusion ``_build_pipeline`` applies.  Callers must run
    ``_enrich_site_from_sheets`` first so hostname derivation has VLAN/site
    data.
    """
    from gdoc2netcfg.derivations.host_builder import build_hosts

    return build_hosts(_parse_device_records(csv_data), config.site)


def _parse_device_records(csv_data: list[tuple[str, str]]):
    """Parse device-sheet CSVs into DeviceRecords, skipping _NON_DEVICE_SHEETS.

    A device sheet with no data rows (a header-only export) raises
    SheetFormatError: every host on it would otherwise vanish from DNS
    with fetch and generate both green (#84 D).
    """
    from gdoc2netcfg.sources.parser import SheetFormatError, parse_csv

    records = []
    for name, csv_text in csv_data:
        if name in _NON_DEVICE_SHEETS:
            continue
        sheet_records = parse_csv(csv_text, name)
        if not sheet_records:
            raise SheetFormatError(f"sheet {name!r}: no device rows")
        records.extend(sheet_records)
    return records


def _require_site_rows(records, csv_data, site) -> None:
    """Every device sheet must give this site at least one interface row.

    Raises SheetFormatError naming the first sheet whose rows are all for
    other sites or lack a Machine or IP: such a sheet builds no host here,
    which is the same silent loss as an empty one (#84 D).
    """
    from gdoc2netcfg.derivations.ip_remap import filter_and_resolve_records
    from gdoc2netcfg.sources.parser import SheetFormatError

    with_rows = {
        r.sheet_name for r in filter_and_resolve_records(records, site)
        if r.machine and r.ip
    }
    for name, _text in csv_data:
        if name not in _NON_DEVICE_SHEETS and name not in with_rows:
            raise SheetFormatError(
                f"sheet {name!r}: no rows for site {site.name!r} with a "
                "Machine and an IP"
            )


def _build_sheet_model(config, csv_data: list[tuple[str, str]]):
    """Build the sheet-only model: (records, hosts, inventory).

    Everything derived from the sheets alone — site VLANs/all_sites, device
    records, hosts, the inventory and WiFi identity — and nothing from the
    supplement DBs.  ``_build_pipeline`` enriches the result with
    supplements; ``cmd_fetch`` validates it before caching.  Sharing one
    builder means fetch refuses exactly the data generate would refuse.
    """
    from gdoc2netcfg.derivations.host_builder import build_hosts, build_inventory
    from gdoc2netcfg.derivations.wifi_data import enrich_hosts_with_wifi_data

    _enrich_site_from_sheets(config, csv_data)
    records = _parse_device_records(csv_data)
    _require_site_rows(records, csv_data, config.site)
    hosts = build_hosts(records, config.site)
    inventory = build_inventory(hosts, config.site)
    enrich_hosts_with_wifi_data(hosts)
    return records, hosts, inventory


def _load_stored_credentials(config) -> dict[str, dict[str, str]]:
    """Open the root-only credential store read-only and return its latest
    ``{hostname: {field: value}}`` mapping.

    The credential columns (Password, SNMP Community) are stripped from the
    world-readable cache at fetch time and live only here.  Raises
    ``FileNotFoundError`` if the store does not exist, and
    ``sqlite3.OperationalError`` if it exists but is unreadable (it is
    root-only, mode 0600).  Callers choose how to handle those — ``password``
    fails hard, scans warn and fall back to factory defaults.
    """
    from gdoc2netcfg.storage.credentials_db import CredentialsDB

    with CredentialsDB(
        config.cache.credentials_db_path, read_only=True,
    ) as cred_db:
        return cred_db.load_latest_credentials() or {}


def _merge_credentials_into_hosts(hosts, config) -> None:
    """Merge stored device credentials onto ``host.extra`` ahead of a scan.

    Any scan that authenticates to devices needs the credential columns that
    ``fetch`` stripped into the root-only store: BMC IPMI reads ``Password``,
    SNMP reads ``SNMP Community``.  Call this immediately after building hosts
    and before scanning, so the lookup keys (hostnames) line up with how the
    store was written.

    Best-effort: if the store is missing or unreadable, warn and continue so
    factory-default devices (ADMIN/ADMIN BMCs, the ``public`` SNMP community)
    still scan.  The merge itself is field-agnostic — it copies whatever
    credential fields are stored for each host.
    """
    cred_path = config.cache.credentials_db_path
    try:
        stored = _load_stored_credentials(config)
    except FileNotFoundError:
        print(
            f"Warning: no credential store at {cred_path}; scanning with "
            "factory defaults only. Run 'gdoc2netcfg fetch' (as root) to "
            "populate stored device credentials.",
            file=sys.stderr,
        )
        return
    except sqlite3.OperationalError:
        print(
            f"Warning: credential store at {cred_path} is unreadable "
            "(root-only); scanning with factory defaults only. Re-run with "
            "sudo to use stored device credentials.",
            file=sys.stderr,
        )
        return
    for host in hosts:
        host.extra.update(stored.get(host.hostname, {}))


def _save_to_discovery_db(
    config: PipelineConfig,
    scan_type: str,
    save_method: str,
    data: dict,
) -> None:
    """Save supplement scan results to DiscoveryDB.

    Handles the begin_scan/finish_scan lifecycle and cleans up the
    scan row on failure.  Used by all supplement cmd_* functions.
    """
    from gdoc2netcfg.storage.discovery_db import DiscoveryDB

    with DiscoveryDB(config.cache.discovery_db_path) as db:
        scan_id = db.begin_scan(scan_type)
        try:
            changed = getattr(db, save_method)(scan_id, data)
            db.finish_scan(
                scan_id,
                host_count=len(data),
                changed_count=changed,
            )
        except Exception:
            db.connection.execute(
                "DELETE FROM scans WHERE id = ?", (scan_id,),
            )
            raise


def _save_reachability_to_db(config: PipelineConfig, reachability: dict) -> None:
    """Save a reachability scan and tombstone vanished hosts.

    Same lifecycle as _save_to_discovery_db, plus the tombstone pass — a
    reachability scan covers every inventory host (up or down), so hosts
    present in the DB's latest state but absent from this scan have been
    removed from the inventory and are tombstoned under the same scan row.
    """
    from gdoc2netcfg.storage.discovery_db import DiscoveryDB

    with DiscoveryDB(config.cache.discovery_db_path) as db:
        scan_id = db.begin_scan("reachability")
        try:
            changed = db.save_reachability(scan_id, reachability)
            changed += db.tombstone_missing_reachability(
                scan_id, set(reachability),
            )
            db.finish_scan(
                scan_id,
                host_count=len(reachability),
                changed_count=changed,
            )
        except Exception:
            db.connection.execute(
                "DELETE FROM scans WHERE id = ?", (scan_id,),
            )
            raise


def _save_tasmota_to_db(config: PipelineConfig, data: dict) -> None:
    """Save a tasmota scan and tombstone vanished device_keys.

    Mirrors _save_reachability_to_db: a tasmota scan's `data` is the full
    present set (matched hosts, _unknown/<mac> markers, carried-forward
    offline hosts), so keys in the DB's latest state but absent from it have
    been removed from the sheet or left the network, and are tombstoned
    under the same scan row.
    """
    from gdoc2netcfg.storage.discovery_db import DiscoveryDB

    with DiscoveryDB(config.cache.discovery_db_path) as db:
        scan_id = db.begin_scan("tasmota")
        try:
            changed = db.save_tasmota(scan_id, data)
            changed += db.tombstone_missing_tasmota(scan_id, set(data))
            db.finish_scan(
                scan_id, host_count=len(data), changed_count=changed,
            )
        except Exception:
            db.connection.execute(
                "DELETE FROM scans WHERE id = ?", (scan_id,),
            )
            raise


def _load_latest_from_db(config, loader: str):
    """Load the latest supplement data from the DiscoveryDB — the sole source.

    *loader* names a DiscoveryDB ``load_latest_*`` method.  Returns None
    when the databases don't exist or the supplement has no completed scan.
    """
    db = _open_databases(config)
    if db is None:
        return None
    try:
        return getattr(db.discovery, loader)()
    finally:
        db.close()


_SUPPLEMENT_CACHE_MAX_AGE = 300.0


def _fresh_scan_age(config, scan_type: str) -> float | None:
    """Age of the latest completed *scan_type* scan, if fresh enough to reuse.

    Returns the age in seconds when a completed scan younger than the
    cache window exists, else None (no DBs, no completed scan, or stale)
    — i.e. None means a live scan should run.
    """
    db = _open_databases(config)
    if db is None:
        return None
    try:
        age = db.discovery.latest_scan_age(scan_type)
    finally:
        db.close()
    if age is not None and age < _SUPPLEMENT_CACHE_MAX_AGE:
        return age
    return None


def _open_databases(config):
    """Open both SQLite databases read-only if both exist, returning a pair or None.

    The pipeline only *reads* supplement data, so the databases are opened
    read-only — this works even when they are root-owned and the caller is a
    non-root user.  Both files must exist (a read-only open cannot create a
    missing one); otherwise we fall back to the flat-file caches.
    """
    from gdoc2netcfg.storage import open_databases

    if (
        config.cache.config_db_path.exists()
        and config.cache.discovery_db_path.exists()
    ):
        return open_databases(config.cache.directory, read_only=True)
    return None


def _build_pipeline(config):
    """Run the full build pipeline: parse → derive → validate → enrich.

    Returns (records, hosts, inventory, validation_result).

    Loads supplement data from the SQLite databases — the sole source.
    A supplement with no completed scan in the DB (or absent DBs, e.g. a
    fresh site) contributes no enrichment.
    """
    from gdoc2netcfg.constraints.validators import validate_all
    from gdoc2netcfg.supplements.bmc_firmware import (
        enrich_hosts_with_bmc_firmware,
        refine_bmc_hardware_type,
    )
    from gdoc2netcfg.supplements.snmp import enrich_hosts_with_snmp
    from gdoc2netcfg.supplements.sshfp import enrich_hosts_with_ssh_host_keys
    from gdoc2netcfg.supplements.ssl_certs import enrich_hosts_with_ssl_certs

    db = _open_databases(config)

    try:
        # Fetch or load CSVs
        csv_data = _load_cached_csvs(config)

        all_records, hosts, inventory = _build_sheet_model(config, csv_data)

        if not all_records:
            print("Error: no device records found in any sheet.", file=sys.stderr)
            sys.exit(1)

        # Load supplement data from the DB — the sole source.  Each
        # load_latest_* returns None if no completed scan exists; the
        # enrichers tolerate None (no enrichment).  Reachability is not
        # loaded here — it's a live-scan gate loaded separately by
        # cmd_reachability.

        enrich_hosts_with_ssh_host_keys(
            hosts, db.discovery.load_latest_ssh_host_keys() if db else None,
        )
        enrich_hosts_with_ssl_certs(
            hosts, db.discovery.load_latest_ssl_certs() if db else None,
        )
        enrich_hosts_with_bmc_firmware(
            hosts, db.discovery.load_latest_bmc_firmware() if db else None,
        )
        refine_bmc_hardware_type(hosts)
        enrich_hosts_with_snmp(
            hosts, db.discovery.load_latest_snmp() if db else None,
        )

        from gdoc2netcfg.supplements.bridge import enrich_hosts_with_bridge_data

        enrich_hosts_with_bridge_data(
            hosts, db.discovery.load_latest_bridge() if db else None,
        )

        from gdoc2netcfg.supplements.nsdp import enrich_hosts_with_nsdp

        enrich_hosts_with_nsdp(
            hosts, db.discovery.load_latest_nsdp() if db else None,
        )

        from gdoc2netcfg.supplements.tasmota import enrich_hosts_with_tasmota

        enrich_hosts_with_tasmota(
            hosts, db.discovery.load_latest_tasmota() if db else None,
        )

        # Validate
        result = validate_all(all_records, hosts, inventory)

        return all_records, hosts, inventory, result
    finally:
        if db:
            db.close()


# ---------------------------------------------------------------------------
# Subcommand: fetch
# ---------------------------------------------------------------------------

def cmd_fetch(args: argparse.Namespace) -> int:
    """Download CSVs from Google Sheets to local cache.

    Credential columns (CREDENTIAL_TYPES) are stripped out of the
    world-readable cache and stored in the root-only credentials.db.
    """
    config = _load_config(args)

    from gdoc2netcfg.sources.cache import CSVCache
    from gdoc2netcfg.sources.credentials import (
        extract_credentials,
        strip_credential_columns,
    )
    from gdoc2netcfg.sources.sheets import (
        SHEET_FETCH_TIMEOUT_SECONDS,
        fetch_sheet,
    )
    from gdoc2netcfg.storage.config_db import ConfigDB
    from gdoc2netcfg.storage.credentials_db import CredentialsDB

    # 1. Fetch every sheet into memory (raw, with credentials).  The whole
    #    step runs under one deadline: each request gets the smaller of the
    #    per-request socket timeout and the time left, and sheets not reached
    #    before the deadline are failed loud rather than attempted.  A fetch
    #    that cannot finish must fail (and mail) — never hang holding the
    #    cron lock (monarto: 6 days, 2026-09-05).
    raw_csvs: list[tuple[str, str]] = []
    ok = 0
    fail = 0
    deadline = time.monotonic() + FETCH_JOB_DEADLINE_SECONDS
    for sheet in config.sheets:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            print(
                f"  {sheet.name}: FAILED (fetch job deadline of "
                f"{FETCH_JOB_DEADLINE_SECONDS:.0f}s exceeded before this sheet)",
                file=sys.stderr,
            )
            fail += 1
            continue
        try:
            data = fetch_sheet(
                sheet.name, sheet.url,
                timeout=min(SHEET_FETCH_TIMEOUT_SECONDS, remaining),
            )
            raw_csvs.append((sheet.name, data.csv_text))
            # The per-hop trace goes to cron.log on success too: the timing
            # baseline that a failure's trace is compared against.
            trace = f" [{data.trace.describe()}]" if data.trace else ""
            print(f"  {sheet.name}: fetched ({len(data.csv_text)} bytes){trace}")
            ok += 1
        except Exception as e:
            print(f"  {sheet.name}: FAILED ({e})", file=sys.stderr)
            fail += 1

    # 2. Strip credential columns from each fetched sheet.
    stripped: list[tuple[str, str, list[str]]] = []
    for name, text in raw_csvs:
        clean, present = strip_credential_columns(text)
        stripped.append((name, clean, present))

    has_credential_columns = any(present for _, _, present in stripped)

    # 2a. Validate the sheet set the cache will hold after this run:
    #     the sheets just fetched plus the CACHED copy of any sheet that
    #     failed to fetch.  Invalid data is never cached — the previous
    #     good CSVs stay and the cron mail says why (fail loud, early).
    #     This is the FULL validate_all over the same sheet model generate
    #     builds, so checks between hosts (shared IPs, ...) gate the cache
    #     too, not only the per-row field checks.  It checks the
    #     credential-free text that step 4 caches, not the raw text:
    #     stripping can change which rows parse.
    from gdoc2netcfg.constraints.validators import validate_all

    cache = CSVCache(config.cache.directory)
    fetched_names = {name for name, _ in raw_csvs}
    to_validate = [(name, clean) for name, clean, _present in stripped]
    for sheet in config.sheets:
        if sheet.name not in fetched_names and cache.has(sheet.name):
            to_validate.append((sheet.name, cache.read(sheet.name)))
    from gdoc2netcfg.sources.parser import SheetFormatError

    try:
        sheet_model = _build_sheet_model(config, to_validate)
    except SheetFormatError as e:
        print(
            "Error: a sheet cannot be read; refusing to cache or store the "
            f"fetched sheets (the previous cached copies stay in place):\n  {e}\n"
            "Fix the sheet (or its published URL), then re-run fetch. "
            "Nothing was stored.",
            file=sys.stderr,
        )
        return 1
    sheet_result = validate_all(*sheet_model)
    if sheet_result.has_errors:
        print(
            "Error: the fetched sheets fail validation; refusing to cache "
            "or store them (the previous cached copies stay in place):",
            file=sys.stderr,
        )
        # Errors only, once each — not sheet_result.report() (which also
        # lists every WARNING; on today's sheets that's ~366 extra lines
        # mailed to root every 15 minutes until the sheet is fixed).
        # ValidationResult.__str__ omits the machine-readable `code`
        # (test_constraints/test_errors.py pins that format), so prefix
        # it ourselves.
        for violation in sheet_result.errors:
            print(f"  [{violation.code}] {violation}", file=sys.stderr)
        print("Fix the spreadsheet rows above, then re-run fetch. Nothing was stored.",
              file=sys.stderr)
        return 1

    # 3. If a credential-bearing sheet was fetched, store credentials FIRST
    #    (before touching the cache) so a failure leaves old state intact.
    #    Skip entirely when no credential columns were seen this run, and
    #    skip (loudly) when any device sheet failed to fetch: save_credentials
    #    tombstones every stored (hostname, field) missing from its input, so
    #    a partial input would wipe the failed sheet's credentials (#87).
    unfetched_device_sheets = [
        sheet.name for sheet in config.sheets
        if sheet.name not in fetched_names
        and sheet.name not in _NON_DEVICE_SHEETS
    ]
    if has_credential_columns and unfetched_device_sheets:
        print(
            "Warning: not updating the credential store: device sheet(s) "
            f"{', '.join(unfetched_device_sheets)} failed to fetch, so their "
            "credentials are unknown this run. Stored credentials are left "
            "unchanged.",
            file=sys.stderr,
        )
    elif has_credential_columns:
        from gdoc2netcfg.derivations.host_builder import (
            build_hosts,
            find_lost_credential_cells,
        )

        # config.site was enriched by the validation gate above from the
        # same sheet set (fetched + cached), so it is not re-derived here:
        # raw_csvs lacks any sheet that failed to fetch, and re-enriching
        # from it crashed on a failed Sites sheet after validation passed.
        records = _parse_device_records(raw_csvs)
        hosts = build_hosts(records, config.site)
        lost = find_lost_credential_cells(records, hosts, config.site)
        if lost:
            print(
                "Error: credential cells sit on spreadsheet rows the host "
                "builder discards; they would be silently lost:",
                file=sys.stderr,
            )
            for cell in lost:
                print(
                    f"  {cell.sheet_name} row {cell.row_number}: machine "
                    f"'{cell.machine}' interface '{cell.interface}' field "
                    f"'{cell.field}'",
                    file=sys.stderr,
                )
            print(
                "Move each credential onto a row of the same machine that "
                "has both a MAC address and an IP, then re-run fetch. "
                "Nothing was stored.",
                file=sys.stderr,
            )
            return 1
        creds = extract_credentials(hosts)
        with CredentialsDB(config.cache.credentials_db_path) as cred_db:
            scan_id = cred_db.begin_scan("csv_credentials")
            try:
                changed = cred_db.save_credentials(scan_id, creds)
                cred_db.finish_scan(
                    scan_id, host_count=len(hosts), changed_count=changed,
                )
            except Exception:
                cred_db.connection.execute(
                    "DELETE FROM scans WHERE id = ?", (scan_id,),
                )
                raise

    # 4. Write the credential-free CSVs to the flat cache.
    fetched_csvs: list[tuple[str, str]] = []
    for name, clean, _present in stripped:
        cache.write(name, clean)
        fetched_csvs.append((name, clean))

    # 5. Save the credential-free CSVs to ConfigDB.
    if fetched_csvs:
        with ConfigDB(config.cache.config_db_path) as config_db:
            scan_id = config_db.begin_scan("csv_fetch")
            try:
                changed = 0
                for sheet_name, csv_text in fetched_csvs:
                    if config_db.save_csv(scan_id, sheet_name, csv_text):
                        changed += 1
                config_db.finish_scan(
                    scan_id,
                    host_count=len(fetched_csvs),
                    changed_count=changed,
                )
            except Exception:
                config_db.connection.execute(
                    "DELETE FROM scans WHERE id = ?", (scan_id,),
                )
                raise

    print(f"\nFetched {ok} sheets, {fail} failures.")
    return 1 if fail > 0 else 0


# ---------------------------------------------------------------------------
# Subcommand: generate
# ---------------------------------------------------------------------------

def _code_revision_number() -> int | None:
    """The generator code's revision as a number, from git-describe
    ("v<major>.<minor>-<count>-g<hash>"): major*10^7 + minor*10^5 +
    commits-since-tag. Commit COUNTS only accumulate, so this is
    monotonic — unlike commit dates, which rebase/amend can set to
    anything; the version weighting (10^5 per minor) outweighs the
    count reset at a new tag. Falls back to the total commit count when
    describe is unparseable; None when not a git checkout. NB
    uncommitted changes don't count — deployed /opt runs clean
    checkouts; commit to bump.
    """
    import re
    import subprocess

    import gdoc2netcfg

    pkg_dir = Path(gdoc2netcfg.__file__).resolve().parent

    def _git(*argv: str) -> str | None:
        try:
            result = subprocess.run(
                ["git", "-C", str(pkg_dir), *argv],
                capture_output=True,
                text=True,
            )
        except OSError:  # git binary missing
            return None
        return result.stdout.strip() if result.returncode == 0 else None

    describe = _git("describe", "--tags", "--long")
    if describe:
        m = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.\d+)?-(\d+)-g[0-9a-f]+", describe)
        if m:
            major, minor, count = (int(g) for g in m.groups())
            return major * 10_000_000 + minor * 100_000 + count

    count = _git("rev-list", "--count", "HEAD")
    return int(count) if count and count.isdigit() else None


def _dns_data_serial(config, config_path) -> int | None:
    """SOA serial for the pdns zone generators: the newest change time
    (epoch seconds) across EVERYTHING the zones are generated from:

    - the cached sheet CSVs (fetch only rewrites them on change, so
      mtime = "sheet data last changed")
    - the site config toml
    - the last ssh-host-keys scan that actually changed data (queried
      from discovery.db — the file's mtime means "last scanned", but
      data rows are delta-stored, so the scans table knows the last
      real change; SSHFP records feed the zones)
    plus the code's git-describe revision number (zone output depends
    on the code, so a release or commit bumps the serials).

    serial = newest data change-time + code revision number: both parts
    only grow, so the serial is monotonic; date -d @(serial - code
    number) recovers the data timestamp. The trade-off is that any
    input change stamps every zone's serial, so untouched zones differ
    only in their serial line. Returns None (→ generators fall back to
    content-hash serials) when no data input exists.
    """
    from gdoc2netcfg.sources.cache import CSVCache

    cache = CSVCache(config.cache.directory)
    candidates = [cache._path(sheet.name) for sheet in config.sheets]
    candidates.append(Path(config_path or "gdoc2netcfg.toml"))

    times = [
        int(path.stat().st_mtime) for path in candidates if path.exists()
    ]

    if config.cache.discovery_db_path.exists():
        from gdoc2netcfg.storage.discovery_db import DiscoveryDB

        with DiscoveryDB(
            config.cache.discovery_db_path, read_only=True,
        ) as db:
            change_time = db.latest_change_time("ssh_host_keys")
        if change_time is not None:
            times.append(change_time)

    if not times:
        return None
    return max(times) + (_code_revision_number() or 0)


def _get_generator(name: str):
    """Get a generator function by name."""
    generators = {
        "dnsmasq_leaf": ("gdoc2netcfg.generators.dnsmasq_leaf", "generate_dnsmasq_leaf"),
        "pdns_internal": ("gdoc2netcfg.generators.pdns_zones", "generate_pdns_internal"),
        "pdns_external": ("gdoc2netcfg.generators.pdns_external", "generate_pdns_external"),
        "recursor_forward": (
            "gdoc2netcfg.generators.recursor_forward",
            "generate_recursor_forward",
        ),
        "nagios": ("gdoc2netcfg.generators.nagios", "generate_nagios"),
        "letsencrypt": ("gdoc2netcfg.generators.letsencrypt", "generate_letsencrypt"),
        "nginx": ("gdoc2netcfg.generators.nginx", "generate_nginx"),
        "topology": ("gdoc2netcfg.generators.topology", "generate_topology"),
        "known_hosts": ("gdoc2netcfg.generators.known_hosts", "generate_known_hosts"),
        "wifi": ("gdoc2netcfg.generators.wifi", "generate_wifi"),
        "rsyslog": ("gdoc2netcfg.generators.rsyslog", "generate_rsyslog"),
        "conserver": ("gdoc2netcfg.generators.conserver", "generate_conserver"),
        "dnsmasq_logrotate": (
            "gdoc2netcfg.generators.dnsmasq_logrotate",
            "generate_dnsmasq_logrotate",
        ),
    }
    if name not in generators:
        return None
    module_path, func_name = generators[name]
    import importlib
    mod = importlib.import_module(module_path)
    return getattr(mod, func_name)


def _resolve_output_path(output_path: str, args: argparse.Namespace) -> Path:
    """Resolve an output path, prepending --output-dir for relative paths."""
    p = Path(output_path)
    output_dir = getattr(args, "output_dir", None)
    if output_dir and not p.is_absolute():
        return Path(output_dir) / p
    return p


#: output_dir for generators that need no site configuration at all: without
#: an entry here an unconfigured generator writes under a directory named
#: after itself.  dnsmasq_logrotate is in no site toml, and deploy_map expects
#: its file in the out/etc mirror of /etc.  conserver likewise: its one file
#: has a fixed place under /etc, so a site needs no toml section to deploy it.
DEFAULT_OUTPUT_DIRS = {"dnsmasq_logrotate": "etc", "conserver": "etc"}


def _write_multi_file_output(name, file_dict, gen_config, args):
    """Write a multi-file generator output (dict[str, str]).

    Each key is a relative path, written under the generator's output_dir.
    """
    if args.stdout:
        for rel_path, content in sorted(file_dict.items()):
            print(f"# === {name}: {rel_path} ===")
            print(content)
        return

    if gen_config and gen_config.output_dir:
        output_dir = gen_config.output_dir
    else:
        output_dir = DEFAULT_OUTPUT_DIRS.get(name, name)
    base = _resolve_output_path(output_dir, args).resolve()
    total_bytes = 0
    for rel_path, content in sorted(file_dict.items()):
        file_path = (base / rel_path).resolve()
        if not str(file_path).startswith(str(base)):
            print(
                f"  {name}: skipping path traversal: {rel_path}",
                file=sys.stderr,
            )
            continue
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        total_bytes += len(content)
    print(f"  {name}: wrote {len(file_dict)} files to {output_dir}/ ({total_bytes} bytes)")


#: Generators whose output gets the post-generation FCrDNS check (every
#: ptr-record's forward name must also appear as a host-record name).  The
#: per-net leaf is the generator whose output a deploy installs into
#: /etc/dnsmasq.d, so it is the one that has to be self-consistent.  The check
#: used to name only the retired dnsmasq_internal/dnsmasq_external pair, which
#: meant the output actually reaching /etc was never checked.
FCRDNS_VALIDATED_GENERATORS = ("dnsmasq_leaf",)


def cmd_generate(args: argparse.Namespace) -> int:
    """Run the pipeline and produce output config files."""
    config = _load_config(args)
    _, _, inventory, validation = _build_pipeline(config)

    if validation.has_errors:
        print("Validation errors found:", file=sys.stderr)
        print(validation.report(), file=sys.stderr)
        if not args.force:
            print("Use --force to generate despite errors.", file=sys.stderr)
            return 1

    if validation.warnings:
        print(f"Validation: {len(validation.warnings)} warning(s)", file=sys.stderr)

    # Determine which generators to run
    if args.generators:
        gen_names = args.generators
    else:
        gen_names = [
            name
            for name, gen in config.generators.items()
            if gen.enabled
        ]

    generated = 0
    post_gen_errors = False
    for name in gen_names:
        gen_func = _get_generator(name)
        if gen_func is None:
            print(f"Warning: unknown generator {name!r}", file=sys.stderr)
            continue

        gen_config = config.generators.get(name)

        # Build kwargs for generators that accept extra parameters
        kwargs = {}
        if name == "letsencrypt" and gen_config:
            for key in ("auth_hook",):
                if gen_config.params.get(key):
                    kwargs[key] = gen_config.params[key]
        elif name == "nginx" and gen_config:
            if gen_config.params.get("acme_webroot"):
                kwargs["acme_webroot"] = gen_config.params["acme_webroot"]
            if gen_config.params.get("lua_healthcheck_path"):
                kwargs["lua_healthcheck_path"] = gen_config.params["lua_healthcheck_path"]
            if gen_config.params.get("gdoc2netcfg_dir"):
                kwargs["gdoc2netcfg_dir"] = gen_config.params["gdoc2netcfg_dir"]
            if gen_config.params.get("sites_enabled_dir"):
                kwargs["sites_enabled_dir"] = gen_config.params["sites_enabled_dir"]
        elif name == "rsyslog" and gen_config:
            from gdoc2netcfg.generators.rsyslog import ALERT_KEYS
            for key in ALERT_KEYS:
                if key in gen_config.params:
                    kwargs[key] = gen_config.params[key]
        elif name == "topology" and gen_config:
            if gen_config.params.get("show_unknown_macs"):
                kwargs["show_unknown_macs"] = (
                    gen_config.params["show_unknown_macs"].lower() == "true"
                )
        elif name in ("pdns_internal", "pdns_external"):
            kwargs["serial"] = _dns_data_serial(config, args.config)
            if gen_config:
                for key in ("zones_dir", "site_extra_include"):
                    if gen_config.params.get(key):
                        kwargs[key] = gen_config.params[key]
                # Both views take extra_zones: a hand zone can be served
                # publicly, internally (split horizon), or both.
                if gen_config.params.get("extra_zones"):
                    kwargs["extra_zones"] = gen_config.params["extra_zones"]
        elif name == "recursor_forward" and gen_config:
            if gen_config.params.get("central_auth"):
                kwargs["central_auth"] = gen_config.params["central_auth"]
            if gen_config.params.get("peer_zones"):
                kwargs["peer_zones"] = gen_config.params["peer_zones"]
            if gen_config.params.get("central_extra_zones"):
                kwargs["central_extra_zones"] = gen_config.params[
                    "central_extra_zones"
                ]

        output = gen_func(inventory, **kwargs)

        # Post-generation FCrDNS validation for the deployed dnsmasq output
        if name in FCRDNS_VALIDATED_GENERATORS and isinstance(output, dict):
            from gdoc2netcfg.generators.dnsmasq_common import validate_dnsmasq_output

            post_result = validate_dnsmasq_output(output)
            if post_result.has_errors:
                post_gen_errors = True
                print(
                    f"  {name}: post-generation validation errors:",
                    file=sys.stderr,
                )
                print(post_result.report(), file=sys.stderr)
                if not args.force:
                    print(
                        f"  {name}: skipping write (use --force to override)",
                        file=sys.stderr,
                    )
                    continue

        # Write output: single file (str) or multiple files (dict)
        if isinstance(output, dict):
            _write_multi_file_output(name, output, gen_config, args)
        else:
            output_path = gen_config.output if gen_config and gen_config.output else None
            if output_path and not args.stdout:
                resolved = _resolve_output_path(output_path, args)
                resolved.parent.mkdir(parents=True, exist_ok=True)
                resolved.write_text(output, encoding="utf-8")
                print(f"  {name}: wrote {resolved} ({len(output)} bytes)")
            else:
                if len(gen_names) > 1:
                    print(f"# === {name} ===")
                print(output)

        generated += 1

    if not args.stdout:
        print(f"\nGenerated {generated} config file(s).")
    return 1 if post_gen_errors else 0


# ---------------------------------------------------------------------------
# Subcommand: validate
# ---------------------------------------------------------------------------

def cmd_validate(args: argparse.Namespace) -> int:
    """Run constraint validation on the data."""
    config = _load_config(args)
    records, hosts, inventory, result = _build_pipeline(config)

    print(f"Records: {len(records)}")
    print(f"Hosts:   {len(hosts)}")
    print()
    print(result.report())

    return 1 if result.has_errors else 0


# ---------------------------------------------------------------------------
# Subcommand: deploy-check
# ---------------------------------------------------------------------------

#: Paths listed per component before the "and N more" cut-off.  The failure
#: mail tails the log, so an uncapped list (nginx alone generates ~940 files)
#: would push the summary out of view.
DEPLOY_CHECK_LIMIT = 20

#: Diff lines shown per changed file, and across the whole report.  The cron
#: wrapper mails only the last ``cron.DEFAULT_TAIL_LINES`` lines, so an
#: uncapped diff would push the summary — and every other component — out of
#: the mail.  The full diff is always reproducible with `sudo make
#: deploy-check` (and the whole run is in .cache/cron.log).
DEPLOY_CHECK_DIFF_LINES = 40
DEPLOY_CHECK_DIFF_TOTAL = 120


def _file_diff(item: deploy_map.Drift, limit: int) -> list[str]:
    """Unified diff for one drifted file: what a deploy would change.

    ``-`` is what is installed now, ``+`` what the generators produce.
    difflib's ``---``/``+++`` header lines are dropped so that counting
    +/- lines counts real changes, and the paths are already in the
    heading we print ourselves.
    """
    if item.kind != "changed" or item.src is None:
        return []
    try:
        installed = item.path.read_text().splitlines()
        generated = item.src.read_text().splitlines()
    except (UnicodeDecodeError, OSError) as exc:
        if isinstance(exc, UnicodeDecodeError):
            return ["    (binary file, diff not shown)"]
        return [f"    (could not read: {exc})"]

    body = [
        line for line in difflib.unified_diff(
            installed, generated, lineterm="", n=1,
        )
        if not line.startswith(("---", "+++"))
    ]
    shown = body[:limit]
    if len(body) > limit:
        shown.append(f"    ... and {len(body) - limit} more diff line(s)")
    return shown


def _print_diffs(drift: list[deploy_map.Drift], limit: int) -> None:
    """Print per-file diffs, capped so the summary survives the mail tail."""
    if limit <= 0:
        return
    changed = [d for d in drift if d.kind == "changed"]
    if not changed:
        return

    print("\nWhat a deploy would change (- installed, + generated):")
    budget = DEPLOY_CHECK_DIFF_TOTAL
    for index, item in enumerate(changed):
        lines = _file_diff(item, min(limit, budget))
        if not lines:
            continue
        if budget <= 0:
            print(f"  ... and {len(changed) - index} more changed file(s) "
                  "not shown; run `sudo make deploy-check` for the rest")
            return
        print(f"  {item.component}: {item.path}")
        for line in lines:
            print(f"    {line}" if not line.startswith("    ") else line)
        budget -= len(lines)


def _report_drift(out: Path, etc: Path, limit: int,
                  diff_lines: int = DEPLOY_CHECK_DIFF_LINES) -> int:
    """Print the generated-vs-installed comparison; 0 in sync, 1 drifted."""
    try:
        drift = deploy_map.find_drift(out, etc=etc)
    except PermissionError as exc:
        # /etc/conserver/consoles is 0700: an unprivileged run cannot see
        # into it.  Not being able to compare is never a pass.
        print(f"deploy-check: cannot read {exc.filename} ({exc.strerror}) — "
              "run as root; NOT reporting /etc as in sync", file=sys.stderr)
        return 2
    for net in deploy_map.skipped_nets(out, etc=etc):
        print(f"  skipped {net}: no {etc}/dnsmasq.d/{net}/ on this host")
    if deploy_map.letsencrypt_skipped(out, etc=etc):
        print(f"  skipped letsencrypt: no {etc}/letsencrypt/certs-available/ "
              "on this host")
    if deploy_map.conserver_skipped(out, etc=etc):
        print(f"  skipped conserver: no {etc}/conserver/consoles/ on this host")

    if not drift:
        print(f"{etc} is in sync with the generated config.")
        return 0

    empty = [d for d in drift if d.kind == "empty"]
    if empty:
        print("deploy-check: generated these as EMPTY while the installed copy "
              "has content — the generate run was broken, so NOT reporting a "
              "pending deploy:", file=sys.stderr)
        for item in empty:
            print(f"    [empty] {item.path}", file=sys.stderr)
        print("Check the cache directory (it is relative to the working "
              "directory) and the discovery database.", file=sys.stderr)
        return 2

    by_component: dict[str, list[deploy_map.Drift]] = {}
    for item in drift:
        by_component.setdefault(item.component, []).append(item)

    print(f"{etc} does NOT match the generated config — a deploy is pending:")
    listed: list[deploy_map.Drift] = []
    for component, items in sorted(by_component.items()):
        print(f"  {component}: {len(items)} path(s) differ")
        for item in items[:limit]:
            print(f"    [{item.kind}] {item.path}")
        listed.extend(items[:limit])
        if len(items) > limit:
            print(f"    ... and {len(items) - limit} more")

    # Diffs go BEFORE the total: cron mails the tail of this output, so the
    # last line must stay the summary.  Only files the listing named are
    # diffed, so --limit still bounds how much one component can print.
    _print_diffs(listed, diff_lines)

    print(f"\nTotal {len(drift)} path(s) pending. Deploy with: sudo make deploy")
    return 1


def cmd_deploy_check(args: argparse.Namespace) -> int:
    """Report whether /etc still matches what the generators produce.

    Exit 1 on drift so the cron wrapper mails it; exit 2 when the comparison
    could not be made at all, which must never be mistaken for a pass.
    """
    etc = Path(args.etc)

    if args.out:
        out = Path(args.out)
        if not out.is_dir():
            print(f"deploy-check: {out} is not a directory — omit --out to "
                  "generate a fresh tree", file=sys.stderr)
            return 2
        return _report_drift(out, etc, args.limit, args.diff_lines)

    # No --out: generate the deploy set into a scratch tree. The project's out/
    # tree is written BY a deploy, so comparing against it would call a stale
    # /etc clean — the exact false negative this command exists to catch.
    with tempfile.TemporaryDirectory(prefix="gdoc2netcfg-deploy-check-") as tmp:
        argv = [sys.executable, "-m", "gdoc2netcfg.cli.main"]
        if args.config:
            argv += ["-c", args.config]
        argv += ["generate", *deploy_map.DEPLOY_GENERATORS, "--output-dir", tmp]
        completed = subprocess.run(argv)
        if completed.returncode != 0:
            print(f"deploy-check: generate exited {completed.returncode} — cannot "
                  "compare, so NOT reporting /etc as in sync", file=sys.stderr)
            return 2
        return _report_drift(Path(tmp), etc, args.limit, args.diff_lines)


# ---------------------------------------------------------------------------
# Subcommand: info
# ---------------------------------------------------------------------------

def cmd_info(args: argparse.Namespace) -> int:
    """Show pipeline configuration info."""
    config = _load_config(args)

    # Load VLANs from sheet if available
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)

    print(f"Site:   {config.site.name} (site_octet={config.site.site_octet})")
    print(f"Domain: {config.site.domain}")
    print()

    print("Sheets:")
    for sheet in config.sheets:
        print(f"  {sheet.name}: {sheet.url[:60]}...")
    print()

    print("IPv6 prefixes:")
    for prefix in config.site.ipv6_prefixes:
        status = "enabled" if prefix.enabled else "DISABLED"
        print(f"  {prefix.prefix} ({status})")
    print()

    print("VLANs:")
    for vid, vlan in sorted(config.site.vlans.items()):
        print(f"  {vid:>3d}: {vlan.name} (subdomain: {vlan.subdomain})")
    print()

    print("Generators:")
    for name, gen in config.generators.items():
        status = "enabled" if gen.enabled else "disabled"
        output = gen.output or "(stdout)"
        print(f"  {name}: {status}, output={output}")

    return 0


# ---------------------------------------------------------------------------
# Shared reachability helper
# ---------------------------------------------------------------------------

def _load_or_run_reachability(
    config: PipelineConfig,
    hosts: list[Host],
    force: bool = False,
) -> dict[str, HostReachability]:
    """Load cached reachability or run a fresh scan.

    Per-host status is always printed to stderr — either progressively
    during the live scan or from cached data after loading.

    The DiscoveryDB is the sole cache: a fresh scan there (<5 min) is
    reused; otherwise a live scan runs and is saved to the DB.
    """
    from gdoc2netcfg.storage.discovery_db import DiscoveryDB
    from gdoc2netcfg.supplements.reachability import (
        check_all_hosts_reachability,
        parse_reachability_dict,
        print_reachability_status,
    )

    if not force:
        db_path = config.cache.discovery_db_path
        if db_path.exists():
            with DiscoveryDB(db_path) as db:
                age = db.latest_scan_age("reachability")
                if age is not None and age < 300:
                    raw = db.load_latest_reachability()
                    if raw is not None:
                        cached = parse_reachability_dict(raw)
                        print(
                            f"Using cached reachability ({age:.0f}s old).",
                            file=sys.stderr,
                        )
                        print_reachability_status(cached)
                        return cached

    print("Checking host reachability...", file=sys.stderr)
    reachability = check_all_hosts_reachability(hosts, verbose=True)

    _save_reachability_to_db(config, reachability)

    return reachability


def _print_reachability_summary(
    reachability: dict[str, HostReachability],
    hosts: list[Host],
) -> None:
    """Print a one-line reachability summary to stderr."""
    hosts_up = sum(1 for r in reachability.values() if r.is_up)
    hosts_down = sum(1 for r in reachability.values() if not r.is_up)
    dual = sum(1 for r in reachability.values() if r.reachability_mode == "dual-stack")
    v4only = sum(1 for r in reachability.values() if r.reachability_mode == "ipv4-only")
    v6only = sum(1 for r in reachability.values() if r.reachability_mode == "ipv6-only")
    parts = [
        f"{dual} v46 - dual-stack",
        f"{v4only} v4_ - IPv4 only",
        f"{v6only} v_6 - IPv6 only",
    ]
    breakdown = f" ({', '.join(parts)})"
    print(
        f"{hosts_up} up{breakdown}, {hosts_down} down, {len(hosts)} total.",
        file=sys.stderr,
    )


# ---------------------------------------------------------------------------
# Subcommand: reachability scan (default)
# ---------------------------------------------------------------------------

def _reachability_build_hosts(config):
    """Shared helper: build hosts from cached CSVs for reachability commands."""
    from gdoc2netcfg.derivations.host_builder import build_hosts

    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    all_records = _parse_device_records(csv_data)

    return build_hosts(all_records, config.site)


def cmd_reachability_scan(args: argparse.Namespace) -> int:
    """Ping all hosts and report which are up/down."""
    config = _load_config(args)
    hosts = _reachability_build_hosts(config)

    reachability = _load_or_run_reachability(
        config, hosts, force=args.force,
    )

    _print_reachability_summary(reachability, hosts)

    return 0


# ---------------------------------------------------------------------------
# Subcommand: reachability publish
# ---------------------------------------------------------------------------

def cmd_reachability_publish(args: argparse.Namespace) -> int:
    """Publish reachability data to Home Assistant via MQTT."""
    config = _load_config(args)

    if not config.homeassistant.mqtt.host:
        print(
            "Error: [homeassistant.mqtt] host not configured in gdoc2netcfg.toml",
            file=sys.stderr,
        )
        return 1

    if args.daemon:
        if args.force:
            print(
                "Error: --force cannot be used with --daemon "
                "(daemon always scans fresh)",
                file=sys.stderr,
            )
            return 1
        from gdoc2netcfg.supplements.mqtt_ha import run_daemon

        run_daemon(config, interval=args.interval, verbose=True)
        return 0

    # One-shot mode: build hosts, scan, publish, exit
    hosts = _reachability_build_hosts(config)

    reachability = _load_or_run_reachability(
        config, hosts, force=args.force,
    )
    _print_reachability_summary(reachability, hosts)

    from gdoc2netcfg.supplements.mqtt_ha import publish_all_hosts

    # Enrich hosts with tasmota data for power-plug availability linkage
    from gdoc2netcfg.supplements.tasmota import enrich_hosts_with_tasmota

    enrich_hosts_with_tasmota(
        hosts, _load_latest_from_db(config, "load_latest_tasmota"),
    )

    publish_all_hosts(
        hosts, reachability, config.homeassistant.mqtt, verbose=True,
    )

    return 0


# ---------------------------------------------------------------------------
# Subcommand: sshfp
# ---------------------------------------------------------------------------

def _scan_ssh_host_keys_pipeline(
    config: PipelineConfig, force: bool,
) -> tuple[list[Host], dict[str, list[str]]]:
    """Shared pipeline for sshfp and known-hosts commands.

    Builds hosts, runs reachability, scans SSH host keys, and enriches.
    Returns (hosts, host_keys_data).
    """
    from gdoc2netcfg.derivations.host_builder import build_hosts
    from gdoc2netcfg.supplements.sshfp import (
        enrich_hosts_with_ssh_host_keys,
        raise_for_ssh_errors,
        scan_ssh_host_keys,
    )

    # We need a minimal pipeline to get hosts with IPs
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    all_records = _parse_device_records(csv_data)

    hosts = build_hosts(all_records, config.site)

    reachability = _load_or_run_reachability(config, hosts, force=force)
    _print_reachability_summary(reachability, hosts)

    age = None if force else _fresh_scan_age(config, "ssh_host_keys")
    if age is not None:
        print(
            f"Using cached ssh_host_keys scan ({age:.0f}s old).",
            file=sys.stderr,
        )
        host_keys_data = (
            _load_latest_from_db(config, "load_latest_ssh_host_keys") or {}
        )
        ssh_errors: list[str] = []
    else:
        host_keys_data, ssh_errors = scan_ssh_host_keys(
            hosts,
            _load_latest_from_db(config, "load_latest_ssh_host_keys"),
            verbose=True,
            reachability=reachability,
        )
        # Persist the hosts that scanned BEFORE failing loud, so a single
        # unscannable host can't discard every good result.
        if host_keys_data:
            _save_to_discovery_db(
                config, "ssh_host_keys", "save_ssh_host_keys", host_keys_data,
            )

    enrich_hosts_with_ssh_host_keys(hosts, host_keys_data)

    raise_for_ssh_errors(ssh_errors)

    return hosts, host_keys_data


def cmd_sshfp(args: argparse.Namespace) -> int:
    """Scan hosts for SSH fingerprints."""
    config = _load_config(args)
    hosts, _ = _scan_ssh_host_keys_pipeline(config, force=args.force)

    # Report
    hosts_with_fp = sum(1 for h in hosts if h.sshfp_records)
    print(f"\nSSHFP records for {hosts_with_fp}/{len(hosts)} hosts.")

    return 0


def cmd_known_hosts(args: argparse.Namespace) -> int:
    """Scan hosts for SSH host keys (for known_hosts generation)."""
    config = _load_config(args)
    hosts, _ = _scan_ssh_host_keys_pipeline(config, force=args.force)

    # Report
    hosts_with_keys = sum(1 for h in hosts if h.ssh_host_keys)
    total_keys = sum(len(h.ssh_host_keys) for h in hosts)
    print(f"\nSSH host keys: {total_keys} keys for {hosts_with_keys}/{len(hosts)} hosts.")

    return 0


# ---------------------------------------------------------------------------
# Subcommand: ssl-certs
# ---------------------------------------------------------------------------

def cmd_ssl_certs(args: argparse.Namespace) -> int:
    """Scan hosts for SSL/TLS certificates."""
    config = _load_config(args)

    from gdoc2netcfg.constraints.ssl_validation import (
        format_ssl_validation_report,
        validate_ssl_certificates,
    )
    from gdoc2netcfg.derivations.dns_names import derive_all_dns_names
    from gdoc2netcfg.derivations.host_builder import build_hosts
    from gdoc2netcfg.supplements.ssl_certs import (
        enrich_hosts_with_ssl_certs,
        scan_ssl_certs,
    )

    # Minimal pipeline to get hosts with IPs
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    all_records = _parse_device_records(csv_data)

    hosts = build_hosts(all_records, config.site)

    # Derive DNS names for validation comparison
    for host in hosts:
        derive_all_dns_names(host, config.site)

    reachability = _load_or_run_reachability(config, hosts, force=args.force)
    _print_reachability_summary(reachability, hosts)

    age = None if args.force else _fresh_scan_age(config, "ssl_certs")
    if age is not None:
        print(f"Using cached ssl_certs scan ({age:.0f}s old).", file=sys.stderr)
        cert_data = _load_latest_from_db(config, "load_latest_ssl_certs") or {}
    else:
        cert_data = scan_ssl_certs(
            hosts,
            _load_latest_from_db(config, "load_latest_ssl_certs"),
            verbose=True,
            reachability=reachability,
        )
        if cert_data:
            _save_to_discovery_db(config, "ssl_certs", "save_ssl_certs", cert_data)

    enrich_hosts_with_ssl_certs(hosts, cert_data)

    # Report scan results
    hosts_with_cert = sum(1 for h in hosts if h.ssl_cert_info is not None)
    print(f"SSL certificates for {hosts_with_cert}/{len(hosts)} hosts.")

    # Run validation and print report
    validation_result = validate_ssl_certificates(hosts)
    if validation_result.violations:
        print()
        print(format_ssl_validation_report(validation_result))

    return 0


# ---------------------------------------------------------------------------
# Subcommand: snmp-host
# ---------------------------------------------------------------------------

def cmd_snmp_host(args: argparse.Namespace) -> int:
    """Scan hosts for SNMP system info and interfaces."""
    config = _load_config(args)

    from gdoc2netcfg.constraints.snmp_validation import validate_snmp_availability
    from gdoc2netcfg.supplements.bmc_firmware import (
        enrich_hosts_with_bmc_firmware,
        refine_bmc_hardware_type,
        scan_bmc_firmware,
    )
    from gdoc2netcfg.supplements.snmp import (
        enrich_hosts_with_snmp,
        scan_snmp,
    )

    # Minimal pipeline to get hosts with IPs, then merge stored device
    # credentials (Password for BMC IPMI, SNMP Community for SNMP).
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    hosts = _build_hosts_from_csvs(config, csv_data)
    _merge_credentials_into_hosts(hosts, config)

    reachability = _load_or_run_reachability(config, hosts, force=args.force)
    _print_reachability_summary(reachability, hosts)

    # Scan BMC firmware and reclassify legacy BMCs before SNMP
    age = None if args.force else _fresh_scan_age(config, "bmc_firmware")
    if age is not None:
        print(f"Using cached bmc_firmware scan ({age:.0f}s old).", file=sys.stderr)
        bmc_fw_data = _load_latest_from_db(config, "load_latest_bmc_firmware") or {}
    else:
        print("\nScanning BMC firmware...", file=sys.stderr)
        bmc_fw_data = scan_bmc_firmware(
            hosts,
            _load_latest_from_db(config, "load_latest_bmc_firmware"),
            verbose=True,
            reachability=reachability,
        )
        if bmc_fw_data:
            _save_to_discovery_db(
                config, "bmc_firmware", "save_bmc_firmware", bmc_fw_data,
            )
    enrich_hosts_with_bmc_firmware(hosts, bmc_fw_data)
    refine_bmc_hardware_type(hosts)

    age = None if args.force else _fresh_scan_age(config, "snmp")
    if age is not None:
        print(f"Using cached snmp scan ({age:.0f}s old).", file=sys.stderr)
        snmp_data = _load_latest_from_db(config, "load_latest_snmp") or {}
    else:
        print("\nScanning SNMP...", file=sys.stderr)
        snmp_data = scan_snmp(
            hosts,
            _load_latest_from_db(config, "load_latest_snmp"),
            verbose=True,
            reachability=reachability,
        )
        if snmp_data:
            _save_to_discovery_db(config, "snmp", "save_snmp", snmp_data)

    enrich_hosts_with_snmp(hosts, snmp_data)

    # Run validation
    validation_result = validate_snmp_availability(hosts, reachability)

    # Report
    hosts_with_snmp = sum(1 for h in hosts if h.snmp_data is not None)
    hosts_up = sum(1 for r in reachability.values() if r.is_up)
    print(f"\nSNMP data for {hosts_with_snmp}/{len(hosts)} hosts "
          f"({hosts_up} reachable).")

    if validation_result.violations:
        print()
        print(validation_result.report())

    return 1 if validation_result.has_errors else 0


# Subcommand: bmc-firmware
# ---------------------------------------------------------------------------

def cmd_bmc_firmware(args: argparse.Namespace) -> int:
    """Scan BMCs for firmware information."""
    config = _load_config(args)

    from gdoc2netcfg.derivations.hardware import (
        HARDWARE_SUPERMICRO_BMC,
        HARDWARE_SUPERMICRO_BMC_LEGACY,
    )
    from gdoc2netcfg.supplements.bmc_firmware import (
        enrich_hosts_with_bmc_firmware,
        refine_bmc_hardware_type,
        scan_bmc_firmware,
    )

    # Minimal pipeline to get hosts with IPs, then merge stored device
    # credentials. BMC IPMI creds come from each BMC host's Password column
    # (username:password), stored root-only in credentials.db.
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    hosts = _build_hosts_from_csvs(config, csv_data)
    _merge_credentials_into_hosts(hosts, config)

    reachability = _load_or_run_reachability(config, hosts, force=args.force)
    _print_reachability_summary(reachability, hosts)

    # Scan BMC firmware
    age = None if args.force else _fresh_scan_age(config, "bmc_firmware")
    if age is not None:
        print(f"Using cached bmc_firmware scan ({age:.0f}s old).", file=sys.stderr)
        fw_data = _load_latest_from_db(config, "load_latest_bmc_firmware") or {}
    else:
        print("\nScanning BMC firmware...", file=sys.stderr)
        fw_data = scan_bmc_firmware(
            hosts,
            _load_latest_from_db(config, "load_latest_bmc_firmware"),
            verbose=True,
            reachability=reachability,
        )
        if fw_data:
            _save_to_discovery_db(
                config, "bmc_firmware", "save_bmc_firmware", fw_data,
            )

    # Enrich and refine
    enrich_hosts_with_bmc_firmware(hosts, fw_data)
    refine_bmc_hardware_type(hosts)

    # Report
    bmcs_total = sum(
        1 for h in hosts
        if h.hardware_type in (HARDWARE_SUPERMICRO_BMC, HARDWARE_SUPERMICRO_BMC_LEGACY)
    )
    bmcs_with_info = sum(1 for h in hosts if h.bmc_firmware_info is not None)
    legacy_count = sum(
        1 for h in hosts if h.hardware_type == HARDWARE_SUPERMICRO_BMC_LEGACY
    )

    print(f"\nBMC firmware info for {bmcs_with_info}/{bmcs_total} BMCs.")
    if legacy_count > 0:
        print(f"{legacy_count} legacy BMC(s) detected (X9 or earlier, no SNMP).")

    return 0


# ---------------------------------------------------------------------------
# Subcommand: snmp-switch
# ---------------------------------------------------------------------------

def cmd_snmp_switch(args: argparse.Namespace) -> int:
    """Scan switches for bridge/topology data via SNMP."""
    config = _load_config(args)

    from gdoc2netcfg.supplements.bridge import (
        enrich_hosts_with_bridge_data,
        scan_bridge,
    )

    # Minimal pipeline to get hosts with IPs, then merge the stored SNMP
    # community strings the bridge scan authenticates with.
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    hosts = _build_hosts_from_csvs(config, csv_data)
    _merge_credentials_into_hosts(hosts, config)

    reachability = _load_or_run_reachability(config, hosts, force=args.force)
    _print_reachability_summary(reachability, hosts)

    age = None if args.force else _fresh_scan_age(config, "bridge")
    if age is not None:
        print(f"Using cached bridge scan ({age:.0f}s old).", file=sys.stderr)
        bridge_data = _load_latest_from_db(config, "load_latest_bridge") or {}
    else:
        print("\nScanning bridge data...", file=sys.stderr)
        bridge_data = scan_bridge(
            hosts,
            _load_latest_from_db(config, "load_latest_bridge"),
            verbose=True,
            reachability=reachability,
        )
        if bridge_data:
            _save_to_discovery_db(config, "bridge", "save_bridge", bridge_data)

    enrich_hosts_with_bridge_data(hosts, bridge_data)

    # Run bridge validations
    from gdoc2netcfg.constraints.bridge_validation import (
        validate_lldp_topology,
        validate_mac_connectivity,
        validate_vlan_names,
    )
    from gdoc2netcfg.derivations.host_builder import build_inventory

    inventory = build_inventory(hosts, config.site)

    vlan_result = validate_vlan_names(hosts, config.site)
    mac_result = validate_mac_connectivity(inventory)
    lldp_result = validate_lldp_topology(inventory)

    # Report
    switches_with_data = sum(1 for h in hosts if h.bridge_data is not None)
    total_macs = sum(
        len(h.bridge_data.mac_table) for h in hosts if h.bridge_data is not None
    )
    print(f"\nBridge data for {switches_with_data} switches "
          f"({total_macs} MAC table entries).")

    # Report validation results
    has_errors = False
    validations = [
        ("VLAN names", vlan_result),
        ("MAC connectivity", mac_result),
        ("LLDP topology", lldp_result),
    ]
    for name, vr in validations:
        if vr.violations:
            print(f"\n{name}:")
            print(vr.report())
        if vr.has_errors:
            has_errors = True

    return 1 if has_errors else 0


# ---------------------------------------------------------------------------
# Subcommand: bridge scan
# ---------------------------------------------------------------------------

def cmd_bridge_scan(args: argparse.Namespace) -> int:
    """Scan all switches (SNMP + NSDP) and validate."""
    config = _load_config(args)

    from gdoc2netcfg.constraints.bridge_validation import (
        validate_lldp_topology,
        validate_mac_connectivity,
        validate_vlan_names,
    )
    from gdoc2netcfg.derivations.host_builder import build_inventory
    from gdoc2netcfg.supplements.bridge import (
        enrich_hosts_with_bridge_data,
        scan_bridge,
    )
    from gdoc2netcfg.supplements.nsdp import (
        enrich_hosts_with_nsdp,
        scan_nsdp,
    )

    # Build hosts from cached CSVs, then merge stored SNMP community strings
    # for the SNMP bridge scan (NSDP needs no credentials).
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    hosts = _build_hosts_from_csvs(config, csv_data)
    _merge_credentials_into_hosts(hosts, config)

    reachability = _load_or_run_reachability(config, hosts, force=args.force)
    _print_reachability_summary(reachability, hosts)

    # SNMP bridge scan
    age = None if args.force else _fresh_scan_age(config, "bridge")
    if age is not None:
        print(f"Using cached bridge scan ({age:.0f}s old).", file=sys.stderr)
        bridge_data = _load_latest_from_db(config, "load_latest_bridge") or {}
    else:
        print("\nScanning bridge data via SNMP...", file=sys.stderr)
        bridge_data = scan_bridge(
            hosts,
            _load_latest_from_db(config, "load_latest_bridge"),
            verbose=True,
            reachability=reachability,
        )
        if bridge_data:
            _save_to_discovery_db(config, "bridge", "save_bridge", bridge_data)
    enrich_hosts_with_bridge_data(hosts, bridge_data)

    # NSDP scan
    age = None if args.force else _fresh_scan_age(config, "nsdp")
    if age is not None:
        print(f"Using cached nsdp scan ({age:.0f}s old).", file=sys.stderr)
        nsdp_data = _load_latest_from_db(config, "load_latest_nsdp") or {}
    else:
        print("\nScanning switches via NSDP...", file=sys.stderr)
        nsdp_data = scan_nsdp(
            hosts,
            _load_latest_from_db(config, "load_latest_nsdp"),
            verbose=True,
            last_changed=_load_latest_from_db(config, "nsdp_last_changed"),
        ).data
        if nsdp_data:
            _save_to_discovery_db(config, "nsdp", "save_nsdp", nsdp_data)
    enrich_hosts_with_nsdp(hosts, nsdp_data)

    # Run bridge validations
    inventory = build_inventory(hosts, config.site)
    vlan_result = validate_vlan_names(hosts, config.site)
    mac_result = validate_mac_connectivity(inventory)
    lldp_result = validate_lldp_topology(inventory)

    total = sum(1 for h in hosts if h.switch_data is not None)
    print(f"\n{total} switch(es) with data.")

    # Report validation results
    has_errors = False
    validations = [
        ("VLAN names", vlan_result),
        ("MAC connectivity", mac_result),
        ("LLDP topology", lldp_result),
    ]
    for name, vr in validations:
        if vr.violations:
            print(f"\n{name}:")
            print(vr.report())
        if vr.has_errors:
            has_errors = True

    return 1 if has_errors else 0


# ---------------------------------------------------------------------------
# Subcommand: bridge show
# ---------------------------------------------------------------------------

def cmd_bridge_show(args: argparse.Namespace) -> int:
    """Show cached switch data from all sources."""
    config = _load_config(args)

    from gdoc2netcfg.derivations.host_builder import build_hosts
    from gdoc2netcfg.supplements.bridge import enrich_hosts_with_bridge_data
    from gdoc2netcfg.supplements.nsdp import enrich_hosts_with_nsdp

    # Build hosts from cached CSVs
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    all_records = _parse_device_records(csv_data)

    hosts = build_hosts(all_records, config.site)

    # Load cached switch data (SNMP bridge + NSDP) from the DB
    enrich_hosts_with_bridge_data(
        hosts, _load_latest_from_db(config, "load_latest_bridge"),
    )
    enrich_hosts_with_nsdp(
        hosts, _load_latest_from_db(config, "load_latest_nsdp"),
    )

    # Collect switches that have unified switch_data
    switches = [h for h in hosts if h.switch_data is not None]

    if not switches:
        print("No switch data cached. Run 'gdoc2netcfg bridge scan' first.")
        return 1

    switches.sort(key=lambda h: h.hostname)

    for host in switches:
        print(f"\n{'='*60}")
        print(host.hostname)
        print("=" * 60)
        _print_switch_data(host.switch_data)

    print(f"\n{len(switches)} switch(es).")
    return 0


# Port name prefixes that identify virtual/internal interfaces
_VIRTUAL_PORT_PREFIXES = ("po", "lag ", "cpu ", "tunnel", "loopback", "logical")


def _human_bytes(n: int) -> str:
    """Format byte count as compact human-readable string."""
    if n < 1_000:
        return f"{n} B"
    if n < 10_000:
        return f"{n / 1_000:.1f} K"
    if n < 1_000_000:
        return f"{n / 1_000:.0f} K"
    if n < 10_000_000:
        return f"{n / 1_000_000:.1f} M"
    if n < 1_000_000_000:
        return f"{n / 1_000_000:.0f} M"
    if n < 10_000_000_000:
        return f"{n / 1_000_000_000:.1f} G"
    return f"{n / 1_000_000_000:.0f} G"


def _is_physical_port(port_id: int, port_name: str | None) -> bool:
    """Return True for physical ports, False for virtual interfaces."""
    if port_name is not None:
        name_lower = port_name.lower()
        if any(name_lower.startswith(p) for p in _VIRTUAL_PORT_PREFIXES):
            return False
    # VLAN SVIs on Cisco use ifIndex >= 100000
    return port_id < 100000


def _natural_sort_key(name: str) -> list:
    """Sort key for names with embedded numbers (gi2 before gi10)."""
    return [
        int(part) if part.isdigit() else part.lower()
        for part in re.split(r"(\d+)", name)
    ]


def _print_switch_data(data: SwitchData) -> None:
    """Print unified switch data, grouped per-port."""
    _POE_ADMIN = {1: "enabled", 2: "disabled"}
    _POE_DETECT = {
        1: "disabled", 2: "searching", 3: "delivering",
        4: "fault", 5: "test", 6: "other-fault",
    }

    # Build port_id -> port_name mapping from port_status
    port_names: dict[int, str] = {
        ps.port_id: ps.port_name
        for ps in data.port_status
        if ps.port_name
    }

    def label_for(pid: int) -> str:
        return port_names.get(pid, f"Port {pid}")

    # Filter to physical ports only and sort naturally
    physical = [
        ps for ps in data.port_status
        if _is_physical_port(ps.port_id, ps.port_name)
    ]
    physical.sort(
        key=lambda ps: (
            _natural_sort_key(ps.port_name) if ps.port_name
            else [ps.port_id]
        )
    )

    # Build per-port lookup tables
    pvid_map = dict(data.port_pvids)
    stats_map = {ps.port_id: ps for ps in data.port_stats}

    lldp_map: dict[int, list[tuple[str, str, str]]] = {}
    if data.lldp_neighbors:
        for port_id, rsys, rport, rmac, rdesc in data.lldp_neighbors:
            # Prefer the neighbour's interface name over its port ID
            # (often just a MAC) for display.
            lldp_map.setdefault(port_id, []).append(
                (rsys, rdesc or rport, rmac)
            )

    poe_map: dict[int, tuple[int, int]] = {}
    if data.poe_status:
        for port_id, admin, detect in data.poe_status:
            poe_map[port_id] = (admin, detect)

    macs_map: dict[int, set[str]] = {}
    if data.mac_table:
        for mac, _vlan_id, port_id, _port_name in data.mac_table:
            macs_map.setdefault(port_id, set()).add(mac)

    # Device info
    if data.model:
        print(f"Model:    {data.model}")
    if data.firmware_version:
        print(f"Firmware: {data.firmware_version}")
    if data.port_count is not None:
        print(f"Ports:    {data.port_count}")
    if data.serial_number:
        print(f"Serial:   {data.serial_number}")

    # Per-port display
    if physical:
        max_lbl = max(len(label_for(ps.port_id)) for ps in physical)
        indent = " " * (max_lbl + 4)

        print("\nPorts:")
        for ps in physical:
            lbl = label_for(ps.port_id)
            pvid = pvid_map.get(ps.port_id)

            if ps.is_up:
                link_part = f"UP {ps.speed_mbps:>5d} Mbps"
            else:
                link_part = "DOWN"

            pvid_str = (
                f"  VLAN {pvid:4d}" if pvid is not None else ""
            )

            # Traffic stats inline (human-readable).  Counters the
            # switch doesn't expose are None and shown as "-".
            stats = stats_map.get(ps.port_id)
            if stats and (stats.bytes_rx or stats.bytes_tx):
                err = f"  Err {stats.errors}" if stats.errors else ""
                rx = _human_bytes(stats.bytes_rx) if stats.bytes_rx is not None else "-"
                tx = _human_bytes(stats.bytes_tx) if stats.bytes_tx is not None else "-"
                stats_str = f"  RX {rx:>5s}  TX {tx:>5s}{err}"
            else:
                stats_str = ""

            print(
                f"  {lbl:<{max_lbl}}  {link_part:<13s}"
                f"{pvid_str}{stats_str}"
            )

            # PoE sub-line
            poe = poe_map.get(ps.port_id)
            if poe:
                admin_str = _POE_ADMIN.get(poe[0], str(poe[0]))
                detect_str = _POE_DETECT.get(poe[1], str(poe[1]))
                print(f"{indent}PoE: {admin_str}/{detect_str}")

            # LLDP sub-lines
            for rsys, rport, rmac in lldp_map.get(ps.port_id, []):
                if rsys:
                    print(
                        f"{indent}LLDP: {rsys} "
                        f"port={rport} mac={rmac}"
                    )
                else:
                    print(f"{indent}LLDP: mac={rmac} port={rport}")

            # MAC count sub-line
            unique_macs = macs_map.get(ps.port_id)
            if unique_macs:
                n = len(unique_macs)
                if n <= 3:
                    for mac in sorted(unique_macs):
                        print(f"{indent}MAC: {mac}")
                else:
                    print(f"{indent}MACs: {n} learned")

    # VLANs (switch-wide) — translate port IDs to names, filter virtual
    physical_ids = {ps.port_id for ps in physical}
    if data.vlans:

        def _port_set_str(ports: frozenset[int]) -> str:
            named = sorted(
                (label_for(p) for p in ports if p in physical_ids),
                key=_natural_sort_key,
            )
            return ",".join(named)

        print("\nVLANs:")
        for vlan in sorted(data.vlans, key=lambda v: v.vlan_id):
            members = _port_set_str(vlan.member_ports)
            if vlan.name:
                header = f"  VLAN {vlan.vlan_id:4d} {vlan.name!r}"
            else:
                header = f"  VLAN {vlan.vlan_id:4d}"
            parts = [f"{header}: members={{{members}}}"]
            if vlan.tagged_ports:
                parts.append(
                    f"tagged={{{_port_set_str(vlan.tagged_ports)}}}"
                )
            if vlan.untagged_ports:
                parts.append(
                    f"untagged={{{_port_set_str(vlan.untagged_ports)}}}"
                )
            print(" ".join(parts))

    # Switch Config (fields available from NSDP)
    config_items: list[tuple[str, str]] = []
    if data.vlan_engine is not None:
        _VLAN_ENGINE = {
            0: "Disabled", 1: "Basic Port-Based",
            4: "Advanced 802.1Q",
        }
        config_items.append(
            ("VLAN Engine", _VLAN_ENGINE.get(
                data.vlan_engine, str(data.vlan_engine)
            ))
        )
    if data.qos_engine is not None:
        _QOS_ENGINE = {
            0: "Disabled", 1: "Port-Based", 2: "802.1p",
        }
        config_items.append(
            ("QoS Engine", _QOS_ENGINE.get(
                data.qos_engine, str(data.qos_engine)
            ))
        )
    if data.port_mirroring_dest is not None:
        if data.port_mirroring_dest == 0:
            mirror_str = "Disabled"
        else:
            mirror_str = f"Port {data.port_mirroring_dest}"
        config_items.append(("Port Mirroring", mirror_str))
    if data.igmp_snooping_enabled is not None:
        config_items.append((
            "IGMP Snooping",
            "Enabled" if data.igmp_snooping_enabled else "Disabled",
        ))
    if data.broadcast_filtering is not None:
        config_items.append((
            "Broadcast Filtering",
            "Enabled" if data.broadcast_filtering else "Disabled",
        ))
    if data.loop_detection is not None:
        config_items.append((
            "Loop Detection",
            "Enabled" if data.loop_detection else "Disabled",
        ))

    if config_items:
        print("\nSwitch Config:")
        max_label = max(len(label) for label, _ in config_items)
        for label, value in config_items:
            print(f"  {label:<{max_label}}  {value}")


# ---------------------------------------------------------------------------
# Subcommand: nsdp scan
# ---------------------------------------------------------------------------

def cmd_nsdp_scan(args: argparse.Namespace) -> int:
    """Scan Netgear switches via NSDP unicast queries."""
    config = _load_config(args)

    from gdoc2netcfg.derivations.host_builder import build_hosts
    from gdoc2netcfg.supplements.nsdp import (
        NSDP_HARDWARE_TYPES,
        enrich_hosts_with_nsdp,
        scan_nsdp,
    )

    # Minimal pipeline to get hosts with IPs
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    all_records = _parse_device_records(csv_data)

    hosts = build_hosts(all_records, config.site)

    age = None if args.force else _fresh_scan_age(config, "nsdp")
    if age is not None:
        print(f"Using cached nsdp scan ({age:.0f}s old).", file=sys.stderr)
        nsdp_data = _load_latest_from_db(config, "load_latest_nsdp") or {}
        scan_result = None
    else:
        scan_result = scan_nsdp(
            hosts,
            _load_latest_from_db(config, "load_latest_nsdp"),
            verbose=True,
            last_changed=_load_latest_from_db(config, "nsdp_last_changed"),
        )
        nsdp_data = scan_result.data
        if nsdp_data:
            _save_to_discovery_db(config, "nsdp", "save_nsdp", nsdp_data)

    enrich_hosts_with_nsdp(hosts, nsdp_data)

    # Report - count only Netgear switches
    netgear_hosts = [h for h in hosts if h.hardware_type in NSDP_HARDWARE_TYPES]
    hosts_with_nsdp = sum(1 for h in netgear_hosts if h.nsdp_data is not None)
    if scan_result is None:
        print(
            f"\nNSDP data cached for {hosts_with_nsdp}/{len(netgear_hosts)} "
            f"Netgear switches.",
        )
    else:
        print(
            f"\n{len(scan_result.responded)}/{len(scan_result.queried)} "
            f"Netgear switch(es) responded.",
        )

    return 0


# ---------------------------------------------------------------------------
# Subcommand: nsdp show
# ---------------------------------------------------------------------------

def cmd_nsdp_show(args: argparse.Namespace) -> int:
    """Show cached NSDP data for Netgear switches."""
    config = _load_config(args)

    nsdp_data = _load_latest_from_db(config, "load_latest_nsdp")

    if not nsdp_data:
        print("No NSDP data cached. Run 'gdoc2netcfg nsdp scan' first.")
        return 1

    for hostname in sorted(nsdp_data.keys()):
        data = nsdp_data[hostname]
        print(f"\n{'='*60}")
        print(f"{hostname}")
        print("=" * 60)
        print(f"Model:    {data.get('model', '?')}")
        print(f"MAC:      {data.get('mac', '?')}")
        print(f"Hostname: {data.get('hostname', '?')}")
        print(f"IP:       {data.get('ip', '?')}")
        print(f"Netmask:  {data.get('netmask', '?')}")
        print(f"Gateway:  {data.get('gateway', '?')}")
        print(f"Firmware: {data.get('firmware_version', '?')}")
        print(f"DHCP:     {data.get('dhcp_enabled', '?')}")
        print(f"Ports:    {data.get('port_count', '?')}")
        print(f"Serial:   {data.get('serial_number', '?')}")

        port_status = data.get("port_status", [])
        if port_status:
            from nsdp.types import LinkSpeed

            print("\nPort Status:")
            for port_id, speed_val in port_status:
                speed = LinkSpeed.from_byte(speed_val)
                print(f"  Port {port_id:2d}: {speed.name}")

        port_pvids = data.get("port_pvids", [])
        if port_pvids:
            print("\nPort PVIDs:")
            for port_id, vlan_id in port_pvids:
                print(f"  Port {port_id:2d}: VLAN {vlan_id}")

        # VLAN memberships
        vlan_members = data.get("vlan_members", [])
        if vlan_members:
            print("\nVLAN Memberships:")
            for vlan_id, members, tagged in vlan_members:
                untagged = set(members) - set(tagged)
                print(f"  VLAN {vlan_id:3d}: members={sorted(members)}")
                if tagged:
                    print(f"            tagged={sorted(tagged)}")
                if untagged:
                    print(f"            untagged={sorted(untagged)}")

        # Port statistics
        port_statistics = data.get("port_statistics", [])
        if port_statistics:
            print("\nPort Statistics:")
            for port_id, rx, tx, errors in port_statistics:
                print(f"  Port {port_id:2d}: RX={rx:,} TX={tx:,} Errors={errors}")

    print(f"\n{len(nsdp_data)} switch(es) in cache.")
    return 0


# ---------------------------------------------------------------------------
# Subcommand: tasmota scan
# ---------------------------------------------------------------------------

def _report_tasmota_discrepancies(discrepancies: list) -> int:
    """Print discrepancies as clear errors; return the process exit code.

    The spreadsheet is the source of truth, so anything the network shows
    that the sheet doesn't sanction is an error, not a hidden warning.
    """
    if not discrepancies:
        return 0
    print(
        f"\nERROR: {len(discrepancies)} discrepancies vs the spreadsheet "
        f"(the golden source of truth):",
        file=sys.stderr,
    )
    for d in discrepancies:
        print(f"  {d.format()}", file=sys.stderr)
    return 1


def cmd_tasmota_scan(args: argparse.Namespace) -> int:
    """Scan for Tasmota devices on the IoT VLAN."""
    config = _load_config(args)

    from gdoc2netcfg.derivations.host_builder import build_hosts
    from gdoc2netcfg.supplements.tasmota import (
        _UNKNOWN_PREFIX,
        enrich_hosts_with_tasmota,
        scan_tasmota,
    )

    # Minimal pipeline to get hosts with IPs.
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    all_records = _parse_device_records(csv_data)
    hosts = build_hosts(all_records, config.site)

    # Console adapters may ask for their web password; a weak secret is a
    # configuration error to fix, not something to derive passwords from.
    web_secret = config.tasmota.web_secret
    if web_secret:
        from gdoc2netcfg.derivations.mqtt_credentials import require_strong_secret
        try:
            require_strong_secret(web_secret, "web_secret")
        except ValueError as exc:
            print(f"Error: [tasmota] {exc}", file=sys.stderr)
            return 1

    discrepancies: list = []
    age = None if args.force else _fresh_scan_age(config, "tasmota")
    if age is not None:
        print(f"Using cached tasmota scan ({age:.0f}s old).", file=sys.stderr)
        tasmota_data = _load_latest_from_db(config, "load_latest_tasmota") or {}
    else:
        result = scan_tasmota(
            hosts,
            _load_latest_from_db(config, "load_latest_tasmota"),
            site=config.site,
            verbose=True,
            web_secret=web_secret,
        )
        tasmota_data = result.data
        discrepancies = result.discrepancies
        if tasmota_data:
            _save_tasmota_to_db(config, tasmota_data)

    enrich_hosts_with_tasmota(hosts, tasmota_data)

    iot_hosts = [h for h in hosts if h.sheet_type == "IoT"]
    hosts_with_data = sum(1 for h in iot_hosts if h.tasmota_data is not None)
    unknown = [k for k in tasmota_data if k.startswith(_UNKNOWN_PREFIX)]
    print(
        f"\nTasmota data for {hosts_with_data}/{len(iot_hosts)} IoT hosts; "
        f"{len(unknown)} unknown device(s) on the subnet."
    )

    return _report_tasmota_discrepancies(discrepancies)


# ---------------------------------------------------------------------------
# Subcommand: tasmota show
# ---------------------------------------------------------------------------

def cmd_tasmota_show(args: argparse.Namespace) -> int:
    """Show cached Tasmota device data."""
    config = _load_config(args)

    tasmota_data = _load_latest_from_db(config, "load_latest_tasmota")

    if not tasmota_data:
        print("No Tasmota data cached. Run 'gdoc2netcfg tasmota scan' first.")
        return 1

    # Separate known vs unknown
    from gdoc2netcfg.supplements.tasmota import _UNKNOWN_PREFIX

    known = {k: v for k, v in tasmota_data.items() if not k.startswith(_UNKNOWN_PREFIX)}
    unknown = {k: v for k, v in tasmota_data.items() if k.startswith(_UNKNOWN_PREFIX)}

    for hostname, data in sorted(
        known.items(),
        key=lambda kv: _natural_sort_key(kv[1].get("device_name", "")),
    ):
        print(f"\n{'='*60}")
        print(f"{hostname}")
        print("=" * 60)
        print(f"  Device Name:  {data.get('device_name', '?')}")
        print(f"  Friendly:     {data.get('friendly_name', '?')}")
        print(f"  Hostname:     {data.get('hostname', '?')}")
        print(f"  IP:           {data.get('ip', '?')}")
        print(f"  MAC:          {data.get('mac', '?')}")
        print(f"  Firmware:     {data.get('firmware_version', '?')}")
        print(f"  Module:       {data.get('module', '?')}")
        print(f"  Uptime:       {data.get('uptime', '?')}")
        print(f"  WiFi SSID:    {data.get('wifi_ssid', '?')}")
        print(f"  WiFi RSSI:    {data.get('wifi_rssi', '?')}%")
        print(f"  WiFi Signal:  {data.get('wifi_signal', '?')} dBm")
        print(f"  MQTT Host:    {data.get('mqtt_host', '?')}")
        print(f"  MQTT Port:    {data.get('mqtt_port', '?')}")
        print(f"  MQTT Topic:   {data.get('mqtt_topic', '?')}")
        print(f"  MQTT Client:  {data.get('mqtt_client', '?')}")
        mqtt_count = data.get("mqtt_count", 0)
        mqtt_warn = "  ** MQTT DISCONNECTED **" if mqtt_count == 0 else ""
        print(f"  MQTT Count:   {mqtt_count}{mqtt_warn}")

    if unknown:
        print(f"\n{'='*60}")
        print("Unknown devices (not in spreadsheet)")
        print("=" * 60)
        for key in sorted(unknown.keys()):
            data = unknown[key]
            ip = data.get("ip", "?")
            name = data.get("device_name", "?")
            mac = data.get("mac", key[len(_UNKNOWN_PREFIX):])
            fw = data.get("firmware_version", "?")
            print(f"  {ip:15s}  {name:20s}  MAC={mac}  fw={fw}")

    print(f"\n{len(known)} known + {len(unknown)} unknown device(s) in cache.")
    return 0


# ---------------------------------------------------------------------------
# Subcommand: tasmota configure
# ---------------------------------------------------------------------------

def _tasmota_hosts(config):
    """Enriched host list with tasmota_data attached (same path as configure)."""
    from gdoc2netcfg.supplements.tasmota import enrich_hosts_with_tasmota

    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    hosts = _build_hosts_from_csvs(config, csv_data)
    enrich_hosts_with_tasmota(hosts, _load_latest_from_db(config, "load_latest_tasmota"))
    return hosts


def cmd_tasmota_configure(args: argparse.Namespace) -> int:
    """Push configuration to Tasmota devices."""
    config = _load_config(args)

    if not args.host and not args.configure_all:
        print("Error: specify a hostname or use --all", file=sys.stderr)
        return 1

    if not config.homeassistant.mqtt.host:
        print(
            "Error: [homeassistant.mqtt] host not configured in gdoc2netcfg.toml",
            file=sys.stderr,
        )
        return 1

    # Fail loud before deriving: an empty/weak secret would otherwise push a
    # password(secret="", host) credential the broker never accepts, breaking
    # the device's MQTT connection (spec §6, strong-secret guard per consumer).
    from gdoc2netcfg.derivations.mqtt_credentials import require_strong_secret
    try:
        require_strong_secret(config.tasmota.mqtt_secret)
    except ValueError as exc:
        print(f"Error: [tasmota] {exc}", file=sys.stderr)
        return 1

    from gdoc2netcfg.derivations.console_adapters import is_console_adapter
    from gdoc2netcfg.supplements.tasmota_configure import (
        TargetResolutionError,
        configure_all_tasmota_devices,
        configure_tasmota_device,
        resolve_targets,
    )

    def unresolved(exc: TargetResolutionError) -> int:
        # console_host / syslog_host missing from the inventory or with no
        # leg on a device's VLAN, or a bad Syslog Level cell: all found
        # before the first device is talked to.
        print(f"Error: {exc}\nnothing was sent to any device.", file=sys.stderr)
        return 1

    hosts = _tasmota_hosts(config)

    # Console adapters: their settings need a web password to protect them,
    # so console configuration without a usable web_secret is refused here,
    # before any device is touched. Sites with no adapter are unaffected.
    if any(is_console_adapter(h) for h in hosts) and (
        config.tasmota.console_host or config.tasmota.web_secret
    ):
        try:
            require_strong_secret(config.tasmota.web_secret, "web_secret")
        except ValueError as exc:
            print(
                f"Error: [tasmota] {exc} — it derives the console adapters' "
                "WebPassword, and console_host is set",
                file=sys.stderr,
            )
            return 1

    dry_run = args.dry_run
    force = args.force

    if args.configure_all:
        tasmota_hosts = sorted(
            [h for h in hosts if h.tasmota_data is not None],
            key=lambda h: _natural_sort_key(
                h.tasmota_data.device_name if h.tasmota_data else h.hostname
            ),
        )
        try:
            success, fail = configure_all_tasmota_devices(
                tasmota_hosts, config.homeassistant.mqtt, config.tasmota,
                config.site, hosts,
                dry_run=dry_run, verbose=True, force=force,
            )
        except TargetResolutionError as exc:
            return unresolved(exc)
        print(f"\n{success} succeeded, {fail} failed.")
        return 1 if fail > 0 else 0
    else:
        # Find the specific host
        target = None
        for h in hosts:
            if h.hostname == args.host or h.machine_name == args.host:
                target = h
                break
        if target is None:
            print(f"Error: host '{args.host}' not found", file=sys.stderr)
            return 1
        if target.tasmota_data is None:
            print(
                f"Error: no Tasmota data for '{args.host}'. Run 'tasmota scan' first.",
                file=sys.stderr,
            )
            return 1
        try:
            resolved = resolve_targets(
                [target], hosts, config.site, config.tasmota)[target.hostname]
        except TargetResolutionError as exc:
            return unresolved(exc)
        ok = configure_tasmota_device(
            target, config.homeassistant.mqtt, config.tasmota,
            dry_run=dry_run, verbose=True, force=force, syslog=resolved.syslog,
            console=resolved.console, web_password=resolved.web_password,
        )
        return 0 if ok else 1


# ---------------------------------------------------------------------------
# Subcommand: tasmota show-web-password
# ---------------------------------------------------------------------------


def cmd_tasmota_show_web_password(args: argparse.Namespace) -> int:
    """Print the derived Tasmota WebPassword of console adapter(s).

    WARNING: prints plaintext passwords to stdout by design, for a human
    who needs to log in to an adapter's web page (user ``admin``). Same
    derivation as ``tasmota configure`` pushes (single source of truth);
    reads ``web_secret`` from the site toml, so on prod this runs as root,
    like ``password``. Never contacts a device and never writes a file.

    Same rules as ``wifi show-login``: explicit adapter name(s) or
    ``--all``, never both, and a bare invocation is a usage error rather
    than a fleet-wide plaintext dump. Only console adapters have a web
    password, so any other host name is refused.
    """
    import json

    from gdoc2netcfg.derivations.console_adapters import console_adapters
    from gdoc2netcfg.derivations.mqtt_credentials import (
        require_strong_secret,
        web_password,
    )
    from gdoc2netcfg.supplements.tasmota_http import WEB_USERNAME

    if args.all and args.hosts:
        print(
            "Error: --all cannot be combined with explicit host names",
            file=sys.stderr,
        )
        return 1
    if not args.all and not args.hosts:
        print(
            "Error: specify console adapter name(s), or --all for every "
            "adapter (refusing to guess -- this command prints plaintext "
            "passwords)",
            file=sys.stderr,
        )
        return 1

    config = _load_config(args)
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    hosts = _build_hosts_from_csvs(config, csv_data)

    try:
        require_strong_secret(config.tasmota.web_secret, "web_secret")
        adapters = [entry.adapter for entry in console_adapters(hosts)]
    except ValueError as exc:
        print(f"Error: [tasmota] {exc}", file=sys.stderr)
        return 1

    by_name = {}
    for adapter in adapters:
        by_name[adapter.hostname] = adapter
        by_name.setdefault(adapter.machine_name, adapter)

    if args.all:
        selected = sorted(adapters, key=lambda h: h.hostname)
    else:
        unknown = [name for name in args.hosts if name not in by_name]
        if unknown:
            print(
                f"Error: not console adapters: {', '.join(unknown)}",
                file=sys.stderr,
            )
            return 1
        selected = [by_name[name] for name in args.hosts]

    secret = config.tasmota.web_secret
    if args.json:
        print(json.dumps(
            {h.hostname: {"username": WEB_USERNAME,
                          "password": web_password(secret, h)}
             for h in selected},
            indent=2,
        ))
    else:
        for h in selected:
            print(h.hostname, WEB_USERNAME, web_password(secret, h))
    return 0


# ---------------------------------------------------------------------------
# Subcommand: tasmota register-broker
# ---------------------------------------------------------------------------


def cmd_tasmota_register_broker(args: argparse.Namespace) -> int:
    """Register Tasmota broker logins on the HA Mosquitto add-on."""
    from gdoc2netcfg.derivations.tasmota_credentials import PREFIX, build_logins
    from gdoc2netcfg.supplements.mqtt_broker import register_logins

    config = _load_config(args)
    hosts = _tasmota_hosts(config)

    if not config.homeassistant.ssh_host:
        print("Error: [homeassistant] ssh_host not configured", file=sys.stderr)
        return 1

    try:
        logins = build_logins(config.tasmota.mqtt_secret, hosts)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    verify = (
        (config.homeassistant.mqtt.host, config.homeassistant.mqtt.port)
        if not args.dry_run
        else None
    )
    register_logins(
        config.homeassistant.ssh_host,
        PREFIX,
        logins,
        dry_run=args.dry_run,
        prune=args.prune,
        verify=verify,
    )
    return 0


# ---------------------------------------------------------------------------
# Subcommand: tasmota ha-status
# ---------------------------------------------------------------------------

def cmd_tasmota_ha_status(args: argparse.Namespace) -> int:
    """Check Home Assistant integration for Tasmota devices."""
    config = _load_config(args)

    if not config.homeassistant.url or not config.homeassistant.token:
        print(
            "Error: [homeassistant] url and token must be configured in gdoc2netcfg.toml",
            file=sys.stderr,
        )
        return 1

    from gdoc2netcfg.supplements.tasmota_ha import check_ha_status

    # _build_pipeline already loads tasmota cache and enriches hosts
    _records, hosts, _inventory, _result = _build_pipeline(config)

    tasmota_hosts = [h for h in hosts if h.tasmota_data is not None]
    if not tasmota_hosts:
        print("No Tasmota devices found. Run 'tasmota scan' first.")
        return 1

    ha_status = check_ha_status(tasmota_hosts, config.homeassistant, verbose=True)

    ok = sum(1 for s in ha_status.values() if s.get("exists"))
    total = len(ha_status)
    print(f"\n{ok}/{total} Tasmota devices registered in Home Assistant.")
    return 0


# ---------------------------------------------------------------------------
# Subcommand: tasmota ha-sync
# ---------------------------------------------------------------------------

def cmd_tasmota_ha_sync(args: argparse.Namespace) -> int:
    """Sync Tasmota device metadata to Home Assistant."""
    config = _load_config(args)

    if not config.homeassistant.url or not config.homeassistant.token:
        print(
            "Error: [homeassistant] url and token must be configured in gdoc2netcfg.toml",
            file=sys.stderr,
        )
        return 1

    from gdoc2netcfg.supplements.tasmota_ha import sync_ha_devices

    _records, hosts, _inventory, _result = _build_pipeline(config)

    tasmota_hosts = [h for h in hosts if h.tasmota_data is not None]
    if not tasmota_hosts:
        print("No Tasmota devices found. Run 'tasmota scan' first.")
        return 1

    dry_run = getattr(args, "dry_run", False)
    changes = sync_ha_devices(tasmota_hosts, config.homeassistant, dry_run=dry_run)

    if not changes:
        print("All Tasmota devices already in sync with Home Assistant.")
        return 0

    action = "Would update" if dry_run else "Updated"
    for machine_name, old_val, new_val in changes:
        old_display = f'"{old_val}"' if old_val else "(unset)"
        print(f"  {action} {machine_name:20s}  {old_display} -> \"{new_val}\"")

    print(f"\n{action} {len(changes)} device(s).")
    return 0


# ---------------------------------------------------------------------------
# Subcommands: sensors2mqtt list
# ---------------------------------------------------------------------------


def _sensors2mqtt_hosts(config):
    """Load CSVs and build hosts for sensors2mqtt classification.

    Same fetch/enrich/build path as the ``password`` command (so hostnames
    line up with the rest of the pipeline)."""
    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    return _build_hosts_from_csvs(config, csv_data)


def cmd_sensors2mqtt_list(args: argparse.Namespace) -> int:
    """Show sensors2mqtt classification for all hosts."""
    config = _load_config(args)
    hosts = _sensors2mqtt_hosts(config)

    from gdoc2netcfg.derivations.sensors2mqtt import classify

    print(f"{'hostname':<40}  {'sensors'}")
    print("-" * 50)
    for h in sorted(hosts, key=lambda h: h.hostname):
        try:
            classification = classify(h)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if classification != "blank":
            print(f"{h.hostname:<40}  {classification}")
    return 0


def cmd_sensors2mqtt_register(args: argparse.Namespace) -> int:
    """Register sensors2mqtt broker logins on the HA Mosquitto add-on."""
    from gdoc2netcfg.derivations.sensors2mqtt import PREFIX, build_logins
    from gdoc2netcfg.supplements.mqtt_broker import register_logins

    config = _load_config(args)
    hosts = _sensors2mqtt_hosts(config)

    if not config.homeassistant.ssh_host:
        print("Error: [homeassistant] ssh_host not configured", file=sys.stderr)
        return 1

    try:
        logins = build_logins(config.sensors2mqtt.mqtt_secret, hosts)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    verify = (
        (config.homeassistant.mqtt.host, config.homeassistant.mqtt.port)
        if not args.dry_run
        else None
    )
    register_logins(
        config.homeassistant.ssh_host,
        PREFIX,
        logins,
        dry_run=args.dry_run,
        prune=args.prune,
        verify=verify,
    )
    return 0


def cmd_sensors2mqtt_status(args: argparse.Namespace) -> int:
    """Show sensors2mqtt entity freshness for all non-blank hosts."""
    from datetime import datetime, timezone

    from gdoc2netcfg.supplements.sensors2mqtt_status import query_status

    config = _load_config(args)

    if not config.homeassistant.url or not config.homeassistant.token:
        print(
            "Error: [homeassistant] url and token must be configured in gdoc2netcfg.toml",
            file=sys.stderr,
        )
        return 1

    hosts = _sensors2mqtt_hosts(config)
    status = query_status(
        config.homeassistant,
        hosts,
        config.sensors2mqtt.freshness_seconds,
        datetime.now(timezone.utc),
    )

    if not status:
        print("No sensors2mqtt hosts found (no 'local' or 'remote' Sensors column entries).")
        return 0

    print(f"{'hostname':<40}  {'sel':<8}  {'class':<8}  last_updated")
    print("-" * 80)
    for hostname in sorted(status):
        rec = status[hostname]
        lu = rec["last_updated"].isoformat() if rec["last_updated"] else "-"
        print(f"{hostname:<40}  {rec['selection']:<8}  {rec['class']:<8}  {lu}")
    return 0


# ---------------------------------------------------------------------------
# Subcommand: wifi register-broker
# ---------------------------------------------------------------------------


def cmd_wifi_register_broker(args: argparse.Namespace) -> int:
    """Register WiFi-device broker logins on the HA Mosquitto add-on."""
    from gdoc2netcfg.derivations.wifi_credentials import PREFIX, build_logins
    from gdoc2netcfg.supplements.mqtt_broker import register_logins

    config = _load_config(args)

    if not config.homeassistant.ssh_host:
        print("Error: [homeassistant] ssh_host not configured", file=sys.stderr)
        return 1

    _records, hosts, _inventory, _result = _build_pipeline(config)

    try:
        logins = build_logins(config.wifi.mqtt_secret, hosts)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    verify = (
        (config.homeassistant.mqtt.host, config.homeassistant.mqtt.port)
        if not args.dry_run
        else None
    )
    register_logins(
        config.homeassistant.ssh_host,
        PREFIX,
        logins,
        dry_run=args.dry_run,
        prune=args.prune,
        verify=verify,
    )
    return 0


# ---------------------------------------------------------------------------
# Subcommand: wifi show-login
# ---------------------------------------------------------------------------


def cmd_wifi_show_login(args: argparse.Namespace) -> int:
    """Print derived WiFi-device broker logins (device-side out-of-band config).

    WARNING: prints raw MQTT credentials (plaintext passwords) to stdout by
    design -- this is the only command in the tasmota/wifi/wisp family that
    does. Same derivation as `wifi register-broker` (single source of
    truth): reads `mqtt_secret` from the site toml, so on prod this runs as
    root, like `password`. Unlike `register-broker`, this never contacts the
    broker -- it only prints the locally-derivable username/password pair so
    callers (e.g. `tools/fleet/set_device_vars.py`) can push it to the
    device/OpenWISP side out-of-band. Never writes secrets to a file.

    Requires either explicit host name(s) or `--all`: unlike `password`
    (whose query is a required positional), `hosts` alone is `nargs="*"`, so
    without this gate a bare invocation -- or a typo that drops the
    argument -- would silently dump every WiFi-sheet host's plaintext
    password. `--all` and explicit host names are mutually exclusive.
    """
    import json

    from gdoc2netcfg.derivations.mqtt_credentials import username
    from gdoc2netcfg.derivations.wifi_credentials import (
        PREFIX,
        build_logins,
        select_wifi_hosts,
    )

    if args.all and args.hosts:
        print(
            "Error: --all cannot be combined with explicit host names",
            file=sys.stderr,
        )
        return 1
    if not args.all and not args.hosts:
        print(
            "Error: specify host name(s), or --all for every WiFi-sheet "
            "host (refusing to guess -- this command prints plaintext "
            "passwords)",
            file=sys.stderr,
        )
        return 1

    config = _load_config(args)
    _records, hosts, _inventory, _result = _build_pipeline(config)
    selected = select_wifi_hosts(hosts)

    try:
        machine_names = [h.machine_name for h in selected]
        dupes = sorted({m for m in machine_names if machine_names.count(m) > 1})
        if dupes:
            raise ValueError(
                f"multiple WiFi-sheet hosts share machine_name(s): {', '.join(dupes)}"
            )
        by_machine = {h.machine_name: username(PREFIX, h) for h in selected}
        logins = build_logins(config.wifi.mqtt_secret, hosts)  # collision-checked
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    wanted = sorted(by_machine) if args.all else args.hosts
    unknown = [m for m in wanted if m not in by_machine]
    if unknown:
        print(f"Error: not WiFi-sheet hosts: {', '.join(unknown)}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(
            {m: {"username": by_machine[m], "password": logins[by_machine[m]]}
             for m in wanted},
            indent=2,
        ))
    else:
        for m in wanted:
            print(by_machine[m], logins[by_machine[m]])
    return 0


# ---------------------------------------------------------------------------
# Subcommands: zigbee scan / show / update-sheet
# ---------------------------------------------------------------------------


def cmd_zigbee_scan(args: argparse.Namespace) -> int:
    """Scan Zigbee2MQTT on all configured sites and persist to the DB."""
    config = _load_config(args)

    if not config.zigbee.enabled:
        print(
            "Error: No [zigbee] section configured in gdoc2netcfg.toml",
            file=sys.stderr,
        )
        return 1

    from gdoc2netcfg.supplements.zigbee import (
        raise_for_zigbee_errors,
        scan_zigbee,
    )

    age = None if args.force else _fresh_scan_age(config, "zigbee")
    if age is not None:
        print(f"Using cached zigbee scan ({age:.0f}s old).", file=sys.stderr)
        zigbee_data = _load_latest_from_db(config, "load_latest_zigbee") or {}
        errors: list[str] = []
    else:
        try:
            zigbee_data, errors = scan_zigbee(
                config.site.name,
                config.homeassistant.mqtt,
                _load_latest_from_db(config, "load_latest_zigbee"),
                verbose=True,
            )
        except RuntimeError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        # Persist the sites that scanned BEFORE failing loud, so one
        # unreachable broker can't discard the other site's results.
        if zigbee_data:
            _save_to_discovery_db(config, "zigbee", "save_zigbee", zigbee_data)

    device_count = sum(len(doc["devices"]) for doc in zigbee_data.values())
    print(
        f"\nFound {device_count} Zigbee device(s) across "
        f"{len(zigbee_data)} site(s)."
    )

    raise_for_zigbee_errors(errors)
    return 0


def cmd_zigbee_show(args: argparse.Namespace) -> int:
    """Show cached Zigbee device data."""
    config = _load_config(args)

    from gdoc2netcfg.supplements.zigbee import ZigbeeBridgeInfo, ZigbeeDevice

    zigbee_data = _load_latest_from_db(config, "load_latest_zigbee")
    if not zigbee_data:
        print("No Zigbee data cached. Run 'gdoc2netcfg zigbee scan' first.")
        return 1

    db = _open_databases(config)
    scanned_at = ""
    if db is not None:
        try:
            history = db.discovery.scan_history("zigbee", limit=1)
        finally:
            db.close()
        if history:
            scanned_at = history[0]["finished_at"]

    for site_name, doc in sorted(zigbee_data.items()):
        bridge = ZigbeeBridgeInfo(**doc["bridge"]) if doc["bridge"] else None
        devices = [ZigbeeDevice(**d) for d in doc["devices"].values()]

        print(f"\n{'='*60}")
        print(f"Site: {site_name}  (scanned {scanned_at})")
        print("=" * 60)
        if bridge:
            print(f"  Z2M:         {bridge.z2m_version}")
            print(
                f"  Coordinator: {bridge.coordinator_type} ({bridge.coordinator_ieee})"
            )
            print(f"  Channel:     {bridge.channel}   PAN ID: {bridge.pan_id}")
        print(f"\n  {len(devices)} device(s):")
        for d in sorted(devices, key=lambda x: x.object_id):
            avail = d.availability.upper() if d.availability else "?"
            fw = d.software_build_id or "—"
            print(
                f"  {d.object_id:6s}  {avail:8s}  "
                f"{(d.model_id or d.model):25s}  "
                f"{d.friendly_name:35s}  fw={fw}"
            )

    return 0


def cmd_zigbee_update_sheet(args: argparse.Namespace) -> int:
    """Write cached Zigbee data to the Google Sheet."""
    config = _load_config(args)

    if not config.zigbee.enabled:
        print(
            "Error: No [zigbee] section configured in gdoc2netcfg.toml",
            file=sys.stderr,
        )
        return 1

    if not config.spreadsheet_url:
        print(
            "Error: spreadsheet_url must be configured in the [sheets] section of "
            "gdoc2netcfg.toml\n"
            "  Example: spreadsheet_url = "
            '"https://docs.google.com/spreadsheets/d/{ID}/edit"',
            file=sys.stderr,
        )
        return 1

    if (
        not config.sheets_config.credentials_file
        and not config.sheets_config.service_account_file
    ):
        print(
            "Error: [sheets] credentials_file or service_account_file must be "
            "configured in gdoc2netcfg.toml",
            file=sys.stderr,
        )
        return 1

    from gdoc2netcfg.supplements.zigbee import ZigbeeBridgeInfo, ZigbeeDevice
    from gdoc2netcfg.supplements.zigbee_sheet import update_zigbee_sheet

    zigbee_data = _load_latest_from_db(config, "load_latest_zigbee") or {}

    # Each site manages only its own rows: project every configured
    # site's registry view directly (one row per site per device).
    # DB data for a site no longer configured (stale until the next
    # scan tombstones it) is skipped loudly.
    this_site = config.site.name
    configured = {this_site.strip().lower()}
    bridge_infos: dict[str, ZigbeeBridgeInfo | None] = {}
    all_devices: list[ZigbeeDevice] = []
    for site_name, doc in sorted(zigbee_data.items()):
        if site_name.strip().lower() not in configured:
            print(
                f"Skipping site '{site_name}': in the database but not "
                "this site ([zigbee])",
                file=sys.stderr,
            )
            continue
        bridge_infos[site_name] = (
            ZigbeeBridgeInfo(**doc["bridge"]) if doc["bridge"] else None
        )
        all_devices.extend(
            ZigbeeDevice(**device)
            for _ieee, device in sorted(doc["devices"].items())
        )

    if this_site not in zigbee_data:
        print(
            f"Warning: no data for site '{this_site}'. "
            "Run 'gdoc2netcfg zigbee scan' first.",
            file=sys.stderr,
        )
    bridge_infos.setdefault(this_site, None)

    if not all_devices:
        print("No Zigbee data to write. Run 'gdoc2netcfg zigbee scan' first.")
        return 1

    dry_run = getattr(args, "dry_run", False)

    try:
        written = update_zigbee_sheet(
            config,
            all_devices,
            bridge_infos,
            dry_run=dry_run,
            verbose=True,
        )
    except RuntimeError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    action = "Would write" if dry_run else "Wrote"
    print(f"\n{action} {written} row(s) to '{config.zigbee.sheet_name}'.")
    return 0


# ---------------------------------------------------------------------------
# Subcommand: password
# ---------------------------------------------------------------------------

def cmd_password(args: argparse.Namespace) -> int:
    """Look up device credentials by hostname, IP, or MAC."""
    config = _load_config(args)

    from gdoc2netcfg.utils.lookup import (
        available_credential_fields,
        get_credential_fields,
        lookup_host,
        suggest_matches,
    )

    csv_data = _load_cached_csvs(config)
    _enrich_site_from_sheets(config, csv_data)
    hosts = _build_hosts_from_csvs(config, csv_data)

    results = lookup_host(args.query, hosts)

    if not results:
        print(f"Error: no device found matching '{args.query}'", file=sys.stderr)
        suggestions = suggest_matches(args.query, hosts)
        if suggestions:
            print("Did you mean?", file=sys.stderr)
            for s in suggestions:
                print(f"  {s}", file=sys.stderr)
        return 1

    if len(results) > 1:
        print(
            f"Note: {len(results)} matches found, using best match.",
            file=sys.stderr,
        )

    best = results[0]
    host = best.host

    from gdoc2netcfg.sources.credentials import credential_field_names
    from gdoc2netcfg.utils.lookup import CREDENTIAL_TYPES, split_login

    # --type ipmi: credentials come from the associated BMC host's single
    # Password column (username:password), not the queried host itself.
    cred_host = host
    if args.credential_type == "ipmi":
        if host.hostname.startswith("bmc."):
            cred_host = host
        else:
            bmc_hostname = f"bmc.{host.hostname}"
            match = next(
                (h for h in hosts if h.hostname == bmc_hostname), None,
            )
            if match is None:
                print(
                    f"Error: no BMC host ({bmc_hostname}) found for "
                    f"'{host.hostname}'",
                    file=sys.stderr,
                )
                return 1
            cred_host = match
        requested = {"Password"}
    elif args.field_name is not None:
        requested = {args.field_name}
    elif args.credential_type is not None:
        requested = set(CREDENTIAL_TYPES.get(args.credential_type, []))
    else:
        requested = set(CREDENTIAL_TYPES["password"])

    credential_names = set(credential_field_names())
    if requested & credential_names:
        cred_path = config.cache.credentials_db_path
        try:
            stored = _load_stored_credentials(config)
        except FileNotFoundError:
            print(
                "Error: no credential store at "
                f"{cred_path}. Run 'gdoc2netcfg fetch' (as root) first.",
                file=sys.stderr,
            )
            return 1
        except sqlite3.OperationalError:
            print(
                "Error: cannot read the credential store "
                f"{cred_path} — credentials are root-only. Re-run with sudo.",
                file=sys.stderr,
            )
            return 1
        cred_host.extra.update(stored.get(cred_host.hostname, {}))

    if args.credential_type == "ipmi":
        raw = cred_host.extra.get("Password", "").strip()
        if not raw:
            print(
                f"Error: BMC {cred_host.hostname} has no Password",
                file=sys.stderr,
            )
            return 1
        user, pw = split_login(raw)
        cred = {}
        if user is not None:
            cred["IPMI Username"] = user
        cred["IPMI Password"] = pw
    else:
        cred = get_credential_fields(
            host, args.credential_type, args.field_name,
        )

    if not cred:
        what = args.field_name or args.credential_type or "password"
        print(
            f"Error: no '{what}' credential found for {host.hostname}",
            file=sys.stderr,
        )
        available = available_credential_fields(host)
        if available:
            print("Available fields:", file=sys.stderr)
            for f in available:
                print(f"  {f}", file=sys.stderr)
        return 1

    if args.quiet:
        for value in cred.values():
            print(value)
    else:
        print(f"Host:       {host.hostname}")
        all_ips = [str(iface.ipv4) for iface in host.interfaces]
        if all_ips:
            print(f"IP:         {', '.join(all_ips)}")
        if host.all_macs:
            print(f"MAC:        {host.all_macs[0]}")
        print(f"Matched by: {best.match_detail}")
        if args.credential_type == "ipmi" and cred_host is not host:
            print(f"IPMI source: {cred_host.hostname}")
        print()
        for field_name, value in cred.items():
            print(f"{field_name}: {value}")

    return 0


# ---------------------------------------------------------------------------
# Subcommand: db (database management and history)
# ---------------------------------------------------------------------------

def cmd_db_info(args: argparse.Namespace) -> int:
    """Show database sizes, scan counts, and status."""
    config = _load_config(args)

    config_path = config.cache.config_db_path
    discovery_path = config.cache.discovery_db_path

    from gdoc2netcfg.storage.base import SchemaVersionError
    from gdoc2netcfg.storage.config_db import ConfigDB
    from gdoc2netcfg.storage.discovery_db import DiscoveryDB

    # Each database must be opened with its own class — the schema
    # version check compares against the class's SCHEMA_VERSION, so a
    # generic BaseDatabase open (version 1) rejects any upgraded DB.
    for label, db_class, db_path in [
        ("Config", ConfigDB, config_path),
        ("Discovery", DiscoveryDB, discovery_path),
    ]:
        if not db_path.exists():
            print(f"{label} DB: not created yet")
            continue

        size_kb = db_path.stat().st_size / 1024
        print(f"{label} DB: {db_path} ({size_kb:.1f} KB)")

        try:
            with db_class(db_path, read_only=True) as db:
                cur = db.connection.execute(
                    "SELECT scan_type, COUNT(*) as cnt, "
                    "MIN(started_at) as oldest, MAX(started_at) as newest "
                    "FROM scans WHERE finished_at IS NOT NULL "
                    "GROUP BY scan_type ORDER BY scan_type"
                )
                rows = cur.fetchall()
                if rows:
                    for scan_type, cnt, oldest, newest in rows:
                        oldest_date = oldest[:10] if oldest else "?"
                        newest_date = newest[:10] if newest else "?"
                        print(f"  {scan_type}: {cnt} scans ({oldest_date} to {newest_date})")
                else:
                    print("  No completed scans.")
        except SchemaVersionError as e:
            print(f"  Error reading database: {e}", file=sys.stderr)

    return 0


def cmd_db_history(args: argparse.Namespace) -> int:
    """Show scan history."""
    config = _load_config(args)

    from gdoc2netcfg.storage import open_databases

    config_path = config.cache.config_db_path
    discovery_path = config.cache.discovery_db_path

    missing = [p for p in [config_path, discovery_path] if not p.exists()]
    if missing:
        for p in missing:
            print(f"Database not found: {p}", file=sys.stderr)
        print(
            "Databases are created by the reachability daemon, the scan "
            "commands, and 'gdoc2netcfg fetch'.",
            file=sys.stderr,
        )
        return 1

    pair = open_databases(config.cache.directory, read_only=True)
    try:
        # Collect scans from both databases
        all_scans = []
        for db in [pair.config, pair.discovery]:
            scans = db.scan_history(
                scan_type=args.scan_type,
                since=args.since,
                limit=args.limit,
            )
            all_scans.extend(scans)

        # Sort by timestamp descending (most recent first) and limit
        all_scans.sort(key=lambda s: s["started_at"], reverse=True)
        all_scans = all_scans[:args.limit]

        if not all_scans:
            print("No scans found matching criteria.")
            return 0

        # Print table
        print(f"{'Started':<20} {'Type':<18} {'Hosts':>5} {'Changed':>7}")
        print("-" * 53)
        for scan in all_scans:
            started = scan["started_at"][:19].replace("T", " ")
            scan_type = scan["scan_type"]
            hosts = scan.get("host_count") or 0
            changed = scan.get("changed_count") or 0
            print(f"{started:<20} {scan_type:<18} {hosts:>5} {changed:>7}")

        print(f"\n{len(all_scans)} scan(s) shown.")
    finally:
        pair.close()

    return 0


def cmd_db_cleanup_incomplete_scans(args: argparse.Namespace) -> int:
    """Delete crashed (never-finished) scans and their orphaned rows.

    Manual admin housekeeping.  Cleanup is intentionally NOT run on open
    (an orphaned in-progress scan must never crash a routine open, and
    reads already ignore unfinished scans), so it is invoked explicitly
    here.  Opens the databases read-write, so it needs write access —
    root on production, where the databases are root-owned.
    """
    config = _load_config(args)

    import sqlite3

    from gdoc2netcfg.storage import open_databases

    config_path = config.cache.config_db_path
    discovery_path = config.cache.discovery_db_path

    missing = [p for p in [config_path, discovery_path] if not p.exists()]
    if missing:
        for p in missing:
            print(f"Database not found: {p}", file=sys.stderr)
        return 1

    try:
        pair = open_databases(config.cache.directory)
    except sqlite3.OperationalError as e:
        print(
            f"Cannot open databases for writing: {e}\n"
            "This command modifies the databases — run it as an admin with "
            "write access (root on production, where the DBs are root-owned).",
            file=sys.stderr,
        )
        return 1

    try:
        total = 0
        for label, db in [("Config", pair.config), ("Discovery", pair.discovery)]:
            removed = db.cleanup_incomplete_scans(
                max_age_hours=args.max_age_hours
            )
            total += removed
            print(f"{label} DB: removed {removed} incomplete scan(s)")
        print(f"\nTotal: {total} incomplete scan(s) removed.")
    finally:
        pair.close()

    return 0


# ---------------------------------------------------------------------------
# power (read-only power-topology engine)
# ---------------------------------------------------------------------------

def _zigbee_controls_records(config):
    """Read the cached Zigbee Info sheet's Controls column as controller records.

    The Zigbee Info sheet is fetched and cached like any other [sheets]
    source (as .cache/zigbee.csv); here we read it from the cache (never a
    live spreadsheet) and parse its Controls column. No cached sheet -> no
    zigbee edges.
    """
    from gdoc2netcfg.sources.cache import CSVCache
    from gdoc2netcfg.sources.zigbee_controls import parse_zigbee_controls

    cache = CSVCache(config.cache.directory)
    if not cache.has("zigbee"):
        return []
    return parse_zigbee_controls(cache.read("zigbee"))


def _power_graph(args: argparse.Namespace):
    from gdoc2netcfg.supplements.power_topology import build_power_graph

    config = _load_config(args)
    records, hosts, _inventory, _result = _build_pipeline(config)
    records = list(records) + _zigbee_controls_records(config)
    bridge = _load_latest_from_db(config, "load_latest_bridge")
    if bridge is None:
        print("warning: no completed 'bridge' scan — PoE contributes nothing "
              "(run: sudo .venv/bin/gdoc2netcfg bridge --force)", file=sys.stderr)
    graph = build_power_graph(records, hosts, bridge, config.site)
    for w in graph.warnings:
        print(f"warning: {w}", file=sys.stderr)
    return graph, config.site.name


def _power_graph_or_refuse(args: argparse.Namespace):
    """Build the graph, or return None after refusing on a data violation.

    A cycle (``PowerCycleError``) leaves no renderable graph, so it always
    refuses (``--best-effort`` cannot help). Stale-switch violations are
    bypassable with ``--best-effort``. All warnings are printed by
    ``_power_graph`` already; this adds the refusal summary.
    """
    from gdoc2netcfg.supplements.power_topology import PowerCycleError

    try:
        graph, site_name = _power_graph(args)
    except PowerCycleError as e:
        print(f"error: {e}", file=sys.stderr)
        print("error: refusing — the power graph has a cycle; fix the data",
              file=sys.stderr)
        return None

    violations = [w for w in graph.warnings if "stale scan history" in w]
    if violations and not args.best_effort:
        print(f"error: refusing to render on {len(violations)} data "
              f"violation(s); fix the data or pass --best-effort",
              file=sys.stderr)
        return None
    return graph, site_name


def cmd_power_tree(args: argparse.Namespace) -> int:
    from gdoc2netcfg.supplements.power_topology import render_tree

    result = _power_graph_or_refuse(args)
    if result is None:
        return 1
    graph, site_name = result
    print(render_tree(graph, site_name))
    return 0


def cmd_power_downstream(args: argparse.Namespace) -> int:
    from gdoc2netcfg.supplements.power_topology import downstream

    result = _power_graph_or_refuse(args)
    if result is None:
        return 1
    graph, _ = result
    if args.node not in graph.nodes:
        print(f"error: {args.node!r} is not a node in the power graph",
              file=sys.stderr)
        return 1
    for nid in sorted(downstream(graph, args.node)):
        print(f"{graph.nodes[nid].category}: {graph.nodes[nid].label}")
    return 0


def cmd_power_upstream(args: argparse.Namespace) -> int:
    from gdoc2netcfg.supplements.power_topology import render_upstream

    result = _power_graph_or_refuse(args)
    if result is None:
        return 1
    graph, _ = result
    if args.host not in graph.nodes:
        print(f"error: {args.host!r} is not a node in the power graph",
              file=sys.stderr)
        return 1
    print(render_upstream(graph, args.host))
    return 0


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="gdoc2netcfg",
        description="Generate network config files from Google Spreadsheet data.",
    )
    parser.add_argument(
        "-c", "--config",
        help="Path to gdoc2netcfg.toml (default: ./gdoc2netcfg.toml)",
    )

    subparsers = parser.add_subparsers(dest="command")

    # fetch
    subparsers.add_parser("fetch", help="Download CSVs from Google Sheets to cache")

    # generate
    gen_parser = subparsers.add_parser("generate", help="Generate config files")
    gen_parser.add_argument(
        "generators", nargs="*",
        help="Generator names to run (default: all enabled)",
    )
    gen_parser.add_argument(
        "--output-dir",
        help="Base directory to prepend to all relative output paths",
    )
    gen_parser.add_argument(
        "--stdout", action="store_true",
        help="Print output to stdout instead of writing files",
    )
    gen_parser.add_argument(
        "--force", action="store_true",
        help="Generate even if validation errors exist",
    )

    # validate
    subparsers.add_parser("validate", help="Run constraint validation")

    # deploy-check
    deploy_check_parser = subparsers.add_parser(
        "deploy-check",
        help="Report whether /etc matches the generated config (exit 1 if a "
             "deploy is pending)",
    )
    deploy_check_parser.add_argument(
        "--out",
        help="Compare an existing generated tree instead of generating one. "
             "Do NOT point this at the project's out/ — that tree is written by "
             "a deploy, so a stale /etc would compare clean.",
    )
    deploy_check_parser.add_argument(
        "--etc", default=str(deploy_map.ETC),
        help=f"Installed config root (default: {deploy_map.ETC})",
    )
    deploy_check_parser.add_argument(
        "--limit", type=int, default=DEPLOY_CHECK_LIMIT,
        help=f"Paths listed per component (default: {DEPLOY_CHECK_LIMIT})",
    )
    deploy_check_parser.add_argument(
        "--diff-lines", type=int, default=DEPLOY_CHECK_DIFF_LINES,
        help="Diff lines shown per changed file, 0 for no diffs "
             f"(default: {DEPLOY_CHECK_DIFF_LINES}; "
             f"{DEPLOY_CHECK_DIFF_TOTAL} across the whole report)",
    )

    # info
    subparsers.add_parser("info", help="Show pipeline configuration")

    # reachability (subcommand group: scan, publish)
    reach_parser = subparsers.add_parser(
        "reachability", help="Host reachability scanning and MQTT publishing",
    )
    reach_parser.add_argument(
        "--force", action="store_true",
        help="Force re-ping even if the cached reachability scan is <5 min old",
    )
    reach_subparsers = reach_parser.add_subparsers(dest="reach_command")

    reach_scan_parser = reach_subparsers.add_parser(
        "scan", help="Ping all hosts and report up/down",
    )
    reach_scan_parser.add_argument(
        "--force", action="store_true",
        help="Force re-ping even if the cached reachability scan is <5 min old",
    )

    reach_publish_parser = reach_subparsers.add_parser(
        "publish", help="Publish reachability to Home Assistant via MQTT",
    )
    reach_publish_parser.add_argument(
        "--force", action="store_true",
        help="Force re-ping before publishing",
    )
    reach_publish_parser.add_argument(
        "--daemon", action="store_true",
        help="Run continuously, scanning and publishing on an interval",
    )
    reach_publish_parser.add_argument(
        "--interval", type=int, default=300,
        help="Seconds between scans in daemon mode (default: 300)",
    )

    # sshfp
    sshfp_parser = subparsers.add_parser("sshfp", help="Scan hosts for SSH fingerprints")
    sshfp_parser.add_argument(
        "--force", action="store_true",
        help="Force re-scan even if cache is fresh",
    )

    # known-hosts
    known_hosts_parser = subparsers.add_parser(
        "known-hosts", help="Scan hosts for SSH host keys",
    )
    known_hosts_parser.add_argument(
        "--force", action="store_true",
        help="Force re-scan even if cache is fresh",
    )

    # ssl-certs
    ssl_parser = subparsers.add_parser("ssl-certs", help="Scan hosts for SSL/TLS certificates")
    ssl_parser.add_argument(
        "--force", action="store_true",
        help="Force re-scan even if cache is fresh",
    )

    # snmp-host
    snmp_parser = subparsers.add_parser(
        "snmp-host", help="Scan hosts for SNMP system info and interfaces",
    )
    snmp_parser.add_argument(
        "--force", action="store_true",
        help="Force re-scan even if cache is fresh",
    )

    # bmc-firmware
    bmc_parser = subparsers.add_parser("bmc-firmware", help="Scan BMCs for firmware info")
    bmc_parser.add_argument(
        "--force", action="store_true",
        help="Force re-scan even if cache is fresh",
    )

    # snmp-switch
    snmp_switch_parser = subparsers.add_parser(
        "snmp-switch", help="Scan switches for bridge/topology data via SNMP",
    )
    snmp_switch_parser.add_argument(
        "--force", action="store_true",
        help="Force re-scan even if cache is fresh",
    )

    # cron
    cron_parser = subparsers.add_parser("cron", help="Manage scheduled cron jobs")
    cron_subparsers = cron_parser.add_subparsers(dest="cron_command")
    cron_subparsers.add_parser("show", help="Display cron entries that would be installed")
    cron_subparsers.add_parser("install", help="Install cron entries into user's crontab")
    cron_subparsers.add_parser("uninstall", help="Remove gdoc2netcfg cron entries from crontab")
    cron_run_parser = cron_subparsers.add_parser(
        "run",
        help="Run one scheduled job under the cron wrapper "
             "(flock + cron.log + report on stdout only on failure/skip)",
    )
    cron_run_parser.add_argument(
        "name", help="Job name = its lock name (fetch, generate, sshfp, ...)",
    )
    cron_run_parser.add_argument(
        "--tail-lines", type=int, default=200,
        help="Trailing output lines included in a failure report (default: 200)",
    )

    # bridge (unified switch data: SNMP + NSDP)
    bridge_parser = subparsers.add_parser(
        "bridge", help="Unified switch data (SNMP + NSDP)",
    )
    bridge_subparsers = bridge_parser.add_subparsers(dest="bridge_command")

    bridge_scan_parser = bridge_subparsers.add_parser(
        "scan", help="Scan all switches and validate",
    )
    bridge_scan_parser.add_argument(
        "--force", action="store_true",
        help="Force re-scan even if cache is fresh",
    )

    bridge_subparsers.add_parser("show", help="Show cached switch data")

    # nsdp (with subcommands)
    nsdp_parser = subparsers.add_parser(
        "nsdp", help="NSDP switch discovery and info",
    )
    nsdp_subparsers = nsdp_parser.add_subparsers(dest="nsdp_command")

    nsdp_scan_parser = nsdp_subparsers.add_parser(
        "scan", help="Scan Netgear switches via NSDP",
    )
    nsdp_scan_parser.add_argument(
        "--force", action="store_true",
        help="Force re-scan even if cache is fresh",
    )

    nsdp_subparsers.add_parser("show", help="Show cached NSDP data")

    # tasmota (with subcommands)
    tasmota_parser = subparsers.add_parser(
        "tasmota", help="Tasmota IoT device management",
    )
    tasmota_subparsers = tasmota_parser.add_subparsers(dest="tasmota_command")

    tasmota_scan_parser = tasmota_subparsers.add_parser(
        "scan", help="Scan for Tasmota devices on IoT VLAN",
    )
    tasmota_scan_parser.add_argument(
        "--force", action="store_true",
        help="Force re-scan even if cache is fresh",
    )

    tasmota_subparsers.add_parser("show", help="Show cached Tasmota data")

    tasmota_swp = tasmota_subparsers.add_parser(
        "show-web-password",
        help="Print the derived web password of console adapter(s) "
             "(WARNING: prints plaintext passwords to stdout)",
        description="Print the derived Tasmota WebPassword (user 'admin') "
                    "of ESP32 console adapter(s). WARNING: prints plaintext "
                    "passwords to stdout; run as root on prod, like "
                    "`password`. Never contacts a device.",
    )
    tasmota_swp.add_argument(
        "hosts", nargs="*",
        help="Console adapter name(s) to show (mutually exclusive with --all)",
    )
    tasmota_swp.add_argument(
        "--all", action="store_true",
        help="Show every console adapter. Required when no names are given: "
             "a bare invocation is refused.",
    )
    tasmota_swp.add_argument(
        "--json", action="store_true",
        help="Emit {hostname: {username, password}} as JSON",
    )

    tasmota_configure_parser = tasmota_subparsers.add_parser(
        "configure", help="Push configuration to Tasmota devices",
        description="Push configuration to Tasmota devices. --dry-run "
                    "changes nothing; for a console adapter it still reads "
                    "the adapter's console settings over HTTP, because the "
                    "cached scan does not hold them.",
    )
    tasmota_configure_parser.add_argument(
        "host", nargs="?", default=None,
        help="Hostname to configure (omit with --all for all devices)",
    )
    tasmota_configure_parser.add_argument(
        "--all", action="store_true", dest="configure_all",
        help="Configure all known Tasmota devices",
    )
    tasmota_configure_parser.add_argument(
        "--dry-run", action="store_true",
        help="Show what would change without applying",
    )
    tasmota_configure_parser.add_argument(
        "--force", action="store_true",
        help="Apply HA-breaking changes (e.g. Topic rename on connected device)",
    )

    tasmota_subparsers.add_parser(
        "ha-status", help="Check Home Assistant integration status",
    )

    tasmota_ha_sync_parser = tasmota_subparsers.add_parser(
        "ha-sync", help="Sync device metadata (names) to Home Assistant",
    )

    rb = tasmota_subparsers.add_parser(
        "register-broker", help="Register Tasmota broker logins on HA Mosquitto",
    )
    rb.add_argument("--dry-run", action="store_true", help="Show changes without applying")
    rb.add_argument("--prune", action="store_true", help="Remove logins not in current device list")
    tasmota_ha_sync_parser.add_argument(
        "--dry-run", action="store_true",
        help="Show what would be changed without applying",
    )

    # sensors2mqtt (with subcommands)
    s2m_parser = subparsers.add_parser(
        "sensors2mqtt", help="sensors2mqtt MQTT credentials",
    )
    s2m_subparsers = s2m_parser.add_subparsers(dest="s2m_command")
    s2m_subparsers.add_parser("list", help="Show sensors2mqtt host classification")
    s2m_subparsers.add_parser(
        "status", help="Check Home Assistant entity freshness for sensors2mqtt hosts",
    )
    reg = s2m_subparsers.add_parser(
        "register", help="Register sensors2mqtt broker logins on HA Mosquitto",
    )
    reg.add_argument("--dry-run", action="store_true", help="Show changes without applying")
    reg.add_argument("--prune", action="store_true", help="Remove logins not in current host list")

    # wifi (with subcommands)
    wifi_parser = subparsers.add_parser(
        "wifi", help="WiFi infrastructure MQTT credentials",
    )
    wifi_subparsers = wifi_parser.add_subparsers(dest="wifi_command")
    wifi_rb = wifi_subparsers.add_parser(
        "register-broker", help="Register WiFi-device broker logins on HA Mosquitto",
    )
    wifi_rb.add_argument("--dry-run", action="store_true", help="Show changes without applying")
    wifi_rb.add_argument(
        "--prune", action="store_true", help="Remove logins not in current device list",
    )
    wifi_sl = wifi_subparsers.add_parser(
        "show-login",
        help="Print derived WiFi-device broker logins "
             "(WARNING: prints raw MQTT credentials to stdout)",
        description="Print derived WiFi-device broker logins (device-side "
                     "out-of-band config). WARNING: prints raw MQTT "
                     "credentials (plaintext passwords) to stdout; run as "
                     "root on prod, like `password`. Never contacts the "
                     "broker.",
    )
    wifi_sl.add_argument(
        "hosts", nargs="*",
        help="Machine name(s) to show (mutually exclusive with --all)",
    )
    wifi_sl.add_argument(
        "--all", action="store_true",
        help="Show every WiFi-sheet host. Required when no host names are "
             "given -- refuses to guess, since this prints plaintext "
             "passwords",
    )
    wifi_sl.add_argument(
        "--json", action="store_true",
        help='Emit {machine: {"username", "password"}} JSON instead of text lines',
    )

    # zigbee (with subcommands)
    zigbee_parser = subparsers.add_parser(
        "zigbee", help="Zigbee2MQTT device scanning and sheet updates",
    )
    zigbee_subparsers = zigbee_parser.add_subparsers(dest="zigbee_command")

    zigbee_scan_parser = zigbee_subparsers.add_parser(
        "scan", help="Scan Zigbee2MQTT on all configured sites",
    )
    zigbee_scan_parser.add_argument(
        "--force", action="store_true",
        help="Re-scan even if cached data exists",
    )

    zigbee_subparsers.add_parser("show", help="Show cached Zigbee device data")

    zigbee_update_parser = zigbee_subparsers.add_parser(
        "update-sheet", help="Write cached Zigbee data to the Google Sheet",
    )
    zigbee_update_parser.add_argument(
        "--dry-run", action="store_true",
        help="Show what would be written without updating the sheet",
    )

    # db (database management and history)
    db_parser = subparsers.add_parser(
        "db", help="Database management and history queries",
    )
    db_subparsers = db_parser.add_subparsers(dest="db_command")

    db_subparsers.add_parser(
        "info", help="Show database sizes, scan counts, and status",
    )

    db_history_parser = db_subparsers.add_parser(
        "history", help="Show scan history",
    )
    db_history_parser.add_argument(
        "--type", dest="scan_type", default=None,
        help="Filter by scan type (e.g. reachability, ssl_certs)",
    )
    db_history_parser.add_argument(
        "--since", default=None,
        help="Only show scans since this date (ISO 8601, e.g. 2025-06-01)",
    )
    db_history_parser.add_argument(
        "--limit", type=int, default=50,
        help="Maximum number of scans to show (default: 50)",
    )

    db_cleanup_parser = db_subparsers.add_parser(
        "cleanup-incomplete-scans",
        help="Delete crashed (never-finished) scans and their orphaned "
             "rows (admin; needs DB write access, i.e. root on production)",
    )
    db_cleanup_parser.add_argument(
        "--max-age-hours", type=int, default=1,
        help="Only remove unfinished scans older than this many hours, "
             "so a scan currently in progress is spared (default: 1)",
    )

    # password (device credential lookup)
    pwd_parser = subparsers.add_parser(
        "password", help="Look up device credentials",
    )
    pwd_parser.add_argument(
        "query", help="Device: hostname, MAC address, or IP address",
    )
    pwd_type_group = pwd_parser.add_mutually_exclusive_group()
    pwd_type_group.add_argument(
        "--type", "-t", dest="credential_type",
        choices=["password", "snmp", "ipmi"], default=None,
        help="Credential type to look up (default: password)",
    )
    pwd_type_group.add_argument(
        "--field", "-f", dest="field_name", default=None,
        help="Arbitrary extra column name to look up",
    )
    pwd_parser.add_argument(
        "--quiet", "-q", action="store_true",
        help="Output credential value(s) only (for piping/scripting)",
    )

    # power (read-only power-topology engine)
    power_parser = subparsers.add_parser(
        "power", help="Power-dependency topology (read-only)",
    )
    power_subparsers = power_parser.add_subparsers(dest="power_command")
    power_tree = power_subparsers.add_parser(
        "tree", help="Print the power hierarchy as a tree",
    )
    power_down = power_subparsers.add_parser(
        "downstream", help="What loses power if a node is toggled off",
    )
    power_down.add_argument("node", help="Controller node (plug/port/ups/switch)")
    power_up = power_subparsers.add_parser(
        "upstream", help="What controls power to a host",
    )
    power_up.add_argument("host", help="Host machine name")
    for p in (power_tree, power_down, power_up):
        p.add_argument(
            "--best-effort", action="store_true",
            help="Render despite stale-switch/data violations (default: refuse)",
        )

    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    from gdoc2netcfg.cli.cron import cmd_cron

    # Handle db subcommands
    if args.command == "db":
        if args.db_command == "info":
            return cmd_db_info(args)
        elif args.db_command == "history":
            return cmd_db_history(args)
        elif args.db_command == "cleanup-incomplete-scans":
            return cmd_db_cleanup_incomplete_scans(args)
        else:
            db_parser.print_help()
            return 0

    # Handle power subcommands
    if args.command == "power":
        if args.power_command == "tree":
            return cmd_power_tree(args)
        elif args.power_command == "downstream":
            return cmd_power_downstream(args)
        elif args.power_command == "upstream":
            return cmd_power_upstream(args)
        else:
            power_parser.print_help()
            return 0

    # Handle bridge subcommands
    if args.command == "bridge":
        if args.bridge_command == "scan":
            return cmd_bridge_scan(args)
        elif args.bridge_command == "show":
            return cmd_bridge_show(args)
        else:
            bridge_parser.print_help()
            return 0

    # Handle nsdp subcommands
    if args.command == "nsdp":
        if args.nsdp_command == "scan":
            return cmd_nsdp_scan(args)
        elif args.nsdp_command == "show":
            return cmd_nsdp_show(args)
        else:
            nsdp_parser.print_help()
            return 0

    # Handle zigbee subcommands
    if args.command == "zigbee":
        if args.zigbee_command == "scan":
            return cmd_zigbee_scan(args)
        elif args.zigbee_command == "show":
            return cmd_zigbee_show(args)
        elif args.zigbee_command == "update-sheet":
            return cmd_zigbee_update_sheet(args)
        else:
            zigbee_parser.print_help()
            return 0

    # Handle tasmota subcommands
    if args.command == "tasmota":
        if args.tasmota_command == "scan":
            return cmd_tasmota_scan(args)
        elif args.tasmota_command == "show":
            return cmd_tasmota_show(args)
        elif args.tasmota_command == "configure":
            return cmd_tasmota_configure(args)
        elif args.tasmota_command == "show-web-password":
            return cmd_tasmota_show_web_password(args)
        elif args.tasmota_command == "ha-status":
            return cmd_tasmota_ha_status(args)
        elif args.tasmota_command == "ha-sync":
            return cmd_tasmota_ha_sync(args)
        elif args.tasmota_command == "register-broker":
            return cmd_tasmota_register_broker(args)
        else:
            tasmota_parser.print_help()
            return 0

    # Handle sensors2mqtt subcommands
    if args.command == "sensors2mqtt":
        if args.s2m_command == "list":
            return cmd_sensors2mqtt_list(args)
        elif args.s2m_command == "register":
            return cmd_sensors2mqtt_register(args)
        elif args.s2m_command == "status":
            return cmd_sensors2mqtt_status(args)
        else:
            s2m_parser.print_help()
            return 0

    # Handle wifi subcommands
    if args.command == "wifi":
        if args.wifi_command == "register-broker":
            return cmd_wifi_register_broker(args)
        elif args.wifi_command == "show-login":
            return cmd_wifi_show_login(args)
        else:
            wifi_parser.print_help()
            return 0

    # Handle reachability subcommands
    if args.command == "reachability":
        if args.reach_command == "publish":
            return cmd_reachability_publish(args)
        else:
            # Default (no subcommand or "scan") -> scan behavior
            return cmd_reachability_scan(args)

    commands = {
        "fetch": cmd_fetch,
        "generate": cmd_generate,
        "validate": cmd_validate,
        "deploy-check": cmd_deploy_check,
        "info": cmd_info,
        "sshfp": cmd_sshfp,
        "known-hosts": cmd_known_hosts,
        "ssl-certs": cmd_ssl_certs,
        "snmp-host": cmd_snmp_host,
        "bmc-firmware": cmd_bmc_firmware,
        "snmp-switch": cmd_snmp_switch,
        "cron": cmd_cron,
        "password": cmd_password,
    }

    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
