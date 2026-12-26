# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build and Test Commands

```bash
uv run pytest                           # Run all tests
uv run pytest tests/test_models/        # Run tests for a specific module
uv run pytest tests/test_models/test_addressing.py::test_mac_parse  # Run single test
uv run pytest -x                        # Stop on first failure
uv run ruff check src/ tests/           # Lint
uv run gdoc2netcfg fetch                # Download CSVs from Google Sheets
uv run gdoc2netcfg generate dnsmasq_leaf pdns_internal pdns_external recursor_forward --output-dir out
                                        # Welland DNS stack (out/ mirrors /etc)
uv run gdoc2netcfg generate letsencrypt       # Generate certbot cert scripts
uv run gdoc2netcfg generate nagios            # Generate Nagios monitoring config
uv run gdoc2netcfg generate nginx             # Generate nginx reverse proxy configs
uv run gdoc2netcfg generate topology          # Generate Graphviz DOT topology diagram
uv run gdoc2netcfg generate known_hosts        # Generate SSH known_hosts file
uv run gdoc2netcfg generate rsyslog            # Generate per-net remote syslog + logrotate config
uv run gdoc2netcfg generate dnsmasq_logrotate  # Generate /etc/logrotate.d/dnsmasq (out/etc mirror; no toml section needed)
uv run gdoc2netcfg generate conserver          # Generate conserver consoles for ESP32 console adapters (out/etc mirror; no toml section needed)
uv run gdoc2netcfg validate             # Run constraint validation
uv run gdoc2netcfg info                 # Show pipeline configuration
uv run gdoc2netcfg reachability         # Ping all hosts and report up/down
uv run gdoc2netcfg sshfp --force        # Scan SSH fingerprints
uv run gdoc2netcfg known-hosts --force  # Scan SSH host keys (for known_hosts)
uv run gdoc2netcfg ssl-certs --force    # Scan SSL/TLS certificates
uv run gdoc2netcfg snmp-host --force    # Scan hosts for SNMP system info
uv run gdoc2netcfg snmp-switch --force  # Scan switches for bridge/topology via SNMP
uv run gdoc2netcfg bmc-firmware --force # Probe BMC firmware versions via ipmitool
uv run gdoc2netcfg bridge              # Unified switch data (SNMP + NSDP)
uv run gdoc2netcfg nsdp                # Scan Netgear switches via NSDP
uv run gdoc2netcfg cron                # Manage scheduled cron jobs (show/install/uninstall)
uv run gdoc2netcfg cron run <job>      # What the crontab lines call: flock + cron.log + mail on failure
uv run gdoc2netcfg db info             # Show SQLite DB sizes and per-scan_type scan counts
uv run gdoc2netcfg db history          # Show scan history (flags: --type, --since, --limit)
uv run gdoc2netcfg password <query>        # Look up device password by hostname/MAC/IP
uv run gdoc2netcfg password --type snmp <query>  # Look up SNMP community string
uv run gdoc2netcfg password --type ipmi <query>  # Look up IPMI credentials
uv run gdoc2netcfg password --quiet <query>      # Output password only (for piping)
uv run gdoc2netcfg tasmota scan --force    # Scan IoT VLAN for Tasmota devices
uv run gdoc2netcfg tasmota show            # Show cached Tasmota device data
uv run gdoc2netcfg tasmota configure --dry-run --all  # Preview config changes
uv run gdoc2netcfg tasmota configure <host>      # Push config to a specific device
uv run gdoc2netcfg tasmota show-web-password <adapter>...  # Print console adapters' derived web passwords (root; --all required for every adapter)
uv run gdoc2netcfg tasmota ha-status       # Check Home Assistant integration
uv run gdoc2netcfg tasmota register-broker --dry-run  # Preview Tasmota broker login changes
uv run gdoc2netcfg wifi register-broker --dry-run     # Preview WiFi-device broker login changes
uv run gdoc2netcfg wifi show-login <machine>...       # Print derived WiFi-device broker logins (never touches the broker)
uv run gdoc2netcfg wifi show-login --all --json       # Same, for every WiFi-sheet host (--all required, no default dump)
uv run gdoc2netcfg zigbee scan --force     # Scan Zigbee2MQTT sites via MQTT
uv run gdoc2netcfg zigbee show             # Show cached Zigbee device data
uv run gdoc2netcfg zigbee update-sheet --dry-run  # Preview Zigbee sheet updates
uv run gdoc2netcfg reachability publish --force    # One-shot MQTT publish
uv run gdoc2netcfg reachability publish --daemon   # MQTT daemon (5min interval)
uv run scripts/ha-create-reachability-dashboard.py # Generate & deploy HA dashboard
```

Always use `uv run` to execute Python commands. Never use bare `python` or `pip`.

## Development Workflow

Make small, discrete commits as you work. Each logical unit of change (adding a helper function, wiring a parameter through the call chain, adding tests, updating docs) should be its own commit. Don't batch all changes into a single commit at the end.

CI (`.github/workflows/ci.yml`) runs on every branch push, tag push and pull request, so `git push -u origin <branch>` gives a non-main branch a lint+test run; watch it with `gh run watch --exit-status $(gh run list --branch <branch> --event push -L1 --json databaseId -q '.[0].databaseId')` (a bare `gh run watch` prompts once a PR adds a second run). `gh workflow run CI --ref <branch>` starts a run on demand.

### Fail Loud, Never Fabricate

**Never make up data.** If a value can't be resolved, computed, or looked up — raise an error. Don't generate synthetic placeholders, fallback names, or default values that hide the problem. Examples of things to never do:
- Generating a fake port name like `f"port{bridge_port}"` when an ifIndex lookup fails
- Substituting a default value when a required field is missing
- Silently returning `None` or an empty result when something unexpected happens

**Never silently discard data.** If a record, entry, or value can't be processed — raise an error. Don't skip it with `continue` or filter it out. Every piece of input data matters and unexpected data indicates a bug or a gap in our understanding that needs investigation.

**Fail early and loud** so problems surface immediately and get fixed at the root cause. Silent fallbacks and graceful degradation turn small bugs into hard-to-diagnose data quality issues.

*Sheet contract:* every interface row (Machine + IP) carries a MAC or the literal `none` (deliberately DNS-only). Anything else is `missing_mac` at ERROR: `fetch` refuses to cache the sheet set (previous CSVs stay; cron mails root), `generate` exits 1, the daemon refuses to publish. A device sheet the parser cannot read is refused the same way (`SheetFormatError`): no Machine+MAC header in the first 5 rows (an HTML error page), a missing Machine / MAC / IP column, a row whose cell count differs from the header's, no data rows, or no Machine+IP row for this site.

*Validation lives at fetch:* `fetch` runs the full `validate_all` over the same sheet-only model `generate` builds (`cli.main._build_sheet_model`), so any ERROR, whether a per-row field check or a check between hosts such as `ip_multiple_hosts`, keeps the data out of the cache. Later stages should only assert what validation guarantees, never re-validate or skip bad data (audit: issue #84).

## Architecture

`gdoc2netcfg` reads network device data from a Google Spreadsheet and generates configuration files for network infrastructure services (dnsmasq, Nagios, nginx).

### Pipeline

The system is a data pipeline in `src/gdoc2netcfg/`:

```
Sources (sources/)     Fetch CSV from Google Sheets, cache locally, parse into DeviceRecord
    │                  One parser handles Network/IoT/WiFi sheets alike (sheet_type
    │                  drives the hostname suffix — WiFi gets `.wifi`, same as `.iot`);
    │                  also parses VLAN Allocations sheet (vlan_parser.py)
    │
Derivations (derivations/)  Pure functions: IPv4→IPv6, IP→VLAN, hostname, DHCP name, DNS names,
    │                        default IP, hardware type detection, site IP remapping
    │                        host_builder.py orchestrates these into Host objects
    │
Supplements (supplements/)  External enrichment (all cached to .cache/):
    │                        SSHFP (ssh-keyscan), SSL certs, SNMP host info, SNMP bridge/topology,
    │                        BMC firmware (ipmitool), NSDP switch discovery, reachability (ping)
    │
Constraints (constraints/)  Validation: field presence, BMC placement, MAC uniqueness,
    │                        IPv6 consistency, bridge/topology, SNMP availability, SSL certs
    │
Generators (generators/)    Output: dnsmasq_leaf, pdns_internal, pdns_external,
    │                        recursor_forward (the DNS stack, both sites);
    │                        nagios, nginx, letsencrypt, topology (Graphviz DOT)
    │
Config files               Per-host .conf files in output directories
```

Supporting modules:
- `utils/` — shared helpers: IP sort/classification (`ip.py`), DNS/path injection guards (`dns.py`), terminal colours (`terminal.py`)
- `audit/` — compare spreadsheet data against live network state
- `storage/` — SQLite historical storage (`config.db` + `discovery.db`) with delta-based retention; see **SQLite Storage** below

The CLI (`cli/main.py`) wires the pipeline via `_build_pipeline()` which returns `(records, hosts, inventory, validation_result)`. Generators receive a `NetworkInventory` — the fully enriched model with all derivations applied.

### Key Data Flow

1. `sources/parser.py` parses CSV rows into `DeviceRecord` (machine, mac, ip, interface)
2. `derivations/host_builder.py::build_hosts()` groups records by machine name into `Host` objects, each with multiple `NetworkInterface` entries
3. `derivations/dns_names.py::derive_all_dns_names()` computes all DNS name variants per host (hostname, interface, subdomain, ipv4/ipv6 prefix variants)
4. `build_inventory()` creates `NetworkInventory` with precomputed `ip_to_hostname` and `ip_to_macs` indexes
5. Generators consume `NetworkInventory` to produce config files

### BMC Handling

BMCs (Baseboard Management Controllers) are physically separate machines attached to a primary host. When a spreadsheet row has interface="bmc" on machine="big-storage", `build_hosts()` creates a separate host `bmc.big-storage` — not a sub-interface. The BMC gets its own hostname, DNS records, DHCP binding, and PTR entry.

### WiFi Sheet Hosts (gale pucks + OpenMesh APs + VLAN-4 infra mirrors)

The `wifi` sheet (`[sheets] wifi` in `gdoc2netcfg.toml`, fetched by BOTH sites) is parsed
by the standard CSV parser — there is no bespoke source module. Rows get `sheet_type="WiFi"`
and a `.wifi` hostname/DHCP-name suffix (`dns_names.py`), exactly like `.iot`. Per-record
Site filtering (`derivations/ip_remap.py`) gives each site only its own rows: welland gets
the 12 fleet pucks + its 2 welland OpenMesh APs + its three `ten64.wifi`/`wisp.wifi`/
`tenwrt.wifi` VLAN-4 mirrors (see below); monarto gets its 4 OpenMesh APs + its own three
mirrors.

**WiFi-sheet-only Site carry-forward** (`sources/parser.py::parse_csv`): the tab's Site
column is merged per host block in the live spreadsheet (`wifi-sheet-format.py`), so a
merged cell's value exports only on its anchor (first) row of the published CSV — covered
rows read blank. `parse_csv` inherits the immediately preceding row's Site onto a blank-Site
row when that row's machine name matches (a contiguous same-machine block); a genuinely
blank first row of a block stays blank (all-sites). This inheritance is gated on
`sheet_name.lower() == "wifi"` only — other sheets (e.g. `Welland - IP Allocation`) keep
strictly per-row Site semantics, since they legitimately mix a non-blank anchor with blank
all-sites continuation rows for the same machine; global inheritance there would silently
drop those records from every other site's inventory.

OpenWRT fleet puck rows carry two interfaces per host (`wan` + `lan`) sharing one fixed IPv4 — an
exception in `ip_multiple_macs` (`constraints/validators.py`) allows multiple MACs on
one IP when every MAC belongs to the same host. Fleet puck rows also carry `#` (puck number,
never merged — present on both interface rows in the published CSV) and `Serial` (one of the
six columns `wifi-sheet-format.py` merges per host block, so post-format it only exports on
the wan/anchor row) extra columns; `host_builder.py::build_hosts()` takes a host's `extra`
dict from `group[0]`, the FIRST record encountered for that host — the wan row, since it
precedes lan in the sheet — so puck identity depends on wan-row-first ordering, not on
Serial being duplicated onto the lan row. `wifi_data.py::enrich_hosts_with_wifi_data()`
attaches a `WifiData(number, serial)` to `host.wifi_data` from those `group[0]` extras. Rows with
neither column (the OpenMesh APs and the VLAN-4 infra rows below) get no `wifi_data` and
stay out of `pucks.json`; rows with them must be machine-named `puckNN` matching `#` (checked
in `enrich_hosts_with_wifi_data()`, every run) and carry both `wan`/`lan` interfaces
(checked in `generators/wifi.py::_puck_entry`, at generate time). Today all 12 fleet
pucks (`puck01`–`puck12`) qualify.
`generators/wifi.py` iterates hosts with `wifi_data` set to emit `wisp/pucks.json`
(see `[generators.wifi]` in the toml — WELLAND ONLY regardless of which sites fetch the
sheet — and *Models* below).

**VLAN-4 infra mirror rows** (`ten64`, `wisp`, `tenwrt`; one row per machine per site, six
rows total): these record the SAME devices already present in `Welland - IP Allocation`
under their `ten64`/`wisp`/`tenwrt` Network-sheet hostnames, permanently and deliberately.
`wifi-sheet-migrate.py`'s `populate` phase writes their MAC/IP as spreadsheet formulas
pulling from the IP Allocation VLAN-4 rows (single-source maintenance, matched by
Site+Machine+VLAN==4 content, never a fixed row/column — see the script's module docstring);
the published CSV exports the evaluated (site-literal) values. Each site therefore gains
three extra WiFi-sheet hosts, `ten64.wifi`/`wisp.wifi`/`tenwrt.wifi`, alongside the
pre-existing `ten64`/`wisp`/`tenwrt` Network-sheet hosts — identical MAC+IP under two
hostnames. This is a deliberate, additive carve-out in `ip_multiple_macs`
(`constraints/validators.py::_is_cross_sheet_mirror`): the collision is accepted only when
every colliding record on that IP shares one MAC, the owning hosts share one `machine_name`,
the owners are exactly one Network-sheet host and one WiFi-sheet host, and no other host
(DNS-only ones included) sits on that IP — so a genuine same-sheet copy-paste error (e.g. a
BMC row accidentally cloning its parent's exact MAC+IP), an IoT+WiFi copy, or a third host on
a mirror's IP still errors even when an unrelated genuine mirror coexists for the same
machine_name. The same predicate gates `ip_multiple_hosts`. `mac_duplicate_ip` needs no
carve-out — it only fires when one MAC maps to multiple *distinct* IPs, which an
identical-pair mirror can never trigger.

`ten64`/`wisp` infra rows set `Type=static` (address configured on the device itself);
`tenwrt` infra rows set `Type=DHCP:wisp` like the pucks (DHCP-served by wisp's
gwifi-netboot). `dhcp_suppressed()` in `generators/dnsmasq_common.py` checks the `Type` extra
column case-insensitively and skips `dhcp-host` bindings entirely for `DHCP:wisp` (DHCP for
that VLAN is served elsewhere, not ten64's dnsmasq) or `static` (a second binding for an
address already bound elsewhere is a FATAL dnsmasq startup error). A/PTR and other DNS
records still generate normally through the shared sections; only the DHCP binding is
suppressed.

Two one-off scripts support the live-sheet migration onto this `wifi` tab (see each
script's module docstring for full phase/flag details — this is sheet surgery, not
something run as part of the normal pipeline):

- `scripts/wifi-sheet-migrate.py` — phased (`create`/`populate`/`rewrite-refs`/
  `delete-old-rows`/`verify`) migration of gale puck + OpenMesh AP rows out
  of the old `Google WiFi Pucks`/`Welland - IP Allocation` tabs into
  `wifi.welland`; `populate` also overlays each OpenMesh row's Site and appends
  the six VLAN-4 infra rows described above.
- `scripts/wifi-sheet-scan.py` — read-only cross-tab formula and `#REF!` scanner
  used by the `verify` phase above to confirm nothing broke before/after the move.
- `scripts/wifi-sheet-format.py` — idempotent house-style formatter for the tab
  (banding, borders, grid trim, and vertically merging six per-host columns — Site,
  Physical Location, Hardware, Controlled By, Serial, Notes / Comments — over every
  2+-row machine block); re-run it after every `populate` (populate's row builders
  don't distinguish anchor from covered rows — e.g. puck rows write all six columns
  per-row, OpenMesh rows write Site+Hardware per-row from the machine-level overlay/
  hardware-map — so a populate-without-format intermediate state duplicates values the
  formatter's merge then collapses back down to each block's anchor row, which is what
  the carry-forward parser above expects to see on the published CSV).

### IPv4→IPv6 Mapping

Dual-stack addressing uses the scheme: `10.AA.BB.CCC` → `{prefix}AABB::CCC` where AA is unpadded and BB is zero-padded to 2 digits. Prefixes are configured under `[ipv6]` in the site's `gdoc2netcfg.toml`.

### Split-Horizon DNS

Both sites run the redesigned three-scope DNS stack (see
`docs/dns-naming.md` and welland's `~/local/net/CLAUDE.md`), generated by
four generators whose output keys are deploy-relative paths so `out/`
mirrors `/etc`:

- **`dnsmasq_leaf`** — per-net DHCP+DNS fragments (`etc/dnsmasq.d/<net>/generated/`),
  one dnsmasq instance per network.
- **`dnsmasq_logrotate`** — `etc/logrotate.d/dnsmasq` for the one log every
  leaf shares (`log-facility` in the hand-maintained
  `/etc/dnsmasq.d/shared/05-logging.conf`; `DNSMASQ_LOG_FILE` must match it).
  Its postrotate is `systemctl kill --signal=USR2 'dnsmasq@*.service'` — a
  glob, never unit names: the hand-kept file it replaced named the retired
  `dnsmasq@internal`/`@external`, so the 2026-09-20 rotation signalled nothing
  and every leaf kept writing into `dnsmasq.log.1`. Inventory-independent and
  in no site toml: `cli.main.DEFAULT_OUTPUT_DIRS` puts it under `etc/`.
  Installed by `deploy_dns.py` (no restart — logrotate reads its config each run).
- **`pdns_internal`** — the central authoritative zones (site zone with
  aggregate records + CNAME projections + insecure NS delegations, wg/transit
  zones, central + catch-all reverses) as bind-backend zone files
  (`etc/powerdns/zones-internal/` + `bind-internal.conf`).
- **`pdns_external`** — the public zone (`etc/powerdns/zones-external/`);
  RFC 1918 v4 maps to the site's public IPv4, v6 stays real; CGNAT excluded;
  `extra_zones` references hand-maintained delegated zones (the zone files
  live in /etc, never generated). **Set it on `pdns_internal` too for any
  zone with a split-horizon internal view** (birds.mithis.com), or the
  deploy rewrites `bind-internal.conf` without it and the internal view
  stops being served.
- **`recursor_forward`** — the pdns-recursor routing table
  (`forward-zones.yml`): leaf nets → their gateways (`recurse: true` —
  dnsmasq is not a clean auth), central zones → `127.0.0.1:5300`, delegated
  nets (fpgas → tweed) and the `peer_zones` knob for cross-site zones.
  Hand-maintained zones OUR central auth serves (pdns_external's
  `extra_zones`, e.g. `birds.mithis.com`) go in `central_extra_zones`, not
  `peer_zones`: they need an auth-style forward, and the peer knob emits
  `recurse: true`, which treats a clean auth answer as lame.

SOA serials = newest input-data change-time (sheet CSV/toml mtimes + last
data-changing SSHFP scan) + the code's git-describe number — zone files only
change when their inputs do. Deploys must run WITHOUT `--force` (validators
gate).

The `dnsmasq_internal`/`dnsmasq_external` generators that produced the old
single-instance split-horizon config were DELETED 2026-09-12, along with the
`shared_dns_sections` helper cluster only they used. `dnsmasq_common.py`
remains as the shared record-building layer for `dnsmasq_leaf` and
`pdns_zones`, and its post-generation FCrDNS check (every `ptr-record` name
must also appear as a `host-record` name) now runs on `dnsmasq_leaf` —
the output a deploy installs — rather than on the retired pair, which meant
it had never checked what reaches /etc. See `FCRDNS_VALIDATED_GENERATORS`.
The same pass also checks every `dhcp-host` name has its bare `host-record`
and is unique within a net (issue #75; see *Post-generation validation* in
`docs/dns-naming.md`).

### Let's Encrypt Certificates

The letsencrypt generator (`letsencrypt.py`) produces per-host certbot scripts in `certs-available/{primary_fqdn}` and a `renew-enabled.sh` orchestrator, using DNS-01 challenge validation. BOTH sites' live dns-01 renewal configs use `/opt/certbot/bin/certbot-hook-pdns` (`auth-hook`/`cleanup-hook`), which edits the pdns@external bind-backend zone file directly (pdnsutil record edits are SQL-backend-only), bumps the SOA serial, reloads, NOTIFYs the Rollernet secondaries, and waits until the TXT is visible on ns1.rollernet.us before returning. The generator emits that same hook (`certbot-hook-pdns auth-hook` / `cleanup-hook`, no flags, no environment) as of 2026-09-12; it previously emitted the legacy `certbot-hook-dnsmasq` with `--conf-dir`/`--conf`/`--service` pointing at the retired dnsmasq@external, which would have failed validation for any newly-created cert. Deploy the regenerated scripts with `sudo make deploy-letsencrypt`; they are a creation menu, not a schedule (`renew-enabled.sh` loops over `certs-enabled/`, which does not exist). Deploy hooks are added based on `hardware_type` (e.g. supermicro-bmc, netgear-switch). Only public FQDNs (`is_fqdn=True`) are included as `-d` domains.

**Two caveats before trusting a generated script (verified on both sites 2026-09-15):**

1. **The generated `--deploy-hook /usr/local/bin/certbot-hook-netgear-switches` path does not exist on either site.** Every switch cert that actually works was wired up by hand, with `renew_hook` pointing at a per-switch script under `/opt/certbot/hooks/certbot-hook-netgear-switches/deploy-hooks/deploy-<switch>.sh`. Running a generated `certs-available/` script as-is would obtain the cert and then fail at the deploy-hook step.

2. **The generator emits dns-01, but switch certs in production are issued with http-01 (`--webroot -w /var/www/acme`).** That is deliberate: the nginx generator already emits an ACME carve-out into each proxied site —

   ```nginx
   location /.well-known/acme-challenge/ {
       root /var/www/acme;
       try_files $uri @acme_fallback;   # served off ten64; only a miss proxies on
   }
   ```

   so ten64 answers the challenge itself and the device never sees it. http-01 also avoids the dns-01 hook needing write access to every net-scoped zone. dns-01 remains correct for the wildcard and for names not reachable on :80.

   **Trap:** `ipv4.*` names publish only an A record and `ipv6.*` names only an AAAA. If a device's AAAA points at the device rather than at nginx, its `ipv6.*` SANs can never be validated over http-01 and there is no A record to fall back on — the cert issues (LE may reuse a cached authorization) but then fails every renewal. Always follow a first issuance with `certbot renew --dry-run`, and check `ip -6 neigh` for the device before trusting a published AAAA.

### Nginx Reverse Proxy

The nginx generator (`nginx.py`) produces per-host config directories under `sites-available/{fqdn}/`. Each host gets three files: `http-proxy.conf` (HTTP reverse proxy on port 80), `https-upstream.conf` (stream upstream for TLS passthrough), and `https-map.conf` (SNI map entries). Multi-interface hosts additionally get `http-healthcheck.lua`, `https-healthcheck.lua`, and `https-balancer.lua` in their directory.

HTTPS is handled via stream SNI passthrough rather than http-module HTTPS blocks, ensuring consistent TLS behaviour for both IPv4 (proxied) and IPv6 (direct) paths. HTTP blocks include inline ACME challenge locations with `try_files` fallback to the backend for hosts handling their own ACME challenges.

Multi-interface hosts get a combined HTTP config file containing an `upstream` block listing all interface IPs for round-robin failover with `proxy_next_upstream`, a root server block using the upstream, and per-interface server blocks with direct `proxy_pass`. Their HTTPS upstream uses `balancer_by_lua_file` for health-aware peer selection via a custom Lua HTTPS health checker (`scripts/checker.lua`). Single-interface hosts produce simple direct `proxy_pass` configs and direct stream server entries.

All generated files live under a single deployment root (`gdoc2netcfg_dir`, default `/etc/nginx/gdoc2netcfg/`). Enabling a host is a single symlink: `ln -s /etc/nginx/gdoc2netcfg/sites-available/{fqdn} /etc/nginx/sites-enabled/{fqdn}`. Removing all generated configs is `rm -rf /etc/nginx/gdoc2netcfg`.

### Network Topology

The topology generator (`topology.py`) produces a Graphviz DOT diagram of the physical network from bridge supplement data. Switch nodes (hosts with bridge data) are boxes; host nodes (whose MACs appear in switch MAC tables) are ellipses. LLDP-learned edges are bold and bidirectional; MAC-learned edges are dashed. Locally administered MACs are filtered out.

### Configuration

`gdoc2netcfg.toml` (gitignored, site-specific) defines site topology (domain, VLANs, IPv6 prefixes, network subdomains), sheet URLs, cache directory, and generator settings. Loaded by `config.py` into a `PipelineConfig` dataclass containing a `Site` object.

`gdoc2netcfg.toml.example` is the tracked template with Welland defaults. Each site copies it to `gdoc2netcfg.toml` and edits the `[site]`, `[ipv6]`, `[generators] enabled`, and `[[zigbee.sites]]` sections. This avoids merge conflicts when deploying to Monarto.

### SQLite Storage

Supplement and spreadsheet data are stored in two SQLite databases under the cache directory (`storage/` modules):

- `.cache/config.db` (`ConfigDB`) — spreadsheet data: CSV snapshots, device records, VLAN definitions (scan_type `csv_fetch`).
- `.cache/discovery.db` (`DiscoveryDB`) — supplement scan results: reachability, SSH host keys, SSL certs, BMC firmware, SNMP, bridge, NSDP, Tasmota, Zigbee (one scan_type each).
- `.cache/credentials.db` (`CredentialsDB`) — **root-only (`0600`)** store of the device credential columns (`Password`, `SNMP Community`, `IPMI Username`, `IPMI Password`), stripped out of the world-readable cache at fetch time. Written only by `fetch`; read only by the `password` command. EAV `(hostname, field, value)`, delta-stored with NULL tombstones (scan_type `csv_credentials`). `fetch` **fails loudly (storing and caching nothing)** when a filled credential cell sits on a spreadsheet row whose value cannot reach the store — a row the host builder discards (no MAC+IP) or a non-first interface row of its machine (`find_lost_credential_cells` in `derivations/host_builder.py`); the fix is moving the cell onto the machine's primary MAC+IP row. It also **leaves the store untouched (with a warning)** when any configured device sheet failed to fetch that run: a save tombstones every stored credential missing from its input, so a partial input would wipe the failed sheet's credentials (#87).

Both inherit `BaseDatabase` (`storage/base.py`): DELETE journal mode, schema versioning (upgrade steps may be DDL strings or Python callables for data migrations), and a shared `scans` audit table (one row per scan/fetch). All supplement data lives in **typed, structured tables** (no JSON blobs) — deeply nested documents are exploded into per-field tables driven by shared specs (`_BRIDGE_DOC_FIELDS` etc.) so DDL, validation, insertion, and reconstruction cannot drift. Storage is **delta-based at the finest stable key** (host, switch, device, zigbee device/site-bridge) — rows are INSERTed only for an entity whose values actually changed, so history accrues with bounded growth; reads reconstruct the latest state via `load_latest_*`. Saves validate document shapes strictly and fail loud on drift.

**`discovery.db` is the sole source for supplement data.** Supplement scans take their last-known baseline from the DB and the CLI persists results back to the DB only — the flat supplement `.json` caches are neither read nor written. `_build_pipeline` and the show/publish commands load supplements via `load_latest_*` (a supplement with no completed scan contributes no enrichment). Scan freshness is the age of the latest completed scan per scan_type (`scans` table, 5-minute window) instead of file mtimes. `cmd_fetch` still writes the CSVs to both the flat cache (the parser input) and `config.db`. CSV snapshots are delta-based too: `save_csv` stores nothing when the text equals the sheet's latest finished snapshot (before 2026-09 every 15-minute fetch stored a full copy — 733 MB of which >99 % were duplicates; `scripts/dedupe_csv_snapshots.py --execute` collapsed the existing consecutive duplicates and VACUUMed). The DBs are created automatically on first write (daemon, scan commands, fetch); inspect with `db info` / `db history`.

> **Journal mode:** the DBs use `journal_mode=DELETE` (not WAL), so a read-only open (`mode=ro` URI) needs no write access at all — a non-root user can read the root-owned production DBs. (WAL was re-tested 2026-09-04 and rejected: a non-root reader fails with "attempt to write a readonly database" whenever `-wal`/`-shm` are absent, which they are after every clean close.) Writes serialize against reads; `BUSY_TIMEOUT_MS` (30 s) absorbs the momentary contention.
>
> **Query shape rule:** in `discovery_db.py`, "latest rows per entity" is ALWAYS `DiscoveryDB._latest_rows_sql` (a `GROUP BY entity, MAX(scan_id)` CTE joined back) — never a correlated `WHERE t.scan_id = (SELECT … ORDER BY s.id DESC LIMIT 1)`. The correlated form is O(rows-per-entity²); on 65k reachability rows it took 331 s and, because SQLite holds a SHARED lock for the whole SELECT, every concurrent writer (the cron scans) died with `database is locked` for two weeks (2026-08-21 → 09-04, plan `docs/superpowers/plans/2026-09-04-db-contention.md`). Diagnose lock holders with `sudo .venv/bin/python scripts/db_lock_watch.py`. `config_db.py` and `credentials_db.py` still carry the old correlated form on tables that are empty or single-digit in production — tracked as a follow-up; move `_latest_rows_sql` to `storage/base.py` when converting them.

### Models

- `MACAddress`, `IPv4Address`, `IPv6Address` — frozen, validated, normalized value types in `models/addressing.py`
- `Host` — groups `NetworkInterface` entries for one machine, with default IP selection; `VirtualInterface` for derived interfaces
- `NetworkInventory` — the complete enriched model passed to generators
- `VLAN`, `Site` — network topology definitions in `models/network.py`, loaded from config + VLAN Allocations sheet
- `PortLinkStatus`, `PortTrafficStats`, `SwitchData`, `SwitchDataSource` — unified switch data model in `models/switch_data.py`, populated from SNMP or NSDP sources
- `WifiData` (`number`, `serial`) — WiFi-device identity attached to `host.wifi_data` by `derivations/wifi_data.py`; **sheet-sourced** (from the WiFi sheet's `#`/`Serial` extra columns), unlike the scan-sourced `host.tasmota_data` (populated by the `tasmota scan` supplement)

**Credential columns**: The spreadsheet may include extra columns such as `Password`, `SNMP Community`, `IPMI Username`, `IPMI Password`. These are **stripped from the world-readable cache at fetch time** and stored in the root-only `.cache/credentials.db` (see *SQLite Storage*) — they are NOT present in `Host.extra` from the cache. The `password` CLI command merges them transiently from the store onto the matched host before resolving the requested field (and so must run as root). Non-credential extra columns remain in `Host.extra` as normal.

### NSDP Protocol Library

`src/nsdp/` is a standalone pure-Python implementation of the Netgear Switch Discovery Protocol (NSDP). It has no external dependencies. The `supplements/nsdp.py` module bridges this library into the gdoc2netcfg supplement pipeline. See `docs/nsdp-protocol.md` for the protocol specification.

### MQTT Reachability Publishing

`src/gdoc2netcfg/supplements/mqtt_ha.py` publishes host reachability data to Home Assistant via MQTT discovery. Each host becomes an HA device with connectivity, presence, stack mode, and per-interface diagnostic entities (IPv4, MAC, RTT).

**Entity ID scheme**: Uses `_node_id(host.hostname)` (not `machine_name`) to derive entity IDs. This ensures BMC hosts get unique IDs — BMCs share `machine_name` with their parent (e.g. both `big-storage` and `bmc.big-storage` have `machine_name="big-storage"`), but have distinct hostnames. Entity IDs include the VLAN subdomain (e.g. `gdoc2netcfg_au_plug_1_iot_connectivity` not `gdoc2netcfg_au_plug_1_connectivity`).

**Discovery payloads** are published with `retain=True` so HA rediscovers entities on restart. **State messages** are NOT retained — `expire_after` (600s) handles staleness. Bridge availability uses LWT for automatic offline marking.

**Daemon mode**: `uv run gdoc2netcfg reachability publish --daemon --interval 300` runs as a persistent service, scanning reachability every 5 minutes and publishing discovery + state to MQTT. Managed by `gdoc2netcfg-reachability.service` systemd unit. After deploying code changes that affect MQTT publishing, the daemon must be restarted: `sudo systemctl restart gdoc2netcfg-reachability.service`.

**One-shot mode**: `uv run gdoc2netcfg reachability publish --force` runs a single scan and publishes.

### Network Reachability Dashboard

`scripts/ha-create-reachability-dashboard.py` generates a self-contained HTML dashboard and deploys it to HA's `/config/www/` directory via SSH. The dashboard is embedded in HA as a Lovelace iframe panel at `/network-reachability/default`.

**Architecture**: The Python script bakes STRUCTURAL data (host list, network grouping, entity ID prefixes, FQDNs, PoE port mappings) into the HTML as JSON. The HTML's JavaScript connects to HA's WebSocket API at runtime for LIVE entity states (connectivity, RTT, stack mode, plug/PoE on/off). No periodic regeneration is needed for status updates — data updates in real-time via WebSocket subscription.

**Regeneration**: Only needed when the network STRUCTURE changes (new hosts added, PoE ports remapped, VLAN changes). Run from the dev repo:

```bash
uv run scripts/ha-create-reachability-dashboard.py
```

This fetches PoE port mappings from HA, generates the HTML, SCPs it to HA, and updates the iframe dashboard config with a cache-busting URL.

**Features**:
- Hosts grouped by network (VLAN subdomain) in sortable tables
- All columns sortable with natural sort (click headers)
- Multi-interface hosts fold/unfold (click ▶/▼ in col 2)
- Single-interface hosts show on one row
- Host links use stack-dependent DNS prefix (bare FQDN for dual-stack, `ipv4.`/`ipv6.` for single-stack)
- Controls column shows Tasmota plugs (🔌) and PoE ports (⚡) with live on/off state
- Dark/light theme detection from HA parent frame

**Files**:
- `scripts/ha-create-reachability-dashboard.py` — generator + deployer (both dashboards)
- `scripts/ha-reachability-dashboard.html` — host reachability HTML template
- `scripts/ha-switch-dashboard.html` — switch port HTML template

### Switch Port Dashboard

A second tab under the same HA panel (`/network-reachability/switches`) showing per-port switch state. Same architecture: Python bakes structural data (switch list, port numbers) into HTML; JS connects to HA WebSocket for live data.

**Connected device resolution**: Port descriptions (live from HA) are parsed to extract hostname, then looked up in `sensor.gdoc2netcfg_host_directory` (published by the reachability daemon) to get the full hostname and derive entity IDs for live MAC/IPv4/IPv6 lookup.

**Port table columns**: Port, Link, Speed, Description, VLAN, PoE (toggleable), Host, Interface, IPv4, IPv6, MAC, LLDP, mismatch warning. All sortable per-switch.

**LLDP mismatch warning**: Orange warning icon when hostname parsed from description differs from LLDP neighbor name.

**Regeneration**: Same as reachability dashboard — only needed when switch structure changes (new switches, port count changes):

```bash
uv run scripts/ha-create-reachability-dashboard.py
```

This generates and deploys both dashboards, then configures the two-view HA panel.

## Production Deployment

Deployed on two sites, both at `/opt/gdoc2netcfg/`:

| Site | Host | IP scheme | IPv6 prefix | Generators |
|------|------|-----------|-------------|------------|
| welland | `ten64.welland.mithis.com` (10.1.10.1) | `10.1.X.X` | `2404:e80:a137:1XX::` | dnsmasq_leaf, pdns_internal, pdns_external, recursor_forward, nginx, known_hosts, wifi, rsyslog (+ nagios, currently unused) |
| monarto | `ten64.monarto.mithis.com` (10.2.10.1) | `10.2.X.X` | `2404:e80:a137:2XX::` | the same, minus nagios |

Both sites share the same Google Spreadsheet. The spreadsheet uses `10.X.Y.Z` (literal `X` in the second octet) for devices that exist at multiple sites, and a "Site" column to restrict records to a specific site. The `site_octet` in each site's `gdoc2netcfg.toml` replaces the `X` placeholder.

Both sites run the redesigned per-net-leaf + pdns architecture (recursor on 10.X.0.1, pdns@internal auth on 127.0.0.1:5300, pdns@external public, both DNSSEC-signed). Welland's external binds its public IPv4 (87.121.95.37); monarto is v6-primary — its external service/AXFR address is 2404:e80:a137:200::1 (no public IPv4). The differences (verified against both live configs 2026-09-12): `nagios` is enabled on welland only, and it is **unused** — nothing consumes its `nagios-switches.cfg` and no nagios is installed. Everything else is the same at both sites, including `wifi`: monarto DOES enable it (emitting an 800-byte `wisp/pucks.json` against welland's 2074), even though the gale puck fleet is welland-only — and **nothing delivers `pucks.json` to wisp at either site**: no Makefile target, no script in `~/local`, not served by nginx. The `letsencrypt` generator is enabled at **neither** site; it is invoked explicitly (`generate letsencrypt`) and welland's per-host DNS-01 certs are created from its output, while monarto manages its TLS certs with **certbot directly** — see *Let's Encrypt* below.

### Deploying code changes

Use SSH agent forwarding and `sudo -E` so that `git pull` can authenticate via the forwarded SSH key:

```bash
# Welland
ssh -A ten64.welland.mithis.com "cd /opt/gdoc2netcfg && sudo -E git pull"

# Monarto (via WireGuard tunnel; resolves to 10.2.x, routed through the
# tunnel — the tunnel endpoint 10.98.2.2 also works)
ssh -o ControlPath=none -o ForwardAgent=yes tim@ten64.monarto.mithis.com \
  "cd /opt/gdoc2netcfg && sudo -E git pull"
```

`git pull` is clean on both sites — `gdoc2netcfg.toml` is gitignored, so each site's local config is never touched by pulls. After pulling changes that affect MQTT publishing (`mqtt_ha.py`), restart the reachability daemon:

```bash
sudo systemctl restart gdoc2netcfg-reachability.service
```

If a site doesn't have a local config yet, create one after pulling:

```bash
cp gdoc2netcfg.toml.example gdoc2netcfg.toml
# Edit [site], [ipv6], [generators] enabled, and [[zigbee.sites]] for this site
```

Note: `uv` is at `/usr/local/bin/uv` on both sites (verified 2026-10-14; monarto has no `~/.local/bin/uv`). sudo's PATH on both is `/usr/sbin:/usr/bin:/sbin:/bin`, which lacks `/usr/local/bin`, so under sudo name it in full (`sudo /usr/local/bin/uv …`); the Makefile resolves `UV` itself (a plain `sudo make deploy` works on welland). If you do override `PATH` for `sudo make deploy`, keep `/usr/sbin` in it: without it `deploy-nginx` fails at `nginx -t` after the new configs are already copied.

### SQLite databases

The SQLite DBs (`.cache/config.db`, `.cache/discovery.db`) accrue historical scan data (see *SQLite Storage*). They are created automatically by the first write (the reachability daemon, a scan command, or `fetch`). Inspect from the repo dir (the cache path is resolved relative to the working directory):

```bash
cd /opt/gdoc2netcfg && .venv/bin/gdoc2netcfg db info   # sudo-free (read-only) — except on welland, see below
```

**Ownership: root writes, anyone reads.** The reachability daemon runs as root, so `/opt/gdoc2netcfg/.cache` and `.venv` are owned by `root`. Reads are sudo-free — the DBs use DELETE journal and read-only opens (see *Journal mode* under *SQLite Storage*), so commands that only read (`generate`, `validate`, `password`, `db info`, `db history`, the show commands) work as a normal user. **Welland exception (seen 2026-10-14):** its `.venv/bin/python` is a symlink into root's uv-managed Python under `/root/.local/share/uv/` (`/root` is `0700`), so `.venv/bin/gdoc2netcfg` fails with `bad interpreter: Permission denied` for a normal user and even reads need `sudo` there; monarto's venv uses `/usr/bin/python3` and is unaffected. Commands that **write** the DBs (the supplement scan commands, `fetch`) must run via `sudo`, using the direct `.venv/bin/gdoc2netcfg` (not `uv run`, which would re-sync the root-owned venv). The reachability daemon writes a new `reachability` scan to `discovery.db` each 5-minute cycle; the other supplements only gain history when their scan commands are run.

**"database is locked":** run `sudo .venv/bin/python scripts/db_lock_watch.py 120` to see which process holds which lock and for how long. A `SHARED` holder lasting more than a second or two is a slow read query (see the *Query shape rule* under *SQLite Storage*); a writer stuck in `PENDING` behind it is the victim. Failed cron jobs mail root (`cron run`, see *Scheduled jobs*), so a locked-DB failure is an email, not a silent log line.

### Scheduled jobs (cron)

`sudo gdoc2netcfg cron install` (from `/opt/gdoc2netcfg`) writes a managed block
into root's crontab: fetch + generate every 15 min, the supplement scans nightly
(sshfp 02:00, ssl-certs 02:05, tasmota 02:10, snmp-host 03:00, bridge 03:05),
deploy-check 05:00, bmc-firmware weekly, zigbee hourly when configured.
**Re-run `cron install` after deploying a change to `cli/cron.py`** — the
crontab is a snapshot.

Every line is `uv --quiet --directory /opt/gdoc2netcfg run gdoc2netcfg cron run <job>`
with **no shell redirect**. The `cron run` wrapper:

- takes `flock(2)` on `.cache/cron-<job>.lock` (non-blocking);
- streams the job's stdout+stderr into `.cache/cron.log` between timestamped
  `==== <ts> START gdoc2netcfg <job>` / `==== <ts> END ... exit=N (Ns)` markers
  (`tail -f` it to watch a run);
- prints **nothing on success**; on non-zero exit, or when the lock is still
  held by a previous run, prints a summary plus the last 200 output lines and
  exits with the job's status. cron mails whatever a job prints to the crontab
  owner (root → the site's `servers+…` relay address), so **a failing job is an
  email; silence means it succeeded.**

Why: cron ignores exit codes and only mails output. The previous lines ended in
`>>cron.log 2>&1`, so a job could traceback nightly for weeks with no signal
(the sshfp scan did, 2026-08-21 → 2026-09-03, while a host was re-keyed).

**Reading a `fetch` line.** Each sheet's line carries a per-hop trace
(`sources/sheets.py` `FetchTrace`), on success as well as failure. A published
CSV is two requests: docs.google.com answers 307 with a signed
`doc-*-sheets.googleusercontent.com` URL that serves the CSV.

```
network: fetched (65680 bytes) [hop 1: docs.google.com[2404:6800:4013:407::8a] tcp +0.08s, tls +0.15s,
  sent +0.00s, headers +0.30s, HTTP 307 -> doc-10-4o-sheets.googleusercontent.com (server ESF),
  1590 B received, 0.53s total; hop 2: doc-10-4o-sheets.googleusercontent.com[2404:6800:4013:409::84]
  tcp +0.04s, tls +0.16s, sent +0.00s, headers +0.67s, HTTP 200 (server ESF), 73665 B received, 0.91s total]
```

Each step is the time since the previous one, and `[addr]` is the server
address actually connected to. A failure is the original error followed by the
same trace, ending in `FAILED while <phase>: no progress for Ns, N B received`.
The phase is connecting (DNS + TCP), doing the TLS handshake, sending the
request, waiting for response headers or reading the body, which pins a stall
to one hop, one server and one stage. In code, `SheetFetchError.__cause__` is
the original exception.

### Is /etc actually up to date? (`deploy-check`)

`generate` writes into the project directory; **nothing in cron installs
anything into `/etc`**. Installing is a separate privileged step (`sudo make
deploy`), so `/etc` can fall arbitrarily far behind the sheet with no signal —
on welland the last deploy was 2026-09-05 and the drift surfaced a week later
only as the nightly Tasmota scan blaming two IoT boards for addresses whose
`dhcp-host` reservations had never been installed.

`gdoc2netcfg deploy-check` (or `make deploy-check`) compares `/etc` against
what the generators produce **now** and exits 1 when a deploy is pending, so
the `cron run` wrapper mails it. Exit 2 means the comparison could not be made
(generate or validation failed) — never read as a pass. It runs daily at 05:00
and keeps mailing until someone deploys.

The report names each drifted path **and shows a unified diff of what a
deploy would change** (`-` installed, `+` generated), so the mail alone says
whether the pending deploy is expected. The diffs are capped (40 lines per
file, 120 across the report, `--diff-lines 0` to switch them off) and only
cover the files the per-component listing named, because the `cron run`
wrapper mails just the last 200 lines of output — that is also why the
diffs print *before* the closing total.

A zone file that differs **only in its SOA serial** is in sync. The serial is
the newest data change plus the code revision (`_dns_data_serial`), so any
commit or sheet edit renumbers every zone; before 2026-09-24 that made the
check list all 13 welland zones after unrelated changes, and a deploy rewrote
and reloaded them for nothing. `deploy_map.changed()` masks the serial field
(nothing else in the SOA) in `*.zone` files only, and `scripts/deploy_dns.py`
uses the same function, so such a zone is neither reported nor installed. The
serial pdns@external presents to the secondaries comes from SOA-EDIT, not the
file, so leaving an older on-disk serial in place is harmless.

It generates into a scratch tree of its own. It must never compare against
`out/`: that tree is written *by* a deploy, so a week-stale `/etc` matches it
exactly and the check would pass while being maximally wrong.

An **empty** generated file where `/etc` has content is reported as `[empty]`
and exits 2, never as drift: it means the generate run was broken rather than
`/etc` being stale, and calling it drift would invite a deploy that installs
the emptiness (for known_hosts, wiping every host key). The usual cause is the
working directory — `cache.directory` is the *relative* path `.cache`, resolved
against the CWD, not against the config file, so always run from
`/opt/gdoc2netcfg` (which is what the cron line's `uv --directory` does).

`gdoc2netcfg/deploy_map.py` holds the generated-to-installed path mapping for
all six components (dns, nginx, known_hosts, syslog, letsencrypt, conserver)
and is imported by `scripts/deploy_dns.py`, `scripts/deploy_conserver.py` and
the check, so a deploy and the check cannot disagree about where a file
belongs. A host with no `/etc/conserver/consoles/` skips conserver, like a
host with no `certs-available/` skips letsencrypt. That directory is `0700`
on welland, so the check must run as root there (cron does); an unprivileged
run exits 2. Four more asymmetries it encodes:
a net with no `/etc/dnsmasq.d/<net>/` is *skipped*, not stale; nginx's
`status.txt` is created by the deploy and never generated; a pdns zone file
that was never generated is left in place on purpose (hand `extra_zones`) and
is not drift; a host with no `/etc/letsencrypt/certs-available/` (monarto,
which uses certbot directly) is skipped the same way a net is.

`deploy_map.DEPLOY_GENERATORS` is **not** the Makefile's list — it also carries
`rsyslog`, `letsencrypt` and `conserver`, whose own deploy targets generate them (every
other entry must be in the Makefile's `DEPLOY_GENERATORS`; a test enforces
it). The check
passes those names to `generate` explicitly, which is load-bearing: a site's
`[generators] enabled` list need not name them (letsencrypt is in none;
welland does enable rsyslog, so its 15-minute cron `generate` runs it too),
and a run driven by the enabled list alone would emit nothing for a missing
one and report every installed file as missing. A
generator missing from this tuple is a component whose drift goes unnoticed —
letsencrypt was, until 2026-09-14, by which point all 128 deployed certbot
scripts still named the retired `certbot-hook-dnsmasq` and 45 belonged to hosts
that had left the sheet. `certs-available/` is wipe-and-replace like the nginx
subtrees, so a script with no generated counterpart is `[extra]`.

### DNS deployment

#### Welland (current architecture)

One dnsmasq **leaf** per network (`dnsmasq@guest|tmp|sm|pwr|store|net|wifi|iot|roam|int`,
plus `dnsmasq@tfpgas` as a port=0 DHCP/PXE-only instance), a central
**pdns-recursor** (10.1.0.1 + 2404:e80:a137:100::1 + 127.0.0.1 + wg/tfpgas
listens), **pdns@internal** (127.0.0.1:5300, bind backend, the central signed
zones), and **pdns@external** (public, signed, hidden primary for the
Rollernet secondaries — `query-local-address` pinned to the registered
primary IP or their NOTIFY ACL refuses).

```
/etc/dnsmasq.d/
  dnsmasq.<net>.conf             # per-leaf entry: conf-dir=shared, adblock (roam/int only), <net>, <net>/generated
  shared/                        # base (incl. no-hosts), logging, edns — hand-maintained, byte-identical at both sites
  adblock/adblock.conf           # local=/domain/ blocklist — roam + int leaves ONLY
  <net>/                         # 00-listen, 01-upstream, 02-dns, 03-dhcp (+05-pxe on PXE nets)
  <net>/generated/               # ← gdoc2netcfg dnsmasq_leaf output (wipe-and-replace safe)
/etc/logrotate.d/dnsmasq         # ← dnsmasq_logrotate output (the shared /var/log/dnsmasq.log)
/etc/powerdns/
  recursor.d/10-welland-central.yml   # listens, forward-zones file, DNSSEC + trust anchor + NTAs
  forward-zones.yml                   # ← recursor_forward output
  pdns-internal.conf / pdns-external.conf
  bind-internal.conf / bind-external.conf   # ← generator output
  zones-internal/                     # ← pdns_internal output + welland.mithis.com.extra (hand records)
  zones-external/                     # ← pdns_external output + .extra + hand extra_zones files
```

Leaf template invariants (hard-won; see the dns-redesign verification log):
`auth-server` WITHOUT an interface arg (auth mode on the only interface
REFUSES clients' external queries); owned subnets on the FORWARD
`auth-zone` line (separate arpa auth-zones serve no PTRs);
`local=/zone/` scoping on every served zone (misses loop via the
recursor otherwise); `enable-tftp=br-<net>` (bare form binds nothing under
`except-interface=lo`); `bind-dynamic` everywhere (shared :67); `no-hosts`
in `shared/00-base.conf` (dnsmasq otherwise serves `/etc/hosts`, whose
`127.0.0.1 ten64` line made every leaf answer a bare `ten64` with loopback
until 2026-10-14 — every name a leaf serves must come from its generated
records or its leases; `expand-hosts` only qualifies hosts-file names and
was removed with it).

```bash
# Welland fetch + generate + deploy:
cd /opt/gdoc2netcfg
sudo /usr/local/bin/uv run gdoc2netcfg fetch
sudo /usr/local/bin/uv run gdoc2netcfg validate      # must be 0 errors — NEVER deploy with --force
sudo /usr/local/bin/uv run gdoc2netcfg generate dnsmasq_leaf pdns_internal pdns_external recursor_forward --output-dir out
# out/etc mirrors /etc — copy the changed files, e.g.:
sudo cp out/etc/dnsmasq.d/<net>/generated/*.conf /etc/dnsmasq.d/<net>/generated/
sudo cp out/etc/powerdns/zones-internal/*.zone /etc/powerdns/zones-internal/
sudo cp out/etc/powerdns/forward-zones.yml /etc/powerdns/
sudo systemctl restart dnsmasq@<net>     # only the touched leaves
sudo pdns_control --config-name=internal --socket-dir=/var/run/pdns-internal bind-reload-now
sudo systemctl restart pdns-recursor     # if forward-zones.yml changed
```

#### Monarto

Monarto mirrors the welland layout with its own values: 9 leaves
(guest tmp net pwr store wifi iot roam int — 12h leases, guest 1h, NO PXE
anywhere), recursor on 10.2.0.1 (v4-only listen; loopback + the wg
listener 10.98.2.2), pdns@internal on 127.0.0.1:5300, pdns@external on
[2404:e80:a137:200::1] with query-local-address pinned to that v6 for
Rollernet NOTIFY. Tailscale MagicDNS rides the recursor's peer_zones
(koala-tone.ts.net + 100.in-addr.arpa → 100.100.100.100). All /etc
commits on monarto are SCOPED (git add specific paths + commit
--no-verify — never a bare etckeeper commit).

Each `make deploy-*` target also records its `/etc` change in etckeeper's git
via `scripts/etckeeper_commit.py` — a **path-scoped** commit (only that
target's `/etc` path, never `etckeeper commit`/`git add -A`, so unrelated
in-flight `/etc` edits are not bundled) with message
`gdoc2netcfg deploy <component>: <git-describe>`. A path with no changes is a
no-op; a failed commit aborts the deploy.

#### Cross-site DNS forwarding

The two sites forward DNS queries to each other via the WireGuard tunnel (`10.98.2.1` welland, `10.98.2.2` monarto, a `10.98.2.0/30`). Each site's recursor forwards the other's zones via the `peer_zones` knob in `gdoc2netcfg.toml`: welland → monarto's central `10.2.0.1`; monarto → welland's central `10.1.0.1` (both `recurse: true`, private split-horizon answers). Both recursors carry trust anchors for both signed site zones (the split-horizon DS gotcha).

### nginx

Generated nginx configs are deployed to `/etc/nginx/gdoc2netcfg/` (per-host directories under `sites-available/`, plus `scripts/`, `conf.d/`, `stream.d/` for healthcheck infrastructure). Hosts are activated via symlinks: `ln -s /etc/nginx/gdoc2netcfg/sites-available/{fqdn} /etc/nginx/sites-enabled/{fqdn}`. Deployed on **both sites** (welland and monarto).

### Per-device MQTT broker credentials (tasmota / wifi)

Two independent `[section] mqtt_secret` consumers derive per-device broker
logins against the same `[homeassistant.mqtt]` Mosquitto add-on, both via the
shared `derivations/mqtt_credentials.py` core (`username`/`password`/
`check_collisions`/`require_strong_secret`):

- `[tasmota]` — one login per Tasmota IoT device (`tas-<id>`), pushed to the
  device itself by `tasmota configure` (see below).
- `[wifi]` (`derivations/wifi_credentials.py`, prefix `wifi-`) — one login
  per WiFi-sheet host in THAT SITE's inventory (`sheet_type == "WiFi"`;
  `build_logins()` runs over one site's already-filtered hosts, not the
  whole sheet — see *WiFi Sheet Hosts* above): welland registers 17
  (its 12 fleet pucks + its 2 welland OpenMesh APs, ab-38/96-00 + its 3
  VLAN-4 infra mirrors, including `wisp.wifi`), monarto registers 7 (its
  4 OpenMesh APs + its own 3 infra mirrors — no pucks; no site ever sees
  all 6 OpenMesh APs). The OpenMesh APs can't consume the login yet (no
  MQTT client on them), and the infra mirrors aren't standalone
  MQTT-capable devices either — all registered anyway as deliberate
  spares, the same precedent as the sensors2mqtt SDR Pis.

`wifi` only *registers* logins on the broker (`gdoc2netcfg wifi
register-broker`, `--dry-run`-able) — unlike Tasmota, nothing here pushes
the credential to the consuming service; the device side must be
configured out-of-band with the same derived `MqttUser`/`MqttPassword`
(re-derivable from the same `mqtt_secret`). `mqtt_secret` is high-entropy
(`openssl rand -hex 32`), lives only in the gitignored `gdoc2netcfg.toml`
(kept `0600`), and must be mirrored into any vault that independently
re-derives the same logins.

`gdoc2netcfg wifi show-login [--json] {machine ... | --all}` prints the
same `wifi-<id>` logins derived by `wifi register-broker` (single source of
truth) without ever contacting the broker — the out-of-band mechanism for
pushing the derived credential onto the device/OpenWISP side (e.g.
`tools/fleet/set_device_vars.py` in the gwifi-openwrt repo, which always
passes explicit machine names). `--json` emits
`{machine: {"username", "password"}}`. Reads `mqtt_secret` from the site
toml, so it must run as root on prod, like `password`. Since this is the
only command in the tasmota/wifi/wisp family that prints raw secrets, and a
plain `password` requires a positional query, `show-login` similarly
requires either explicit host names or `--all` (mutually exclusive) — a
bare invocation is a usage error rather than a fleet-wide plaintext-password
dump.

### Per-net remote syslog

The site routers capture remote syslog from every device class on one
well-known port — UDP 514 — with the class decided by the network the
message ARRIVES on: rsyslog gets one `imudp` input per served router leg
(each bound to its own ruleset), and messages land in
`/var/log/<net>/<name>.log`, where `<name>` is the sending IP's sheet
hostname (see *File names* below). Every leaf net the router has a leg on
is served except `tmp` and `guest` (untrusted); non-leaf nets (wg,
transit, delegated) never are. The `rsyslog` generator derives the input
set from the router's own interfaces in inventory (v4-only — every
current sender targets v4; a net without a router leg emits no input)
and outputs deploy-relative `etc/rsyslog.d/remote-logs.conf`, its
sender-name table `etc/rsyslog.d/remote-logs.names.json`, and
`etc/logrotate.d/remote-logs` (daily, rotate 400 — a 1-year floor —
compress/delaycompress). Deploy all three with `sudo make deploy-syslog`
(generate + copy + `rsyslogd -N1` + rsyslog restart + path-scoped
etckeeper commit).

Where each sender class lands:

- **Tasmota devices** → `/var/log/iot/` — device side unchanged
  (`tasmota configure` already points them at the iot leg `:514`).
- **Switches** → `/var/log/net/`, each sending to the net leg
  `10.X.5.1:514`. **wisp** forwards to `10.1.4.1:514` and so lands in
  `/var/log/wifi/wisp.log` (it lives on the wifi net), configured by hand
  in its `/etc/rsyslog.d/90-forward-ten64.conf`.

  A transition input on UDP 10514 briefly existed so these senders could
  keep logging while being re-pointed; all of them were moved on
  2026-08-02 and the input is gone. Switch-side gotchas, should another
  need configuring: on FASTPATH there is no `no logging host` — use
  `logging host remove <index>`, and `reconfigure` changes only the
  address, so a port change means remove-then-add; a configured host is
  **not** sufficient, the global `logging syslog` toggle ships *disabled*
  on the gsm7252ps (symptom: host listed Active, `show logging` reports
  `Log Messages Relayed: 0`). Monarto's gs728tpp is telnet-only with a
  Cisco-SMB CLI instead (`logging host <ip>`, `show syslog-servers`,
  `copy running-config startup-config`).
- **Pucks + tenwrt** → `/var/log/wifi/` — the OpenWISP
  `ansells-aps-base` template (gwifi-openwrt repo) pushes
  `log_ip`/`log_port`/`log_proto`. Kernel netconsole's **sender side** is
  unchanged: the pucks still stream to wisp:6666 (`netconsole_rx`), now
  unpolluted by device syslog.

`scripts/migrate-remote-syslog.py` is the one-off per-site migration,
run with sudo immediately before the first `make deploy-syslog`
(sequence: migrate → deploy). Dry-run by default — pass `--apply` to
act. It moves `/var/log/tasmota/` → `/var/log/iot/` and
`/var/log/network/` → `/var/log/net/` (live + rotated archives; refuses
loudly on any would-overwrite conflict) and removes the superseded
hand-written drop-ins (the rsyslog ones replaced by `remote-logs.conf`,
the logrotate one by `remote-logs`). Idempotent, loud per-step output —
safe to re-run.

Device-side settings are pushed by `tasmota configure`: `[tasmota]
syslog_host` names the sink by sheet hostname and is resolved to the
sink's IP on each device's VLAN from inventory data (never DNS);
`syslog_level` (default 2) can be overridden per device via the sheet's
"Syslog Level" column (0 silences one device). Empty `syslog_host`
disables the feature (monarto until it opts in).

The Tasmota scan data adds three columns to `discovery.db` (schema
v9). The first write after pulling this change applies the migration
automatically — but as with other heavyweight upgrades, stop
`gdoc2netcfg-reachability.service` first and restart it afterwards, to
avoid the known crash-loop gotcha where the daemon hits the DB mid
schema-upgrade.

The same drop-in also receives **kernel netconsole** (raw printk, no
syslog header): one leg-bound input per served net on UDP 6666 into
`/var/log/<net>/<name>.kernel.log`, each line stamped with wall-clock
arrival ahead of the raw payload (the extended-netconsole
`level,seq,ts,-;` prefix survives, so message drops show as sequence
gaps).

**File names** (syslog and kernel alike) come from a generated lookup
table, `etc/rsyslog.d/remote-logs.names.json` (an rsyslog `lookup_table`
keyed on `$fromhost-ip`): every host IPv4 in the inventory maps to its
sheet hostname, e.g. `bmc.big-storage`, `au-plug-1.iot`, `puck07.wifi`.
A multi-interface host has one name on every leg; a cross-sheet mirror
(`wisp`/`wisp.wifi`) names its Network-sheet host; any other IP owned by
two hosts is an `AssertionError`, because validation rejects it at fetch.
An IP missing from the table writes `unknown-<ip>.log`.

Do not go back to naming by what the sender says. The syslog header's
hostname is whatever the device claims: BMCs send none, so their files
were named by bare IP (`10.1.5.150.log`), and some switches add `-1`
(`sw-netgear-m4300-24x-1.log`). Netconsole has no header at all, and the
PTR is `ipv4.`-prefixed and FQDN (rsyslog never shortens it). Both drift
from the sheet name; the table cannot. `rsyslogd -N1` loads the table, so
it rejects a malformed one. The deploy copies the table before restarting
rsyslog, which reads it at startup.

**Mail alerts** (`[generators.rsyslog]` `alert_*` keys; all six or none,
see `gdoc2netcfg.toml.example`): each net's syslog ruleset mails a
Supermicro BMC `Health EventLog` line at `Critical` or `Warning` sent
from the address of a host the sheet marks as a BMC (never from any other
device, which could otherwise forge one and flood mail), and every
ruleset mails a sender that resolves to `unknown-<ip>`. The subject
names the device and the event (`[syslog] bmc.big-storage: Critical IERR -
Assertion`).

Each rule is its own `ommail` action, because rsyslog's
`execOnlyOnceEveryInterval` limits an *action*, not a sender or an event:
while Warning and Critical shared one, a Warning swallowed a Critical a
second later from any BMC on the net. So **Critical is never
rate-limited** (one in 68,760 historical BMC lines), Warning sends at most
one mail per net per `alert_interval`, and an unknown sender (which keeps
sending until the sheet is fixed) at most one per net per
`alert_unknown_interval`. Within a window every other line matching that
rule, from any device, is not mailed; it is still in its file. Each action
runs after the file write on its own disk-assisted queue
(`/var/spool/rsyslog/alert-<rule>-<net>*`, saved on shutdown), so an SMTP
outage never costs a log line and a mail queued during one survives an
rsyslog restart. Only big-storage's BMC sends syslog today; the other BMCs
must be pointed at their net leg before they can alert, which is a device
change that needs Tim's approval.

The per-net logrotate globs
(`*.log`) cover these files — no extra stanzas. Receive-only today: the
gale pucks still stream netconsole to wisp:6666 (`gwifi-netconsole.service`);
re-pointing them at a ten64 leg and retiring the wisp receiver is a
documented follow-up (gwifi-openwrt image + live push).

### Serial consoles (ESP32 console adapters)

An ESP32-C3 running Tasmota with a console-bridge driver
(`mithro/esp32-to-uart`) is wired to a machine's serial port. It serves that
console on TCP 4001 (telnet protocol) to the addresses in its `ConAllow`
setting, and sends each console line by syslog. **One IoT-sheet row per
adapter** gives it everything:

| What | From |
|------|------|
| DHCP + DNS | the row itself, like any IoT device |
| conserver console named after the wired machine | the `conserver` generator |
| `/var/log/iot/<adapter>.iot.log` with the adapter's own log **and** the console lines | the `rsyslog` generator, unchanged (files are named by sending IP) |
| Tasmota settings, console settings and a web password | `tasmota configure` |

**Sheet column `Console Of`** (IoT sheet, optional): non-empty marks the row
as a console adapter and names the machine it is wired to, by hostname or
machine name. Example row for an adapter on `rpi5-8gb-portable`:

| Machine | MAC Address | IP | Site | Console Of |
|---|---|---|---|---|
| `rpi5-8gb-portable-console` | `aa:bb:cc:dd:ee:ff` | `10.X.90.41` | `roam` | `rpi5-8gb-portable` |

The console is named after the wired host's machine name
(`rpi5-8gb-portable`). Rules, all ERRORs at fetch
(`validate_console_adapters`, rules in `derivations/console_adapters.py`):
the machine must be a host **at this site** (`console_of_unresolved`; a
machine name shared by several hosts must be written as a hostname); one
machine has one adapter (`console_of_duplicate`); two machines may not share
a console name (`console_name_collision`); an adapter cannot name itself
(`console_of_self`); the column only works on the IoT sheet
(`console_of_wrong_sheet`, because only IoT hosts are scanned and
configured); and the name must fit the firmware's `ConName` — letters,
digits, dot, dash, at most 32 characters (`console_name_invalid`).

**Sites.** Site filtering happens before any of this
(`derivations/ip_remap.py`): a `welland` or `monarto` row exists only at that
site, and a `roam` (or blank) row exists at both, its `10.X.` address resolved
to the site's octet. So a roaming adapter gets a console, a DHCP binding and
its settings at whichever site it is plugged in, on that site's addresses —
and the machine it names must exist at both sites, or the other site's fetch
fails. `ConAllow` and `LogHost` hold one site's router address at a time:
after moving an adapter, run `tasmota scan` then `tasmota configure` there.

**Generator `conserver`** → one file, deploy-relative
`etc/conserver/consoles/gdoc2netcfg.cf`: a `default esp32-uart` block
(`type host; port 4001; protocol telnet; options reinitoncc,autoreinit;
logfile /var/log/conserver/&.log; timestamp 1lab;` plus `master localhost`
and `rw *`) and one `console <machine> { include esp32-uart; host <adapter
IPv4>; }` per adapter, sorted. `host` is an IPv4 literal: a console must
work when DNS does not. With no adapters the file still has the header and
the default block. No toml section is needed
(`cli.main.DEFAULT_OUTPUT_DIRS`), and it need not be in `enabled`.

The default block carries `master`, `logfile` and `rw` itself, because
conserver applies `default *` and `include` *while parsing*: the generated
file is included from `consoles/all.cf`, which `conserver.cf` includes
*above* its own `default *`, so that block does not reach these consoles
(without `master` the syntax check fails: verified with `conserver -S`,
8.3.0). Logs land in `/var/log/conserver/<machine>.log`, which the existing
`/etc/logrotate.d/conserver-server` glob already rotates.

**One-time step, by hand** (everything else under `/etc/conserver` is
hand-written and no tool here edits it): add this line, starting in column
0, to `/etc/conserver/consoles/all.cf`:

```
#include /etc/conserver/consoles/gdoc2netcfg.cf
```

**Deploy:** `sudo make deploy-conserver` (also the last step of `sudo make
deploy`). It generates, then `scripts/deploy_conserver.py`: does nothing on
a host with no `/etc/conserver/consoles/`; **refuses, printing that line**,
when conserver's config does not include the file yet; otherwise installs
the file, runs `conserver -S -C /etc/conserver/conserver.cf` (conserver's
own syntax check of the whole config) and puts the previous file back if it
fails; then `systemctl reload conserver-server` and a path-scoped etckeeper
commit of that one file. Until the include line exists on a host that has
conserver, `make deploy` fails at this last step and `deploy-check` reports
the file as missing: both say what to add.

conserver is only ever reloaded, never stopped or restarted. If the reload
fails, the previous file is put back as well and the script exits 1: the
installed file then differs from the generated one again, so running the
target again does the whole install, check and reload (there is no state
file remembering an owed reload). If the etckeeper commit fails, that is
printed and is the exit status; the commit is attempted on every run, also
when the file was already up to date (a no-op when nothing is uncommitted),
so running the target again makes it.

**Attach:** `console rpi5-8gb-portable` on the router; detach with
`Ctrl-E c .`.

**Device side** (`tasmota configure`, `[tasmota]` keys):

- `console_host` names the machine running conserver, by sheet hostname. It
  runs on the router, so the adapter sees the connection from the router's
  address on the adapter's own VLAN: that address is resolved from inventory
  (the same code as `syslog_host`, never DNS) and pushed as `ConAllow`, with
  `ConName` = the console name, `ConPort 4001`, `ConProtocol 1`,
  `ConSyslog 1`. Empty disables console configuration. `ConAllow` is set to
  that one address: addresses added by hand are replaced.
- `web_secret` derives each adapter's `WebPassword`
  (`sha256(secret + "web:" + <id>)`, the `mqtt_credentials` core with a
  label, so it never equals an MQTT password). Required once `console_host`
  is set. **Only console adapters get a web password**; every other Tasmota
  device is talked to exactly as before.
- Tasmota cannot report its web password and answers 401 without it once
  set. So `scan` and `configure` ask an adapter without it first and, on
  401, again with the derived one, in an HTTP Basic header (user `admin`).
  An adapter that wants a password we cannot give — no `web_secret`, or a
  password set by hand — is an error: `adapter_unreadable` in the scan, a
  failed device in configure. Requests to adapters also carry
  `Referer: http://<ip>/`, which firmware 0.1.1 insists on.
- **Where a password travels.** The password that authenticates a request
  is only ever in that header. The two commands that SET a password
  (`WebPassword2 <pw>`, `MqttPassword2 <pw>`) necessarily carry it as their
  argument: they are POSTed, with `cmnd=...` as a form body, so it is in no
  URL either (Tasmota 16.1.0 takes `/cm` by any method and its web server
  library reads a form body into the same arguments; read from source, not
  yet tried on a device, and `configure` fails if the adapter does not
  acknowledge the command). Every other command is in the URL's query, as
  for any Tasmota device. Redirects are never followed and no proxy is
  used: a 3xx is an error.
- **Which address.** An adapter is only ever talked to at its **sheet**
  address. The scan identifies devices by MAC wherever they answer, so the
  address in the cached scan is what the device reported; if that is not
  the sheet address, `configure` fails that adapter (also under
  `--dry-run`) and sends nothing. The subnet sweep never offers a
  password. A Tasmota device that answers the scan with 401 anywhere else
  — a non-sheet address, or a sheet device that is no adapter — is a
  `password_protected` discrepancy: it cannot be read or identified.
  **An adapter that is not at its sheet address is invisible to the
  sweep**, with or without a password: the sweep sends no `Referer`, and
  firmware 0.1.1 leaves such a request unanswered (no 401 either), so
  the sweep reports neither `ip_mismatch` nor `password_protected` for
  it and only its sheet address going quiet shows it. It would answer
  the sweep only with the Referer check switched off (`SetOption128 1`).
- An adapter that answers with an HTTP error, or with something that is
  not a Status 0 reply, is `adapter_unreadable` too, never "offline". Only
  no usable HTTP answer (none, one cut short, one that is not HTTP) counts
  as offline.
- `console_host` and `syslog_host` are resolved for **every** device before
  the first one is touched. If one does not resolve (not in the inventory,
  no interface on a device's VLAN, a bad `Syslog Level` cell), `configure`
  prints why and exits 1 with nothing sent.
- The cached scan has no console settings, so `configure` reads them from
  the adapter live (`ConConfig` on firmware that has it, else one command
  per setting). **`--dry-run` does these reads too** and still writes
  nothing; if the adapter cannot be read it fails rather than report "no
  drift". `ConConfig` answers `{"ConConfig":{"ConName":…,"ConAllow":…,
  "ConPort":…,…}}`: every setting under its command's name, an empty allow
  list as `"none"` (the driver's `CmndConConfig`).
- Push order for an adapter: settings that do not restart it; then
  `WebPassword2`, proven at once (a request without the password must be
  refused, one with it accepted; "no answer" is neither, and is asked again
  a few times before the run fails); then the restarting ones —
  `MqttPassword2` first, `Hostname` last — and, when the adapter is back, a
  read-back of the readable ones. Tasmota can lose a setting sent just
  before it restarts; this order keeps passwords away from that moment and
  the read-back catches the rest.
- **Passwords and the device's own log.** Tasmota logs two things about a
  command. Its ANSWER, at level 2 (`RSL:`/`MQT: … RESULT = {…}`): the `…2`
  forms answer with asterisks, the plain forms with the password. And the
  COMMAND itself with its argument, at level 3 (`CMD: … Data '<data>'`),
  whichever form is used: **`WebPassword2 <pw>` is logged in full at
  SysLog 3 or 4**, and syslog is a UDP datagram to the router. So for an
  adapter, `configure` reads the SysLog level live before sending a
  password; a level of 3 or 4 is first lowered (to the wanted level if that
  is below 3, else to 2) and read back, and if it cannot be read or lowered
  no password is sent (the message says whether the level is still what it
  was, or was probably lowered without that being confirmed). A wanted
  level of 3 or 4 is set only after the
  passwords **and after a restart**, because the syslog sender filters the
  in-memory log buffer by the level of the moment it runs, so raising the
  level in the same boot could still send a buffered line. **Every run
  that sets level 3 or 4 does this, also one that sends no password**: an
  earlier run may have sent one and ended without its restart (it then
  left SysLog at 2 and failed), and nothing on the router remembers
  that. So raising an adapter to 3 or 4 always restarts it once, in the
  same run and before the level is sent. The restart is
  the one `MqttPassword2`/`Hostname` cause anyway, or an explicit
  `Restart 1` when nothing that is pushed restarts it, and it is proven by
  the adapter's boot count (`StatusPRM.BootCount`) having gone up;
  otherwise SysLog stays low, the run fails and says so. The uptime is no
  proof: an adapter that had booted seconds earlier does not show it going
  down, and a clock correction can lower it. Tasmota counts a boot when it
  is 10 s old, so the count is only read from an adapter up for 30 s and
  is waited for otherwise: a run that sets level 3 or 4 takes about half a
  minute longer. Only SysLog is handled: `WebLog`, `MqttLog` and `SerialLog`
  at 3 or more show the same line on the web console, the broker and the
  serial port, and nothing here sets or checks them.
- **Not so for every other Tasmota device** (unchanged, and a known
  exposure): `configure` sends them the plain `MqttPassword <pw>` in the
  URL, the device answers with the password, and that answer is logged at
  level 2 — the default `syslog_level` — so it reaches
  `/var/log/iot/<device>.log` on the router whenever the MQTT password is
  pushed (and the broker's `stat/<topic>/RESULT`, if the device is
  connected at that moment); at SysLog 3 or 4 the command line carries it
  as well.

`sudo .venv/bin/gdoc2netcfg tasmota show-web-password <adapter>...` prints
`<hostname> admin <password>` for a human logging in to an adapter's web
page (`--json` available). Same rules as `wifi show-login`: explicit names
or `--all`, a bare invocation is refused, and it reads the secret from the
`0600` toml, so it runs as root. Hosts that are not adapters are refused.

### Let's Encrypt

Certbot scripts are generated to `/opt/gdoc2netcfg/letsencrypt/`. The `letsencrypt` **generator** is Welland only — monarto does not enable it; monarto's TLS certs (`/etc/letsencrypt/live/ten64.monarto.mithis.com`, `ipv6-ten64.monarto`) are managed by **certbot directly** (a single host cert that nginx terminates with), not by this per-host DNS-01 generator.

```bash
sudo /usr/local/bin/uv run gdoc2netcfg generate --output-dir /opt/gdoc2netcfg letsencrypt
sudo sh /opt/gdoc2netcfg/letsencrypt/certs-available/{fqdn}  # Provision a cert
```

The auth hook is `/opt/certbot/bin/certbot-hook-pdns` (see *Let's Encrypt Certificates* above). The legacy `certbot-hook-dnsmasq` is still installed beside it but targets the retired dnsmasq@external.

### Looking up device credentials

On either site, look up credentials from the cached spreadsheet data:

```bash
cd /opt/gdoc2netcfg
sudo .venv/bin/gdoc2netcfg password switch1              # Password for switch1
sudo .venv/bin/gdoc2netcfg password --quiet 10.1.10.1    # Password only (pipe to clipboard etc.)
sudo .venv/bin/gdoc2netcfg password --type snmp switch1   # SNMP community string
sudo .venv/bin/gdoc2netcfg password --type ipmi bmc.server1  # IPMI username + password
```

Credentials are stored root-only in `.cache/credentials.db`, so the `password` command must run as **root** on prod (`sudo .venv/bin/gdoc2netcfg password <query>`, not `uv run`). It reads the host inventory from the credential-free CSV cache and the secret from `credentials.db` (`gdoc2netcfg fetch` must have been run at least once); it does not contact the Google Sheet directly. `generate`, `db`, `validate`, and the show commands stay sudo-free (apart from the welland venv exception under *SQLite databases*) — the rest of the cache is credential-free. A `password --field <non-credential-column>` lookup also stays sudo-free (it never opens the credential store).

### Other

SSH host keys live in `discovery.db` (scan_type `ssh_host_keys`). SSHFP records are derived from these keys at runtime.
