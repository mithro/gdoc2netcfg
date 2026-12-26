"""Where each generated file lands under /etc, and what currently differs.

This module is the single source of truth for the generated-to-installed path
mapping.  ``scripts/deploy_dns.py`` installs from it and ``gdoc2netcfg
deploy-check`` compares against it, so a deploy and a staleness check can
never disagree about where a file belongs.

A deploy is a separate privileged step from ``generate``: nothing in cron
installs anything.  ``find_drift`` answers "is /etc what the generators would
produce right now?" so that a stale deploy reports itself instead of
surfacing later as phantom device faults (2026-09-12: a seven-day-old deploy
made the nightly Tasmota scan report two IoT boards as being at the wrong
address, when in truth their reservations had never been installed).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

ETC = Path("/etc")

#: The generators whose output a deploy installs — the Makefile's
#: DEPLOY_GENERATORS plus rsyslog, letsencrypt and conserver (``make
#: deploy-syslog``, ``make deploy-letsencrypt`` and ``make deploy-conserver``
#: generate those themselves).  Keep the two in step: a generator missing
#: here is a component whose drift goes unnoticed.
#:
#: ``deploy-check`` passes this tuple to ``generate`` as explicit names, which
#: is what makes rsyslog and letsencrypt comparable at all: neither appears in
#: any site's ``[generators] enabled`` list, so a run that relied on the enabled
#: list would emit nothing for them and report all of /etc as missing.
DEPLOY_GENERATORS = (
    "dnsmasq_leaf",
    "dnsmasq_logrotate",
    "pdns_internal",
    "pdns_external",
    "recursor_forward",
    "nginx",
    "known_hosts",
    "rsyslog",
    "letsencrypt",
    "conserver",
)

#: The ``make`` target that installs each compared component.  deploy-check
#: tells the operator to run ``sudo make deploy``, so every component listed
#: in DEPLOY_GENERATORS must have a target here AND that target must be a
#: prerequisite of the Makefile's ``deploy`` rule — otherwise the instruction
#: cannot clear the drift it reports, and the nightly cron check mails about
#: it forever.  tests/test_deploy_map.py enforces both halves.
DEPLOY_TARGETS = {
    "dnsmasq_leaf": "deploy-dns",
    "dnsmasq_logrotate": "deploy-dns",
    "pdns_internal": "deploy-dns",
    "pdns_external": "deploy-dns",
    "recursor_forward": "deploy-dns",
    "nginx": "deploy-nginx",
    "known_hosts": "deploy-known-hosts",
    "rsyslog": "deploy-syslog",
    "letsencrypt": "deploy-letsencrypt",
    "conserver": "deploy-conserver",
}

#: Installed by the nginx deploy itself (and chowned to www-data), never
#: generated — comparing it would report drift forever.
NGINX_DEPLOY_ARTIFACTS = frozenset({"status.txt"})

#: The subtrees `make deploy-nginx` wipes before copying.  Only these can hold
#: an "extra" file: anything else under the deploy root is never removed, so a
#: leftover there is not something a deploy would clean up.
NGINX_WIPED_SUBTREES = ("sites-available", "scripts", "conf.d", "stream.d")

#: The subtree `make deploy-letsencrypt` wipes before copying.  Everything else
#: under /etc/letsencrypt is certbot's own (live/, archive/, renewal/) and the
#: deploy never touches it, so only a file here can be "extra".
LETSENCRYPT_WIPED_SUBTREES = ("certs-available",)


@dataclass(frozen=True)
class Drift:
    """One generated-vs-installed difference.

    *kind* is ``"changed"`` (installed copy differs), ``"missing"`` (never
    installed), ``"extra"`` (installed but no longer generated, which a real
    deploy would delete) or ``"empty"`` (the generator produced nothing where
    ``/etc`` has content — a broken run, never a pending deploy).  *path* is
    always the ``/etc`` path, because that is what an operator needs to look at.
    *src* is the generated file it was compared against, so a report can show
    the diff; it is None for ``"extra"``, which by definition has no generated
    counterpart.  The two paths are NOT interchangeable: a deploy renames some
    files (known_hosts -> ssh/ssh_known_hosts), so *src* cannot be reconstructed
    from *path*.
    """

    component: str
    kind: str
    path: Path
    src: Path | None = None


#: The serial field of a zone file's SOA record: owner, optional TTL and
#: class, then MNAME and RNAME, then the serial.
_SOA_SERIAL = re.compile(
    rb"^(\S+(?:[ \t]+\d+)?(?:[ \t]+IN)?[ \t]+SOA[ \t]+\S+[ \t]+\S+[ \t]+)\d+(?=\s)",
    re.MULTILINE,
)


def comparable(path: Path, data: bytes) -> bytes:
    """*data* as compared for drift: zone files with their SOA serial masked.

    The generators derive the serial from the newest data change plus the code
    revision, so any commit or sheet edit renumbers every zone.  A zone whose
    records are unchanged is not a pending deploy, and installing it would only
    reload pdns for nothing.  Everything else in the SOA still counts.
    """
    if path.suffix != ".zone":
        return data
    return _SOA_SERIAL.sub(rb"\g<1>SERIAL", data)


def changed(src: Path, dst: Path) -> bool:
    """True if *dst* is absent or differs from *src* (see ``comparable``)."""
    if not dst.exists():
        return True
    return comparable(src, src.read_bytes()) != comparable(dst, dst.read_bytes())


def known_hosts_pair(out: Path, etc: Path = ETC) -> tuple[Path, Path]:
    """The generated known_hosts file and where ``make deploy-known-hosts`` puts it."""
    return out / "known_hosts", etc / "ssh" / "ssh_known_hosts"


@dataclass(frozen=True)
class LeafDir:
    """One per-net dnsmasq leaf: generated confs and their installed directory."""

    net: str
    src_dir: Path
    dst_dir: Path


@dataclass(frozen=True)
class PdnsPlan:
    """A pdns view's generated files, split the way the deploy treats them.

    The split is load-bearing: a changed bind conf needs ``systemctl restart
    pdns@<view>``, while changed zones only need ``bind-reload-now`` naming
    each zone.
    """

    view: str
    zone_pairs: list[tuple[Path, Path]]
    bind_pair: tuple[Path, Path] | None


def dnsmasq_leaf_dirs(out: Path, etc: Path = ETC) -> list[LeafDir]:
    """Generated per-net leaves that this host installs.

    A net with no ``/etc/dnsmasq.d/<net>/`` is omitted — that leaf does not run
    here, which is a site difference rather than a stale deploy.  See
    ``skipped_nets``.
    """
    leaves_root = out / "etc" / "dnsmasq.d"
    if not leaves_root.is_dir():
        return []
    leaves = []
    for net_dir in sorted(leaves_root.iterdir()):
        gen = net_dir / "generated"
        target = etc / "dnsmasq.d" / net_dir.name / "generated"
        if gen.is_dir() and target.parent.is_dir():
            leaves.append(LeafDir(net_dir.name, gen, target))
    return leaves


def skipped_nets(out: Path, *, etc: Path = ETC) -> list[str]:
    """Generated nets this host has no ``/etc/dnsmasq.d/<net>/`` for."""
    leaves_root = out / "etc" / "dnsmasq.d"
    if not leaves_root.is_dir():
        return []
    return [
        net_dir.name
        for net_dir in sorted(leaves_root.iterdir())
        if (net_dir / "generated").is_dir()
        and not (etc / "dnsmasq.d" / net_dir.name).is_dir()
    ]


def pdns_plan(out: Path, view: str, etc: Path = ETC) -> PdnsPlan:
    """Generated zones and bind conf for *view* ('internal' or 'external')."""
    out_pdns = out / "etc" / "powerdns"
    zones_dir = out_pdns / f"zones-{view}"
    bind_conf = out_pdns / f"bind-{view}.conf"
    zone_pairs = [
        (src, etc / "powerdns" / f"zones-{view}" / src.name)
        for src in (sorted(zones_dir.glob("*.zone")) if zones_dir.is_dir() else [])
    ]
    bind_pair = (
        (bind_conf, etc / "powerdns" / bind_conf.name) if bind_conf.exists() else None
    )
    return PdnsPlan(view, zone_pairs, bind_pair)


def recursor_pair(out: Path, etc: Path = ETC) -> tuple[Path, Path]:
    """The generated recursor forward-zones file and its installed path."""
    return (out / "etc" / "powerdns" / "forward-zones.yml",
            etc / "powerdns" / "forward-zones.yml")


def dnsmasq_logrotate_pair(out: Path, etc: Path = ETC) -> tuple[Path, Path]:
    """The generated logrotate policy for the shared dnsmasq log."""
    return (out / "etc" / "logrotate.d" / "dnsmasq",
            etc / "logrotate.d" / "dnsmasq")


def syslog_pairs(out: Path, etc: Path = ETC) -> list[tuple[Path, Path]]:
    """The three files `make deploy-syslog` installs."""
    return [
        (out / "etc" / "rsyslog.d" / "remote-logs.conf",
         etc / "rsyslog.d" / "remote-logs.conf"),
        (out / "etc" / "rsyslog.d" / "remote-logs.names.json",
         etc / "rsyslog.d" / "remote-logs.names.json"),
        (out / "etc" / "logrotate.d" / "remote-logs",
         etc / "logrotate.d" / "remote-logs"),
    ]


def nginx_root(etc: Path = ETC) -> Path:
    """Where `make deploy-nginx` copies the generated tree."""
    return etc / "nginx" / "gdoc2netcfg"


def nginx_pairs(out: Path, etc: Path = ETC) -> list[tuple[Path, Path]]:
    """Every generated nginx file and where the deploy's ``cp -r`` puts it."""
    src_root = out / "nginx"
    if not src_root.is_dir():
        return []
    dst_root = nginx_root(etc)
    return [
        (src, dst_root / src.relative_to(src_root))
        for src in sorted(src_root.rglob("*"))
        if src.is_file()
    ]


def letsencrypt_root(etc: Path = ETC) -> Path:
    """Where `make deploy-letsencrypt` installs the generated scripts."""
    return etc / "letsencrypt"


def letsencrypt_deployed(etc: Path = ETC) -> bool:
    """True when this host actually installs the letsencrypt generator's output.

    Welland's per-host DNS-01 certs are created from ``certs-available/``;
    monarto has the generator configured but manages its certs with certbot
    directly and has no such directory.  No installed tree means there is
    nothing to compare — the same treatment a net with no
    ``/etc/dnsmasq.d/<net>/`` gets from ``dnsmasq_leaf_dirs``.
    """
    return (letsencrypt_root(etc) / "certs-available").is_dir()


def letsencrypt_skipped(out: Path, *, etc: Path = ETC) -> bool:
    """True when the generator produced a tree this host does not install."""
    return (out / "letsencrypt").is_dir() and not letsencrypt_deployed(etc)


def letsencrypt_pairs(out: Path, etc: Path = ETC) -> list[tuple[Path, Path]]:
    """Every generated certbot script and where the deploy's ``cp`` puts it.

    The generator writes under ``<out>/letsencrypt/`` (its default output_dir),
    not the output root, and the deploy copies ``certs-available/*`` plus
    ``renew-enabled.sh`` into ``/etc/letsencrypt/`` — the same relative layout,
    so the generated tree maps onto the installed one file for file.
    """
    src_root = out / "letsencrypt"
    if not src_root.is_dir() or not letsencrypt_deployed(etc):
        return []
    dst_root = letsencrypt_root(etc)
    return [
        (src, dst_root / src.relative_to(src_root))
        for src in sorted(src_root.rglob("*"))
        if src.is_file()
    ]


#: The one generated conserver file, relative to /etc (the generator's
#: OUTPUT_PATH; a test keeps the two equal).
CONSERVER_GENERATED = Path("conserver") / "consoles" / "gdoc2netcfg.cf"

#: conserver's top-level config, where its ``#include`` chain starts.
CONSERVER_MAIN = Path("conserver") / "conserver.cf"

#: conserver.cf(5): at most 10 levels of ``#include``.
_CONSERVER_INCLUDE_DEPTH = 10


def conserver_pair(out: Path, etc: Path = ETC) -> tuple[Path, Path]:
    """The generated console file and where `make deploy-conserver` puts it."""
    return out / "etc" / CONSERVER_GENERATED, etc / CONSERVER_GENERATED


def conserver_deployed(etc: Path = ETC) -> bool:
    """True when this host runs conserver with per-console include files.

    The hand-written layout keeps one file per console under
    ``/etc/conserver/consoles/``.  A host without that directory has no
    conserver to configure, which is a site difference, not a stale deploy
    — the same treatment ``letsencrypt_deployed`` gives a missing
    ``certs-available/``.
    """
    return (etc / CONSERVER_GENERATED).parent.is_dir()


def conserver_skipped(out: Path, *, etc: Path = ETC) -> bool:
    """True when the generator produced a file this host does not install."""
    return conserver_pair(out, etc)[0].exists() and not conserver_deployed(etc)


def conserver_include_target() -> str:
    """The absolute path a ``#include`` line must name: the installed file.

    Always under the real ``/etc``, whatever *etc* a caller compares
    against: it is the text of a line in a live config file.
    """
    return str(ETC / CONSERVER_GENERATED)


def conserver_included(etc: Path = ETC) -> bool:
    """True when conserver's config reaches the generated file by ``#include``.

    Follows ``#include`` lines from ``conserver.cf`` the way conserver does
    (column 0, the rest of the line is the file name).  The hand-written
    files are only ever read: a missing include is reported to the
    operator, never added for them.  Included paths are absolute under
    ``/etc``; they are read under *etc* so a test tree works.

    Raises:
        PermissionError: a config file exists but cannot be read (the
            caller is not root).
    """
    target = conserver_include_target()
    seen: set[Path] = set()

    def visit(path: Path, depth: int) -> bool:
        if depth > _CONSERVER_INCLUDE_DEPTH or path in seen:
            return False
        seen.add(path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
            return False
        # PermissionError is NOT caught: consoles/ is 0700, and "cannot
        # read it" must never be reported as "the include is missing".
        for line in text.splitlines():
            if not line.startswith("#include") or not line[8:9].isspace():
                continue
            name = line[8:].strip()
            if name == target:
                return True
            included = Path(name)
            if included.is_relative_to(ETC):
                included = etc / included.relative_to(ETC)
            if visit(included, depth + 1):
                return True
        return False

    return visit(etc / CONSERVER_MAIN, 0)


def _compare(component: str, src: Path, dst: Path) -> list[Drift]:
    """Drift for a single generated file, or [] when it is in sync."""
    if not src.exists():
        return []
    if not dst.exists():
        return [Drift(component, "missing", dst, src)]
    if not changed(src, dst):
        return []
    src_bytes = src.read_bytes()
    # A generator that produced nothing where /etc has content means the run
    # was broken (wrong cache directory, missing database), not that /etc is
    # stale.  Reporting it as drift would invite a deploy that installs the
    # emptiness — for known_hosts, wiping every host key.
    if not src_bytes:
        return [Drift(component, "empty", dst, src)]
    return [Drift(component, "changed", dst, src)]


def _nginx_extras(out: Path, etc: Path) -> list[Drift]:
    """Installed nginx files in a wiped subtree that are no longer generated."""
    src_root = out / "nginx"
    dst_root = nginx_root(etc)
    if not src_root.is_dir() or not dst_root.is_dir():
        return []
    extras: list[Drift] = []
    for subtree in NGINX_WIPED_SUBTREES:
        installed_root = dst_root / subtree
        if not installed_root.is_dir():
            continue
        for installed in sorted(installed_root.rglob("*")):
            if not installed.is_file() or installed.name in NGINX_DEPLOY_ARTIFACTS:
                continue
            if not (src_root / installed.relative_to(dst_root)).exists():
                extras.append(Drift("nginx", "extra", installed))
    return extras


def _letsencrypt_extras(out: Path, etc: Path) -> list[Drift]:
    """Installed cert scripts in the wiped subtree that are no longer generated.

    45 of these had accumulated by 2026-09-12, one per host that had left the
    sheet.  A deploy deletes them, so leaving them unreported would call a /etc
    holding creation scripts for departed hosts "in sync".
    """
    src_root = out / "letsencrypt"
    if not src_root.is_dir() or not letsencrypt_deployed(etc):
        return []
    dst_root = letsencrypt_root(etc)
    extras: list[Drift] = []
    for subtree in LETSENCRYPT_WIPED_SUBTREES:
        installed_root = dst_root / subtree
        if not installed_root.is_dir():
            continue
        for installed in sorted(installed_root.rglob("*")):
            if not installed.is_file():
                continue
            if not (src_root / installed.relative_to(dst_root)).exists():
                extras.append(Drift("letsencrypt", "extra", installed))
    return extras


def _dns_drift(out: Path, etc: Path) -> list[Drift]:
    """Drift for the dnsmasq leaves and their logrotate policy, both pdns
    views and the recursor."""
    drift: list[Drift] = []
    for leaf in dnsmasq_leaf_dirs(out, etc):
        generated = {p.name for p in leaf.src_dir.glob("*.conf")}
        for src in sorted(leaf.src_dir.glob("*.conf")):
            drift += _compare("dns", src, leaf.dst_dir / src.name)
        # deploy_leaves deletes generated confs that disappear from OUT.
        for installed in sorted(leaf.dst_dir.glob("*.conf")):
            if installed.name not in generated:
                drift.append(Drift("dns", "extra", installed))
    drift += _compare("dns", *dnsmasq_logrotate_pair(out, etc))
    for view in ("internal", "external"):
        plan = pdns_plan(out, view, etc)
        # Zone files that are not generated are left in place on purpose (hand
        # extra_zones such as birds), so they are never drift.
        for src, dst in plan.zone_pairs:
            drift += _compare("dns", src, dst)
        if plan.bind_pair:
            drift += _compare("dns", *plan.bind_pair)
    drift += _compare("dns", *recursor_pair(out, etc))
    return drift


def find_drift(out: Path, *, etc: Path = ETC) -> list[Drift]:
    """Every difference between the generated tree *out* and installed *etc*."""
    drift: list[Drift] = _dns_drift(out, etc)
    for src, dst in nginx_pairs(out, etc):
        drift += _compare("nginx", src, dst)
    drift += _nginx_extras(out, etc)
    for src, dst in letsencrypt_pairs(out, etc):
        drift += _compare("letsencrypt", src, dst)
    drift += _letsencrypt_extras(out, etc)
    drift += _compare("known_hosts", *known_hosts_pair(out, etc))
    for src, dst in syslog_pairs(out, etc):
        drift += _compare("syslog", src, dst)
    if conserver_deployed(etc):
        src, dst = conserver_pair(out, etc)
        # /etc/conserver/consoles is 0700 (conserver's own user).  Path.exists
        # answers False for a file it may not look at, which would turn "not
        # allowed to compare" into "missing"; stat says which it is, and a
        # PermissionError reaches the caller.
        try:
            os.stat(dst)
        except FileNotFoundError:
            pass
        drift += _compare("conserver", src, dst)
    return drift
