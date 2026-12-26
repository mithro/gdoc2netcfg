"""Tests for gdoc2netcfg.deploy_map — generated-vs-installed drift detection.

The mapping here is the single source of truth for "what generated file lands
where under /etc", shared with scripts/deploy_dns.py so the two cannot drift
apart.  Every test builds a real OUT tree and a real ETC tree under tmp_path;
nothing is mocked.
"""

import os
from pathlib import Path

import pytest

from gdoc2netcfg import deploy_map


def write(path: Path, text: str) -> Path:
    """Create *path*'s parents and write *text* to it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_known_hosts_in_sync_reports_no_drift(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "known_hosts", "ten64 ssh-ed25519 AAAA\n")
    write(etc / "ssh" / "ssh_known_hosts", "ten64 ssh-ed25519 AAAA\n")

    assert deploy_map.find_drift(out, etc=etc) == []


def test_known_hosts_differing_reports_changed_with_the_etc_path(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "known_hosts", "tweed ssh-ed25519 NEWKEY\n")
    write(etc / "ssh" / "ssh_known_hosts", "tweed ssh-ed25519 OLDKEY\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("known_hosts", "changed", etc / "ssh" / "ssh_known_hosts"),
    ]


def test_known_hosts_never_installed_reports_missing(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "known_hosts", "ten64 ssh-ed25519 AAAA\n")
    (etc / "ssh").mkdir(parents=True)

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind) for d in drift] == [("known_hosts", "missing")]


def test_syslog_compares_every_generated_file(tmp_path):
    """`make deploy-syslog` installs the rsyslog conf, its sender-name
    table and the logrotate conf."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "etc" / "rsyslog.d" / "remote-logs.conf", "new rsyslog\n")
    write(out / "etc" / "rsyslog.d" / "remote-logs.names.json", "new names\n")
    write(out / "etc" / "logrotate.d" / "remote-logs", "same\n")
    write(etc / "rsyslog.d" / "remote-logs.conf", "old rsyslog\n")
    write(etc / "logrotate.d" / "remote-logs", "same\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("syslog", "changed", etc / "rsyslog.d" / "remote-logs.conf"),
        ("syslog", "missing", etc / "rsyslog.d" / "remote-logs.names.json"),
    ]


def test_make_deploy_syslog_installs_every_syslog_pair():
    """deploy-check compares syslog_pairs; deploy-syslog must cp each one
    (generated path -> installed path), or the drift can never clear."""
    makefile = (Path(__file__).resolve().parents[1] / "Makefile").read_text()
    variables = {"OUTPUT_DIR": "OUT"}
    for line in makefile.splitlines():
        if " := " in line and not line.startswith(("\t", " ")):
            name, value = line.split(" := ", 1)
            variables.setdefault(name.strip(), value.strip())
    recipe = makefile[makefile.index("\ndeploy-syslog:"):]
    recipe = recipe[:recipe.index("\n\n")]
    copies = set()
    for line in recipe.splitlines():
        words = line.split()
        if words[:1] == ["cp"]:
            for name, value in variables.items():
                words = [w.replace(f"$({name})", value) for w in words]
            copies.add((words[1], words[2]))
    expected = {
        (str(src), str(dst))
        for src, dst in deploy_map.syslog_pairs(Path("OUT"), Path("/etc"))
    }
    assert copies == expected
    # rsyslog reads the table at startup, so every file is in place first
    lines = recipe.splitlines()
    restart = next(i for i, line in enumerate(lines) if "systemctl restart rsyslog" in line)
    assert all(i < restart for i, line in enumerate(lines) if line.split()[:1] == ["cp"])
    # ... and the installed config, table included, is validated before the
    # restart: a bad table does not stop rsyslogd starting, it silently
    # sends every remote sender to unknown-<ip>.log.
    check = [i for i, line in enumerate(lines) if line.split()[:2] == ["rsyslogd", "-N1"]]
    last_cp = max(i for i, line in enumerate(lines) if line.split()[:1] == ["cp"])
    assert len(check) == 1 and last_cp < check[0] < restart


def test_nginx_compares_the_generated_subtrees(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "nginx" / "sites-available" / "ten64" / "http.conf", "new\n")
    write(etc / "nginx" / "gdoc2netcfg" / "sites-available" / "ten64" / "http.conf", "old\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("nginx", "changed",
         etc / "nginx" / "gdoc2netcfg" / "sites-available" / "ten64" / "http.conf"),
    ]


def test_nginx_status_txt_is_not_drift(tmp_path):
    """status.txt is created by the deploy itself and chowned to www-data; it is
    never generated, so comparing it would report drift forever."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "nginx" / "conf.d" / "shared.conf", "same\n")
    write(etc / "nginx" / "gdoc2netcfg" / "conf.d" / "shared.conf", "same\n")
    write(etc / "nginx" / "gdoc2netcfg" / "status.txt", "whatever\n")

    assert deploy_map.find_drift(out, etc=etc) == []


def test_nginx_installed_file_no_longer_generated_is_extra(tmp_path):
    """The nginx deploy wipes its subtrees, so a leftover host config would be
    removed by a real deploy — report it rather than calling /etc in sync."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "nginx" / "sites-available" / "ten64" / "http.conf", "same\n")
    write(etc / "nginx" / "gdoc2netcfg" / "sites-available" / "ten64" / "http.conf", "same\n")
    write(etc / "nginx" / "gdoc2netcfg" / "sites-available" / "retired" / "http.conf", "stale\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("nginx", "extra",
         etc / "nginx" / "gdoc2netcfg" / "sites-available" / "retired" / "http.conf"),
    ]


def test_dnsmasq_leaf_conf_change_is_drift(tmp_path):
    """The 2026-09-12 case: a generated host reservation never installed."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "etc" / "dnsmasq.d" / "iot" / "generated" / "esp32.iot.conf",
          "dhcp-host=e8:3d:c1:8c:4f:d8,10.1.90.72\n")
    (etc / "dnsmasq.d" / "iot" / "generated").mkdir(parents=True)

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("dns", "missing",
         etc / "dnsmasq.d" / "iot" / "generated" / "esp32.iot.conf"),
    ]


def test_net_absent_from_etc_is_skipped_not_drift(tmp_path):
    """deploy_leaves skips a net with no /etc/dnsmasq.d/<net>/ — a site that does
    not run that leaf is correctly configured, not stale."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "etc" / "dnsmasq.d" / "guest" / "generated" / "host.conf", "x\n")
    (etc / "dnsmasq.d").mkdir(parents=True)

    assert deploy_map.find_drift(out, etc=etc) == []
    assert deploy_map.skipped_nets(out, etc=etc) == ["guest"]


def test_stale_leaf_conf_no_longer_generated_is_extra(tmp_path):
    """deploy_leaves removes generated confs that disappear, so they are drift."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "etc" / "dnsmasq.d" / "iot" / "generated" / "kept.conf", "same\n")
    write(etc / "dnsmasq.d" / "iot" / "generated" / "kept.conf", "same\n")
    write(etc / "dnsmasq.d" / "iot" / "generated" / "retired.conf", "old\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("dns", "extra", etc / "dnsmasq.d" / "iot" / "generated" / "retired.conf"),
    ]


def test_pdns_zone_and_bind_conf_drift(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "etc" / "powerdns" / "bind-internal.conf", "new conf\n")
    write(out / "etc" / "powerdns" / "zones-internal" / "welland.mithis.com.zone",
          "new SSHFP\n")
    write(etc / "powerdns" / "bind-internal.conf", "old conf\n")
    write(etc / "powerdns" / "zones-internal" / "welland.mithis.com.zone",
          "old SSHFP\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert {(d.kind, d.path) for d in drift} == {
        ("changed", etc / "powerdns" / "bind-internal.conf"),
        ("changed", etc / "powerdns" / "zones-internal" / "welland.mithis.com.zone"),
    }
    assert {d.component for d in drift} == {"dns"}


SOA = ("welland.mithis.com. 3600 IN SOA ten64.welland.mithis.com. "
       "hostmaster.mithis.com. {serial} 10800 3600 604800 300\n")
SSHFP = "ten64.welland.mithis.com. 300 IN SSHFP 4 2 {fp}\n"


def zone_pair(tmp_path, *, generated: str, installed: str) -> tuple[Path, Path]:
    """OUT and ETC trees holding one internal zone file with the given text."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    name = "welland.mithis.com.zone"
    write(out / "etc" / "powerdns" / "zones-internal" / name, generated)
    write(etc / "powerdns" / "zones-internal" / name, installed)
    return out, etc


def test_zone_differing_only_in_soa_serial_is_not_drift(tmp_path):
    """The serial is derived from the newest data change plus the code
    revision, so every commit and every sheet edit renumbers EVERY zone.  A
    zone whose records are unchanged is not a pending deploy."""
    out, etc = zone_pair(
        tmp_path,
        generated=SOA.format(serial=1789900000) + SSHFP.format(fp="aa"),
        installed=SOA.format(serial=1789872220) + SSHFP.format(fp="aa"),
    )

    assert deploy_map.find_drift(out, etc=etc) == []


def test_zone_with_a_record_change_is_drift_even_though_the_serial_moved(tmp_path):
    out, etc = zone_pair(
        tmp_path,
        generated=SOA.format(serial=1789900000) + SSHFP.format(fp="bb"),
        installed=SOA.format(serial=1789872220) + SSHFP.format(fp="aa"),
    )

    assert [d.kind for d in deploy_map.find_drift(out, etc=etc)] == ["changed"]


def test_zone_soa_change_other_than_the_serial_is_drift(tmp_path):
    """Only the serial is ignored: a new primary or new timers are a real
    change that pdns must load."""
    out, etc = zone_pair(
        tmp_path,
        generated=SOA.format(serial=1).replace("10800", "7200"),
        installed=SOA.format(serial=1),
    )

    assert [d.kind for d in deploy_map.find_drift(out, etc=etc)] == ["changed"]


def test_serial_like_text_outside_a_zone_file_is_still_compared(tmp_path):
    """The serial is masked in zone files only; any other file is byte-exact."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "etc" / "powerdns" / "forward-zones.yml", SOA.format(serial=2))
    write(etc / "powerdns" / "forward-zones.yml", SOA.format(serial=1))

    assert [d.kind for d in deploy_map.find_drift(out, etc=etc)] == ["changed"]


def test_orphaned_pdns_zone_file_is_not_drift(tmp_path):
    """deploy_pdns deliberately leaves non-generated zone files in place (hand
    extra_zones such as birds), so they must not be reported as drift."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "etc" / "powerdns" / "zones-internal" / "welland.mithis.com.zone", "z\n")
    write(etc / "powerdns" / "zones-internal" / "welland.mithis.com.zone", "z\n")
    write(etc / "powerdns" / "zones-internal" / "birds.welland.mithis.com.zone", "hand\n")

    assert deploy_map.find_drift(out, etc=etc) == []


def test_recursor_forward_zones_drift(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "etc" / "powerdns" / "forward-zones.yml", "new\n")
    write(etc / "powerdns" / "forward-zones.yml", "old\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("dns", "changed", etc / "powerdns" / "forward-zones.yml"),
    ]


def test_dnsmasq_logrotate_drift(tmp_path):
    """The 2026-09-20 case: a hand-kept postrotate naming retired units."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "etc" / "logrotate.d" / "dnsmasq", "kill 'dnsmasq@*.service'\n")
    write(etc / "logrotate.d" / "dnsmasq", "restart dnsmasq@internal.service\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("dns", "changed", etc / "logrotate.d" / "dnsmasq"),
    ]


def test_dnsmasq_logrotate_in_sync_reports_no_drift(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "etc" / "logrotate.d" / "dnsmasq", "same\n")
    write(etc / "logrotate.d" / "dnsmasq", "same\n")

    assert deploy_map.find_drift(out, etc=etc) == []


def test_dnsmasq_logrotate_is_in_the_deploy_set():
    """Neither site enables it, so deploy-check only generates it by name."""
    assert "dnsmasq_logrotate" in deploy_map.DEPLOY_GENERATORS
    assert deploy_map.DEPLOY_TARGETS["dnsmasq_logrotate"] == "deploy-dns"


def test_empty_generated_file_against_installed_content_is_not_called_stale(tmp_path):
    """A generator that produced nothing is a broken run, not a pending deploy.

    Seen for real: running with a config whose relative .cache resolved to the
    wrong directory produced a 0-byte known_hosts, which compared as ordinary
    drift against the live 237 KB file — i.e. it invited a deploy that would
    have wiped every host key.
    """
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "known_hosts", "")
    write(etc / "ssh" / "ssh_known_hosts", "ten64 ssh-ed25519 AAAA\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind) for d in drift] == [("known_hosts", "empty")]


def test_empty_generated_file_is_fine_when_etc_is_empty_too(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "known_hosts", "")
    write(etc / "ssh" / "ssh_known_hosts", "")

    assert deploy_map.find_drift(out, etc=etc) == []


def test_letsencrypt_is_in_the_deploy_set_deploy_check_generates():
    """deploy-check generates DEPLOY_GENERATORS by name, so letsencrypt has to be
    in it: the generator is in no site's `[generators] enabled` list, and a
    component absent from the deploy set is one whose drift goes unnoticed."""
    assert "letsencrypt" in deploy_map.DEPLOY_GENERATORS


def test_letsencrypt_in_sync_reports_no_drift(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "letsencrypt" / "certs-available" / "ten64.welland.mithis.com", "s\n")
    write(out / "letsencrypt" / "renew-enabled.sh", "#!/bin/sh\n")
    write(etc / "letsencrypt" / "certs-available" / "ten64.welland.mithis.com", "s\n")
    write(etc / "letsencrypt" / "renew-enabled.sh", "#!/bin/sh\n")

    assert deploy_map.find_drift(out, etc=etc) == []


def test_letsencrypt_cert_script_change_is_drift(tmp_path):
    """The 2026-09-14 case: every deployed script still named the retired
    certbot-hook-dnsmasq months after the generator moved to certbot-hook-pdns."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "letsencrypt" / "certs-available" / "tweed.welland.mithis.com",
          "certbot certonly --manual-auth-hook 'certbot-hook-pdns auth-hook'\n")
    write(etc / "letsencrypt" / "certs-available" / "tweed.welland.mithis.com",
          "certbot certonly --manual-auth-hook 'certbot-hook-dnsmasq auth-hook'\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("letsencrypt", "changed",
         etc / "letsencrypt" / "certs-available" / "tweed.welland.mithis.com"),
    ]


def test_letsencrypt_new_host_script_never_installed_is_missing(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "letsencrypt" / "certs-available" / "new-host.welland.mithis.com", "s\n")
    (etc / "letsencrypt" / "certs-available").mkdir(parents=True)

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("letsencrypt", "missing",
         etc / "letsencrypt" / "certs-available" / "new-host.welland.mithis.com"),
    ]


def test_letsencrypt_departed_host_script_is_extra(tmp_path):
    """`make deploy-letsencrypt` wipes certs-available/ before copying, so a
    script for a host that left the sheet is drift a deploy would clean up — and
    a stale creation script is how a cert gets made for a host that is gone."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "letsencrypt" / "certs-available" / "kept.welland.mithis.com", "same\n")
    write(etc / "letsencrypt" / "certs-available" / "kept.welland.mithis.com", "same\n")
    write(etc / "letsencrypt" / "certs-available" / "departed.welland.mithis.com", "old\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("letsencrypt", "extra",
         etc / "letsencrypt" / "certs-available" / "departed.welland.mithis.com"),
    ]


def test_letsencrypt_renew_enabled_script_is_compared(tmp_path):
    """The deploy copies renew-enabled.sh too — a plain cp, so it can never be
    'extra', but it must still be compared."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "letsencrypt" / "certs-available" / "kept.welland.mithis.com", "same\n")
    write(out / "letsencrypt" / "renew-enabled.sh", "new orchestrator\n")
    write(etc / "letsencrypt" / "certs-available" / "kept.welland.mithis.com", "same\n")
    write(etc / "letsencrypt" / "renew-enabled.sh", "old orchestrator\n")

    drift = deploy_map.find_drift(out, etc=etc)

    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("letsencrypt", "changed", etc / "letsencrypt" / "renew-enabled.sh"),
    ]


def test_letsencrypt_live_certs_outside_the_wiped_subtree_are_not_extra(tmp_path):
    """Only certs-available/ is wiped; certbot's own /etc/letsencrypt content is
    never touched by the deploy, so it must not be reported."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "letsencrypt" / "certs-available" / "kept.welland.mithis.com", "same\n")
    write(etc / "letsencrypt" / "certs-available" / "kept.welland.mithis.com", "same\n")
    write(etc / "letsencrypt" / "renewal" / "kept.welland.mithis.com.conf", "certbot\n")
    write(etc / "letsencrypt" / "live" / "kept.welland.mithis.com" / "fullchain.pem", "x\n")

    assert deploy_map.find_drift(out, etc=etc) == []


def test_letsencrypt_not_deployed_at_this_site_is_skipped_not_drift(tmp_path):
    """monarto has the generator configured but no deployed certs-available/ (it
    manages its certs with certbot directly), so there is nothing to compare —
    the same treatment a net with no /etc/dnsmasq.d/<net>/ gets."""
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "letsencrypt" / "certs-available" / "ten64.monarto.mithis.com", "s\n")
    write(out / "letsencrypt" / "renew-enabled.sh", "#!/bin/sh\n")
    write(etc / "letsencrypt" / "live" / "ten64.monarto.mithis.com" / "fullchain.pem", "x\n")

    assert deploy_map.find_drift(out, etc=etc) == []
    assert deploy_map.letsencrypt_skipped(out, etc=etc) is True


def test_letsencrypt_skipped_is_false_where_the_tree_is_deployed(tmp_path):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    write(out / "letsencrypt" / "certs-available" / "ten64.welland.mithis.com", "s\n")
    write(etc / "letsencrypt" / "certs-available" / "ten64.welland.mithis.com", "s\n")

    assert deploy_map.letsencrypt_skipped(out, etc=etc) is False


class TestDeployTargetCoverage:
    """`make deploy` must run a target for every component deploy-check compares.

    deploy-check tells the operator "Deploy with: sudo make deploy".  If a
    compared component has no target in that rule, following the instruction
    cannot clear the drift, and the 05:00 cron check mails root about it every
    morning forever.  The coupling used to be a comment; these tests make it
    enforceable.
    """

    def _deploy_prerequisites(self) -> set[str]:
        makefile = Path(__file__).resolve().parents[1] / "Makefile"
        for line in makefile.read_text().splitlines():
            if line.startswith("deploy:"):
                body = line.split(":", 1)[1].split("##")[0]
                return set(body.split())
        raise AssertionError("no `deploy:` target found in the Makefile")

    def test_make_generates_what_deploy_check_compares(self):
        """`make generate-deploy` generates the Makefile's DEPLOY_GENERATORS;
        a component deploy-check compares but make never generates is one the
        deploy never installs.  rsyslog, letsencrypt and conserver are
        generated by their own deploy targets instead."""
        makefile = Path(__file__).resolve().parents[1] / "Makefile"
        for line in makefile.read_text().splitlines():
            if line.startswith("DEPLOY_GENERATORS :="):
                make_set = set(line.split(":=", 1)[1].split())
                break
        else:
            raise AssertionError("no DEPLOY_GENERATORS in the Makefile")
        expected = set(deploy_map.DEPLOY_GENERATORS) - {
            "rsyslog", "letsencrypt", "conserver",
        }
        assert make_set == expected

    def test_every_compared_component_has_a_make_target(self):
        missing = set(deploy_map.DEPLOY_GENERATORS) - set(deploy_map.DEPLOY_TARGETS)
        assert not missing, (
            f"components compared by deploy-check with no make target: {missing}"
        )

    def test_deploy_runs_a_target_for_every_compared_component(self):
        prereqs = self._deploy_prerequisites()
        missing = {
            component: deploy_map.DEPLOY_TARGETS[component]
            for component in deploy_map.DEPLOY_GENERATORS
            if deploy_map.DEPLOY_TARGETS[component] not in prereqs
        }
        assert not missing, (
            "`make deploy` does not run these components' targets, so the "
            f"drift it reports cannot be cleared by it: {missing}"
        )


# ---------------------------------------------------------------------------
# conserver (ESP32 console adapters)
# ---------------------------------------------------------------------------

CONSOLE_FILE = Path("conserver") / "consoles" / "gdoc2netcfg.cf"


def test_conserver_paths_match_the_generator():
    from gdoc2netcfg.generators import conserver

    assert str(deploy_map.CONSERVER_GENERATED) == conserver.OUTPUT_PATH
    assert deploy_map.conserver_include_target() == conserver.INSTALLED_PATH
    assert conserver.INCLUDE_LINE == f"#include {deploy_map.conserver_include_target()}"


def test_conserver_is_in_the_deploy_set_deploy_check_generates():
    """No site toml enables conserver, so deploy-check must name it."""
    assert "conserver" in deploy_map.DEPLOY_GENERATORS
    assert deploy_map.DEPLOY_TARGETS["conserver"] == "deploy-conserver"


def test_conserver_in_sync_reports_no_drift(tmp_path):
    out, etc = tmp_path / "out", tmp_path / "etc"
    write(out / "etc" / CONSOLE_FILE, "default esp32-uart {}\n")
    write(etc / CONSOLE_FILE, "default esp32-uart {}\n")

    assert deploy_map.find_drift(out, etc=etc) == []


def test_conserver_changed_and_missing_are_drift(tmp_path):
    out, etc = tmp_path / "out", tmp_path / "etc"
    src = write(out / "etc" / CONSOLE_FILE, "console new {}\n")
    (etc / CONSOLE_FILE).parent.mkdir(parents=True)

    drift = deploy_map.find_drift(out, etc=etc)
    assert [(d.component, d.kind, d.path, d.src) for d in drift] == [
        ("conserver", "missing", etc / CONSOLE_FILE, src),
    ]

    write(etc / CONSOLE_FILE, "console old {}\n")
    drift = deploy_map.find_drift(out, etc=etc)
    assert [(d.component, d.kind, d.path) for d in drift] == [
        ("conserver", "changed", etc / CONSOLE_FILE),
    ]


def test_conserver_is_skipped_on_a_host_without_conserver(tmp_path):
    """No /etc/conserver/consoles/ is a site difference, not a stale deploy."""
    out, etc = tmp_path / "out", tmp_path / "etc"
    write(out / "etc" / CONSOLE_FILE, "default esp32-uart {}\n")
    etc.mkdir()

    assert deploy_map.find_drift(out, etc=etc) == []
    assert deploy_map.conserver_deployed(etc) is False
    assert deploy_map.conserver_skipped(out, etc=etc) is True

    (etc / "conserver" / "consoles").mkdir(parents=True)
    assert deploy_map.conserver_skipped(out, etc=etc) is False


class TestConserverIncluded:
    """The one-time `#include` line, found the way conserver would find it."""

    TARGET = "#include /etc/conserver/consoles/gdoc2netcfg.cf\n"

    def _layout(self, tmp_path, all_cf: str, main: str | None = None) -> Path:
        etc = tmp_path / "etc"
        write(etc / "conserver" / "conserver.cf",
              main if main is not None
              else "#include /etc/conserver/consoles/all.cf\ndefault * {}\n")
        write(etc / "conserver" / "consoles" / "all.cf", all_cf)
        return etc

    def test_line_in_all_cf_is_found_through_conserver_cf(self, tmp_path):
        etc = self._layout(
            tmp_path,
            "default ser2net {}\n#include /etc/conserver/consoles/ten64.cf\n"
            + self.TARGET,
        )
        assert deploy_map.conserver_included(etc) is True

    def test_line_directly_in_conserver_cf_is_found(self, tmp_path):
        etc = self._layout(tmp_path, "", main=self.TARGET)
        assert deploy_map.conserver_included(etc) is True

    def test_absent_line(self, tmp_path):
        etc = self._layout(tmp_path, "#include /etc/conserver/consoles/ten64.cf\n")
        assert deploy_map.conserver_included(etc) is False

    def test_all_cf_that_nothing_includes_does_not_count(self, tmp_path):
        etc = self._layout(tmp_path, self.TARGET, main="default * {}\n")
        assert deploy_map.conserver_included(etc) is False

    def test_commented_or_indented_line_does_not_count(self, tmp_path):
        # conserver obeys '#include' in column 0 only.
        etc = self._layout(
            tmp_path,
            "##include /etc/conserver/consoles/gdoc2netcfg.cf\n"
            " #include /etc/conserver/consoles/gdoc2netcfg.cf\n"
            "#included /etc/conserver/consoles/gdoc2netcfg.cf\n",
        )
        assert deploy_map.conserver_included(etc) is False

    def test_whitespace_around_the_file_name_is_ignored(self, tmp_path):
        etc = self._layout(
            tmp_path, "#include\t /etc/conserver/consoles/gdoc2netcfg.cf  \n")
        assert deploy_map.conserver_included(etc) is True

    def test_include_loop_terminates(self, tmp_path):
        etc = self._layout(tmp_path, "#include /etc/conserver/conserver.cf\n")
        assert deploy_map.conserver_included(etc) is False

    def test_no_conserver_config_at_all(self, tmp_path):
        assert deploy_map.conserver_included(tmp_path / "etc") is False


def test_make_deploy_conserver_generates_then_runs_the_deploy_script():
    makefile = (Path(__file__).resolve().parents[1] / "Makefile").read_text()
    recipe = makefile[makefile.index("\ndeploy-conserver:"):]
    recipe = recipe[:recipe.index("\n\n")].splitlines()[2:]
    assert [line.split()[1:3] for line in recipe] == [
        ["generate", "conserver"],
        ["scripts/deploy_conserver.py", "--out"],
    ]
    # The hand-written conserver files are never written from the Makefile.
    assert "/etc/conserver" not in "\n".join(recipe)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a 0700 directory")
class TestConserverUnreadable:
    """/etc/conserver/consoles is 0700 on the router: a run that may not
    look inside must say so, never 'missing' or 'not included'."""

    @pytest.fixture
    def locked(self, tmp_path):
        out, etc = tmp_path / "out", tmp_path / "etc"
        write(out / "etc" / CONSOLE_FILE, "default esp32-uart {}\n")
        write(etc / CONSOLE_FILE, "default esp32-uart {}\n")
        write(etc / "conserver" / "conserver.cf",
              "#include /etc/conserver/consoles/all.cf\n")
        write(etc / "conserver" / "consoles" / "all.cf",
              "#include /etc/conserver/consoles/gdoc2netcfg.cf\n")
        consoles = etc / "conserver" / "consoles"
        consoles.chmod(0o000)
        yield out, etc
        consoles.chmod(0o755)

    def test_drift_check_raises_instead_of_reporting_missing(self, locked):
        out, etc = locked
        with pytest.raises(PermissionError):
            deploy_map.find_drift(out, etc=etc)

    def test_include_check_raises_instead_of_reporting_absent(self, locked):
        _out, etc = locked
        with pytest.raises(PermissionError):
            deploy_map.conserver_included(etc)
