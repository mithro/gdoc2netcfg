"""Tests for scripts/deploy_conserver.py.

Real OUT and ETC trees under tmp_path; only the two commands that would
touch the live system (`conserver -S`, `systemctl reload`) are replaced.
"""

import importlib.util
import subprocess
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "deploy_conserver.py"
_spec = importlib.util.spec_from_file_location("deploy_conserver", _SCRIPT)
deploy_conserver = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(deploy_conserver)

NEW = "# Generated\ndefault esp32-uart {}\nconsole desktop {}\n"
OLD = "# Generated\ndefault esp32-uart {}\n"
ALL_CF = "default ser2net {}\n#include /etc/conserver/consoles/ten64.cf\n"
INCLUDE = "#include /etc/conserver/consoles/gdoc2netcfg.cf\n"


@pytest.fixture
def layout(tmp_path, monkeypatch):
    out = tmp_path / "out"
    etc = tmp_path / "etc"
    generated = out / "etc" / "conserver" / "consoles" / "gdoc2netcfg.cf"
    generated.parent.mkdir(parents=True)
    generated.write_text(NEW)
    consoles = etc / "conserver" / "consoles"
    consoles.mkdir(parents=True)
    (etc / "conserver" / "conserver.cf").write_text(
        "#include /etc/conserver/consoles/all.cf\ndefault * {}\n")
    (consoles / "all.cf").write_text(ALL_CF + INCLUDE)
    monkeypatch.setattr(deploy_conserver, "ETC", etc)
    monkeypatch.setattr(deploy_conserver, "conserver_binary", lambda: "conserver")
    calls: list[list[str]] = []
    monkeypatch.setattr(deploy_conserver, "run", lambda argv, dry: calls.append(argv))
    return out, etc, calls


def _installed(etc: Path) -> Path:
    return etc / "conserver" / "consoles" / "gdoc2netcfg.cf"


def test_installs_checks_syntax_then_reloads(layout):
    out, etc, calls = layout

    status, touched = deploy_conserver.deploy(out, dry=False)

    assert (status, touched) == (0, [_installed(etc)])
    assert _installed(etc).read_text() == NEW
    assert calls == [
        ["conserver", "-S", "-C", str(etc / "conserver" / "conserver.cf")],
        ["systemctl", "reload", "conserver-server"],
    ]


def test_missing_include_installs_nothing_and_prints_the_exact_line(layout, capsys):
    out, etc, calls = layout
    all_cf = etc / "conserver" / "consoles" / "all.cf"
    all_cf.write_text(ALL_CF)

    status, touched = deploy_conserver.deploy(out, dry=False)

    assert (status, touched) == (1, [])
    assert not _installed(etc).exists()
    assert calls == []
    err = capsys.readouterr().err
    assert "\n#include /etc/conserver/consoles/gdoc2netcfg.cf\n" in err
    assert f"to {etc}/conserver/consoles/all.cf, by hand, once" in err
    # The hand-written file is never edited for the operator.
    assert all_cf.read_text() == ALL_CF


def test_failed_syntax_check_puts_the_previous_file_back(layout, monkeypatch, capsys):
    out, etc, calls = layout
    _installed(etc).write_text(OLD)

    def failing_run(argv, dry):
        calls.append(argv)
        if argv[1] == "-S":
            raise subprocess.CalledProcessError(65, argv)

    monkeypatch.setattr(deploy_conserver, "run", failing_run)

    status, touched = deploy_conserver.deploy(out, dry=False)

    assert (status, touched) == (1, [])
    assert _installed(etc).read_text() == OLD
    assert ["systemctl", "reload", "conserver-server"] not in calls
    assert "was NOT reloaded" in capsys.readouterr().err


def test_failed_syntax_check_on_first_install_removes_the_new_file(layout, monkeypatch):
    out, etc, calls = layout

    def failing_run(argv, dry):
        raise subprocess.CalledProcessError(65, argv)

    monkeypatch.setattr(deploy_conserver, "run", failing_run)

    assert deploy_conserver.deploy(out, dry=False) == (1, [])
    assert not _installed(etc).exists()
    assert not list(_installed(etc).parent.glob("*.gdoc2netcfg-new"))


def _reload_fails(calls):
    def run(argv, dry):
        calls.append(argv)
        if argv[0] == "systemctl":
            raise subprocess.CalledProcessError(1, argv)
    return run


def test_failed_reload_puts_the_previous_file_back_and_a_rerun_recovers(
    layout, monkeypatch, capsys,
):
    out, etc, calls = layout
    _installed(etc).write_text(OLD)
    working_run = deploy_conserver.run
    monkeypatch.setattr(deploy_conserver, "run", _reload_fails(calls))

    status, touched = deploy_conserver.deploy(out, dry=False)

    assert (status, touched) == (1, [])
    # Back to the old file: the next run sees a change and does it all again.
    assert _installed(etc).read_text() == OLD
    err = capsys.readouterr().err
    assert "reload of conserver-server failed" in err
    assert "put the previous file back" in err
    assert calls[-1] == ["systemctl", "reload", "conserver-server"]
    # conserver is only ever reloaded, never stopped or restarted.
    assert all(argv[:2] in (["conserver", "-S"], ["systemctl", "reload"])
               for argv in calls)

    calls.clear()
    monkeypatch.setattr(deploy_conserver, "run", working_run)
    assert deploy_conserver.deploy(out, dry=False) == (0, [_installed(etc)])
    assert _installed(etc).read_text() == NEW
    assert calls[-1] == ["systemctl", "reload", "conserver-server"]


def test_failed_reload_on_first_install_removes_the_new_file(layout, monkeypatch):
    out, etc, calls = layout
    monkeypatch.setattr(deploy_conserver, "run", _reload_fails(calls))

    assert deploy_conserver.deploy(out, dry=False) == (1, [])
    assert not _installed(etc).exists()


def test_main_reports_a_failed_reload_and_does_not_commit(layout, monkeypatch, capsys):
    out, etc, calls = layout
    monkeypatch.setattr(deploy_conserver, "run", _reload_fails(calls))

    def no_subprocess(argv, **kwargs):
        raise AssertionError(f"unexpected command {argv}")

    monkeypatch.setattr(deploy_conserver.subprocess, "run", no_subprocess)

    assert deploy_conserver.main(["--out", str(out)]) == 1
    assert "reload of conserver-server failed" in capsys.readouterr().err


def test_unchanged_file_is_not_reinstalled_or_reloaded(layout):
    out, etc, calls = layout
    _installed(etc).write_text(NEW)

    assert deploy_conserver.deploy(out, dry=False) == (0, [])
    assert calls == []


def test_host_without_conserver_is_skipped(layout, capsys):
    out, etc, calls = layout
    for path in sorted((etc / "conserver").rglob("*"), reverse=True):
        path.rmdir() if path.is_dir() else path.unlink()

    assert deploy_conserver.deploy(out, dry=False) == (0, [])
    assert calls == []
    assert "SKIP conserver" in capsys.readouterr().out


def test_dry_run_changes_nothing(layout):
    out, etc, calls = layout

    status, touched = deploy_conserver.deploy(out, dry=True)

    assert (status, touched) == (0, [_installed(etc)])
    assert not _installed(etc).exists()


@pytest.mark.parametrize("content", [None, "", "\n"])
def test_missing_or_empty_generated_file_is_refused(layout, content, capsys):
    out, etc, calls = layout
    generated = out / "etc" / "conserver" / "consoles" / "gdoc2netcfg.cf"
    if content is None:
        generated.unlink()
    else:
        generated.write_text(content)
    _installed(etc).write_text(OLD)

    assert deploy_conserver.deploy(out, dry=False) == (2, [])
    assert _installed(etc).read_text() == OLD
    assert "missing or empty" in capsys.readouterr().err


def test_main_commits_only_the_generated_file(layout, monkeypatch):
    out, etc, calls = layout
    commits: list[list[str]] = []

    def fake_subprocess_run(argv, **kwargs):
        commits.append(argv)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(deploy_conserver.subprocess, "run", fake_subprocess_run)

    rc = deploy_conserver.main(["--out", str(out), "--version-label", "v1-2-gabc"])

    assert rc == 0
    assert len(commits) == 1
    assert commits[0][1].endswith("etckeeper_commit.py")
    assert commits[0][2:] == [
        "--message", "gdoc2netcfg deploy conserver: v1-2-gabc",
        str(_installed(etc)),
    ]


def test_main_failed_commit_is_reported_and_a_rerun_commits(
    layout, monkeypatch, capsys,
):
    out, etc, calls = layout
    commits: list[list[str]] = []
    results = [3, 0]

    def fake_subprocess_run(argv, **kwargs):
        commits.append(argv)
        return subprocess.CompletedProcess(argv, results.pop(0))

    monkeypatch.setattr(deploy_conserver.subprocess, "run", fake_subprocess_run)

    assert deploy_conserver.main(["--out", str(out), "--version-label", "v9"]) == 3
    captured = capsys.readouterr()
    assert "etckeeper commit failed (exit 3)" in captured.err
    assert "Run this target again" in captured.err
    assert "Deployed" not in captured.out
    assert _installed(etc).read_text() == NEW
    reloads = calls.count(["systemctl", "reload", "conserver-server"])
    assert reloads == 1

    # The file is now unchanged, and the rerun still commits it, without
    # installing or reloading again.
    assert deploy_conserver.main(["--out", str(out), "--version-label", "v9"]) == 0
    assert len(commits) == 2
    assert commits[1][2:] == [
        "--message", "gdoc2netcfg deploy conserver: v9", str(_installed(etc))]
    assert calls.count(["systemctl", "reload", "conserver-server"]) == reloads


@pytest.mark.parametrize("case", ["no-conserver", "no-include", "dry-run"])
def test_main_commits_nothing_when_nothing_is_installed(layout, monkeypatch, case):
    out, etc, calls = layout
    argv = ["--out", str(out)]
    expected = 0
    if case == "no-conserver":
        for path in sorted((etc / "conserver").rglob("*"), reverse=True):
            path.rmdir() if path.is_dir() else path.unlink()
    elif case == "no-include":
        (etc / "conserver" / "consoles" / "all.cf").write_text(ALL_CF)
        expected = 1
    else:
        argv.append("--dry-run")

    def no_subprocess(argv, **kwargs):
        raise AssertionError(f"unexpected command {argv}")

    monkeypatch.setattr(deploy_conserver.subprocess, "run", no_subprocess)

    assert deploy_conserver.main(argv) == expected


def test_main_without_permission_changes_nothing_and_exits_two(layout, monkeypatch, capsys):
    out, etc, calls = layout

    def denied(out, dry):
        raise PermissionError(13, "Permission denied", str(etc / "conserver"))

    monkeypatch.setattr(deploy_conserver, "deploy", denied)

    assert deploy_conserver.main(["--out", str(out)]) == 2
    assert "run as root" in capsys.readouterr().err
    assert calls == []


def _syntax_check_fails(argv, dry):
    if argv[1] == "-S":
        raise subprocess.CalledProcessError(65, argv)


def _put_back_denied(dst, previous, mode=0o644):
    raise PermissionError(13, "Permission denied", str(dst))


@pytest.mark.parametrize("failing_run, what", [
    (_syntax_check_fails, "syntax check failed"),
    (_reload_fails([]), "reload of conserver-server failed"),
], ids=["syntax-check", "reload"])
def test_main_says_so_when_the_previous_file_cannot_be_put_back(
    layout, monkeypatch, capsys, failing_run, what,
):
    out, etc, calls = layout
    _installed(etc).write_text(OLD)
    monkeypatch.setattr(deploy_conserver, "run", failing_run)
    monkeypatch.setattr(deploy_conserver, "put_back", _put_back_denied)

    def no_subprocess(argv, **kwargs):
        raise AssertionError(f"unexpected command {argv}")

    monkeypatch.setattr(deploy_conserver.subprocess, "run", no_subprocess)

    assert deploy_conserver.main(["--out", str(out)]) == 1

    err = capsys.readouterr().err
    # The new file IS still installed: never "Nothing was changed".
    assert _installed(etc).read_text() == NEW
    assert "Nothing was changed" not in err
    assert what in err
    assert "could NOT be put back" in err
    assert f"{_installed(etc)} may be left changed" in err


def test_put_back_replaces_the_file_in_one_step_and_keeps_its_mode(layout, monkeypatch):
    out, etc, calls = layout
    dst = _installed(etc)
    dst.write_text(NEW)
    replaced = []
    real_replace = deploy_conserver.os.replace

    def replace(src, target):
        # The whole previous content is in the temporary file beside it
        # before the name changes hands.
        assert Path(src).parent == dst.parent
        assert Path(src).read_text() == OLD
        assert dst.read_text() == NEW
        replaced.append(Path(target))
        real_replace(src, target)

    monkeypatch.setattr(deploy_conserver.os, "replace", replace)

    assert deploy_conserver.put_back(dst, OLD.encode(), 0o600) == (
        "put the previous file back")

    assert replaced == [dst]
    assert dst.read_text() == OLD
    assert dst.stat().st_mode & 0o777 == 0o600
    assert sorted(p.name for p in dst.parent.iterdir()) == ["all.cf", dst.name]


def test_failed_check_puts_the_previous_file_back_with_its_mode(layout, monkeypatch):
    out, etc, calls = layout
    _installed(etc).write_text(OLD)
    _installed(etc).chmod(0o640)
    monkeypatch.setattr(deploy_conserver, "run", _syntax_check_fails)

    assert deploy_conserver.deploy(out, dry=False) == (1, [])

    assert _installed(etc).read_text() == OLD
    assert _installed(etc).stat().st_mode & 0o777 == 0o640


def test_failed_write_leaves_no_temporary_file(layout, monkeypatch):
    out, etc, calls = layout
    dst = _installed(etc)
    dst.write_text(OLD)

    def denied(src, target):
        raise PermissionError(13, "Permission denied", str(target))

    monkeypatch.setattr(deploy_conserver.os, "replace", denied)

    with pytest.raises(PermissionError):
        deploy_conserver.install(out / "etc/conserver/consoles/gdoc2netcfg.cf", dst)

    assert dst.read_text() == OLD
    assert sorted(p.name for p in dst.parent.iterdir()) == ["all.cf", dst.name]


@pytest.mark.parametrize("command", ["conserver", "systemctl"])
def test_command_that_cannot_be_started_undoes_the_install(
    layout, monkeypatch, capsys, command,
):
    out, etc, calls = layout
    _installed(etc).write_text(OLD)

    def not_executable(argv, dry):
        if argv[0] == command:
            raise PermissionError(13, "Permission denied", argv[0])

    monkeypatch.setattr(deploy_conserver, "run", not_executable)

    assert deploy_conserver.main(["--out", str(out)]) == 1

    assert _installed(etc).read_text() == OLD
    err = capsys.readouterr().err
    assert "put the previous file back" in err
    assert "Nothing was changed" not in err
