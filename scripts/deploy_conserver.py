#!/usr/bin/env python3
"""Deploy the generated conserver console file (ESP32 console adapters).

OUT (default ./out) mirrors /etc under out/etc. Installs exactly one file,

  etc/conserver/consoles/gdoc2netcfg.cf

and reloads conserver-server. Everything else under /etc/conserver is
hand-written and is only ever read here:

  * A host with no /etc/conserver/consoles/ has no conserver to configure:
    nothing is done (exit 0), so `make deploy` stays safe at such a site.
  * conserver must already reach the file through an `#include` line. If it
    does not, nothing is installed and the exact line to add by hand is
    printed (exit 1). This script never edits the hand-written files.
  * The new file is checked with conserver's own syntax check (`conserver
    -S`) against the whole live config BEFORE the reload. If the check
    fails the previous file is put back (or the new one removed), so a
    later restart of conserver cannot trip over it.
  * conserver is only ever reloaded (`systemctl reload`), never stopped or
    restarted: attached consoles stay attached. If the reload fails, the
    previous file is put back in the same way and the exit status is 1.
    Because the file then differs from the generated one again, the next
    run installs, checks and reloads from the start: no state is kept
    anywhere to remember a reload that is still owed.

Ends with a path-scoped etckeeper commit (scripts/etckeeper_commit.py) of
that one file. It is also made when the file was already up to date (a
no-op if nothing is uncommitted), so a commit that failed last time is
made by running the target again. A failed commit is reported and is the
exit status. Run as root (sudo make deploy-conserver). --dry-run previews.
"""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

from gdoc2netcfg import deploy_map

ETC = deploy_map.ETC

#: The hand-written file that lists the per-console files; named in the
#: instruction printed when the include is missing.
INCLUDE_FROM = "consoles/all.cf"

SERVICE = "conserver-server"


def run(argv: list[str], dry: bool) -> None:
    print(f"  + {' '.join(argv)}")
    if not dry:
        subprocess.run(argv, check=True)


def conserver_binary() -> str:
    """conserver's path; root's PATH under sudo has /usr/sbin, a user's may not."""
    found = shutil.which("conserver") or shutil.which(
        "conserver", path="/usr/sbin:/usr/local/sbin:/sbin")
    if found is None:
        raise FileNotFoundError(
            "conserver binary not found — cannot syntax-check the new file")
    return found


def syntax_check(dry: bool) -> None:
    """conserver -S over the whole live config; raises CalledProcessError."""
    run([conserver_binary(), "-S", "-C", str(ETC / deploy_map.CONSERVER_MAIN)], dry)


def install(src: Path, dst: Path) -> None:
    tmp = dst.with_name(dst.name + ".gdoc2netcfg-new")
    tmp.write_bytes(src.read_bytes())
    tmp.chmod(0o644)
    tmp.rename(dst)


def put_back(dst: Path, previous: bytes | None) -> str:
    """Undo an install; returns what was done, for the message."""
    if previous is None:
        dst.unlink()
        return "removed the new file"
    dst.write_bytes(previous)
    return "put the previous file back"


def deploy(out: Path, dry: bool) -> tuple[int, list[Path]]:
    """Returns (exit status, paths changed under /etc)."""
    src, dst = deploy_map.conserver_pair(out, ETC)
    if not src.is_file() or not src.read_bytes().strip():
        print(f"deploy_conserver: {src} missing or empty — run "
              "`gdoc2netcfg generate conserver` first", file=sys.stderr)
        return 2, []

    if not deploy_map.conserver_deployed(ETC):
        print(f"  SKIP conserver: no {dst.parent}/ on this host")
        return 0, []

    if not deploy_map.conserver_included(ETC):
        target = deploy_map.conserver_include_target()
        print(
            f"deploy_conserver: conserver's config does not include {target}.\n"
            "Nothing was installed. Add this line (it must start in column 0)\n"
            f"to {ETC / 'conserver' / INCLUDE_FROM}, by hand, once:\n"
            "\n"
            f"#include {target}\n"
            "\n"
            "then run this target again.",
            file=sys.stderr,
        )
        return 1, []

    if not deploy_map.changed(src, dst):
        print(f"  unchanged {dst}")
        return 0, []

    print(f"  install {dst}")
    if dry:
        syntax_check(dry)
        run(["systemctl", "reload", SERVICE], dry)
        return 0, [dst]

    previous = dst.read_bytes() if dst.exists() else None
    install(src, dst)
    try:
        syntax_check(dry)
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        restored = put_back(dst, previous)
        print(f"deploy_conserver: syntax check failed ({exc}); {restored}. "
              f"{SERVICE} was NOT reloaded.", file=sys.stderr)
        return 1, []
    try:
        run(["systemctl", "reload", SERVICE], dry)
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        # Leaving the new file in place would make the next run see
        # "unchanged" and never reload. With the old file back, the next
        # run does the whole install again.
        restored = put_back(dst, previous)
        print(
            f"deploy_conserver: reload of {SERVICE} failed ({exc}); "
            f"{restored}, so running this target again retries the whole "
            f"deploy. {SERVICE} was not stopped: check it with "
            f"`systemctl status {SERVICE}`.",
            file=sys.stderr,
        )
        return 1, []
    return 0, [dst]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="out", help="generator output dir")
    ap.add_argument("--version-label", default="unknown",
                    help="gdoc2netcfg version for the etckeeper message")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    print("== conserver consoles ==")
    try:
        status, touched = deploy(Path(args.out), args.dry_run)
    except PermissionError as exc:
        print(f"deploy_conserver: cannot read {exc.filename} "
              f"({exc.strerror}) — run as root. Nothing was changed.",
              file=sys.stderr)
        return 2
    if status != 0:
        return status
    if args.dry_run:
        if touched:
            print(f"Deployed {touched[0]}. Attach with: console <name>")
        return 0

    # Commit also when the file was already up to date: if the commit
    # failed last time, this run sees "unchanged", and the commit is still
    # owed. etckeeper_commit.py does nothing when nothing is uncommitted.
    installed = deploy_map.conserver_pair(Path(args.out), ETC)[1]
    if not touched and not installed.is_file():
        return 0  # a host without conserver: nothing is installed here
    r = subprocess.run(
        [sys.executable, str(Path(__file__).parent / "etckeeper_commit.py"),
         "--message",
         f"gdoc2netcfg deploy conserver: {args.version_label}",
         str(installed)])
    if r.returncode != 0:
        print(
            f"deploy_conserver: {installed} is installed and in use, but "
            f"the etckeeper commit failed (exit {r.returncode}). Run this "
            "target again to commit it.",
            file=sys.stderr,
        )
        return r.returncode
    if touched:
        print(f"Deployed {touched[0]}. Attach with: console <name>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
