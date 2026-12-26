"""`gdoc2netcfg generate conserver` end to end, at both sites.

One cached sheet set (network + iot + Sites), two site tomls. The sheet
rows cover every Site value an adapter row can carry: ``roam`` with the
``10.X.`` placeholder, ``welland`` and ``monarto``.
"""

import textwrap

import pytest

from gdoc2netcfg.cli.main import main
from tests import console_adapters_fixture as fx

SITES_CSV = """\
Domain,Shortname,Public IPv4,Private IPv4,IPv6,Provider,City,Country,Address,GPS
welland.mithis.com,welland,,10.1.X.X,,,,,,
monarto.mithis.com,monarto,,10.2.X.X,,,,,,
,roam,,,,,,,,
"""


def _site_config(tmp_path, site_name, iot_csv=fx.IOT_CSV):
    cache_dir = tmp_path / site_name / ".cache"
    cache_dir.mkdir(parents=True)
    (cache_dir / "network.csv").write_text(fx.NETWORK_CSV)
    (cache_dir / "iot.csv").write_text(iot_csv)
    (cache_dir / "sites.csv").write_text(SITES_CSV)
    config = tmp_path / site_name / "gdoc2netcfg.toml"
    # No [generators.conserver] section and not in 'enabled': exactly what
    # the live site tomls look like before anyone edits them.
    config.write_text(textwrap.dedent(f"""\
        [site]
        name = "{site_name}"
        domain = "{site_name}.mithis.com"
        site_octet = {fx.SITE_OCTETS[site_name]}

        [sheets]
        network = "https://example.com/not-used"
        iot = "https://example.com/not-used"
        sites = "https://example.com/not-used"

        [cache]
        directory = "{cache_dir}"

        [generators]
        enabled = []
    """))
    return config


@pytest.mark.parametrize("site_name, expected", [
    ("welland", {"desktop": "10.1.90.42", "rpi5-8gb-portable": "10.1.90.41"}),
    ("monarto", {"rack-pi": "10.2.90.43", "rpi5-8gb-portable": "10.2.90.41"}),
])
def test_generate_writes_this_sites_consoles_into_the_etc_mirror(
    tmp_path, site_name, expected,
):
    config = _site_config(tmp_path, site_name)
    out = tmp_path / site_name / "out"

    rc = main(["-c", str(config), "generate", "conserver", "--output-dir", str(out)])

    assert rc == 0
    generated = out / "etc" / "conserver" / "consoles" / "gdoc2netcfg.cf"
    assert [p for p in out.rglob("*") if p.is_file()] == [generated]
    lines = generated.read_text().splitlines()
    consoles = {
        line.split()[1]: lines[i + 2].strip().removeprefix("host ").rstrip(";")
        for i, line in enumerate(lines) if line.startswith("console ")
    }
    assert consoles == expected


def test_generate_refuses_a_bad_console_of_cell(tmp_path, capsys):
    iot = fx.IOT_HEADER + (
        "lost-console,02:00:00:00:5a:60,10.X.90.60,,roam,no-such-box\n")
    config = _site_config(tmp_path, "welland", iot)
    out = tmp_path / "welland" / "out"

    rc = main(["-c", str(config), "generate", "conserver", "--output-dir", str(out)])

    assert rc == 1
    assert "'no-such-box' is no host at this site" in capsys.readouterr().err
    assert not out.exists()


def test_validate_accepts_the_sheet_at_both_sites(tmp_path, capsys):
    for site_name in ("welland", "monarto"):
        config = _site_config(tmp_path, site_name)
        assert main(["-c", str(config), "validate"]) == 0
