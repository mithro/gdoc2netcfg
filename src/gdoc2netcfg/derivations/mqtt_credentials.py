"""Pure, deterministic MQTT credential derivation (consumer-agnostic).

Given a per-consumer secret and a host, derives a stable broker
`(username, password)`:  username = f"{prefix}{<id>}",  password =
sha256(secret + <id>) hex, where <id> = node_id(host.hostname). This is a
deterministic KDF (recomputable by Ansible), not a salted password hash.

The same core derives non-MQTT per-device secrets: `derive(secret, host,
label)` hashes `secret + label + <id>`, and a label carries a character
`node_id` can never produce, so a labelled value never equals the MQTT
password of any host, even when one secret is reused for both.
`web_password` (label `web:`) is the Tasmota WebPassword of a console
adapter.
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from gdoc2netcfg.utils.mqtt import node_id

if TYPE_CHECKING:
    from gdoc2netcfg.models.host import Host

# Reject empty / trivially-short secrets; recommend `openssl rand -hex 32`.
_MIN_SECRET_LEN = 32


def credential_key(host: Host) -> str:
    """The canonical per-host key `<id>` — node_id of the unique hostname."""
    return node_id(host.hostname)


def username(prefix: str, host: Host) -> str:
    """`{prefix}{<id>}`, e.g. `s2m-rpi5_iot` / `tas-au_plug_1_iot`."""
    return f"{prefix}{credential_key(host)}"


#: Derivation label of a console adapter's Tasmota WebPassword.
WEB_PASSWORD_LABEL = "web:"


def derive(secret: str, host: Host, label: str = "") -> str:
    """`sha256(secret + label + <id>)` as 64-char lowercase hex.

    A non-empty *label* must contain a character outside `[a-z0-9_]` (the
    alphabet of `node_id`), which is what keeps `label + <id>` from being
    another host's `<id>`.
    """
    if label and all(c.islower() or c.isdigit() or c == "_" for c in label):
        raise ValueError(
            f"derivation label {label!r} could be mistaken for part of a "
            "host id: it needs a character outside [a-z0-9_]"
        )
    return hashlib.sha256(
        (secret + label + credential_key(host)).encode()
    ).hexdigest()


def password(secret: str, host: Host) -> str:
    """`sha256(secret + <id>)` as 64-char lowercase hex."""
    return derive(secret, host)


def web_password(secret: str, host: Host) -> str:
    """A console adapter's Tasmota WebPassword: `sha256(secret + "web:" + <id>)`."""
    return derive(secret, host, WEB_PASSWORD_LABEL)


def check_collisions(hosts: list[Host]) -> None:
    """Fail loud if two distinct hosts map to the same `<id>` (node_id is
    not injective)."""
    seen: dict[str, str] = {}
    for host in hosts:
        key = credential_key(host)
        if key in seen and seen[key] != host.hostname:
            raise ValueError(
                f"node_id credentials collide: '{seen[key]}' and '{host.hostname}' "
                f"both map to '{key}'"
            )
        seen[key] = host.hostname


def require_strong_secret(secret: str, name: str = "mqtt_secret") -> None:
    """Fail loud on an empty / trivially-short secret (the scheme's security
    rests entirely on the secret's entropy). *name* is the toml key, for the
    message only."""
    if len(secret) < _MIN_SECRET_LEN:
        raise ValueError(
            f"{name} must be high-entropy (>= {_MIN_SECRET_LEN} chars; "
            "recommend `openssl rand -hex 32`)"
        )
