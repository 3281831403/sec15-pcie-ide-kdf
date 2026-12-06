"""Public smoke tests for the PCIe IDE key derivation exercise."""

from __future__ import annotations

import hashlib

import pytest

from pciekdf import (
    STAGES,
    derive,
    initial_value,
    parse_key_set,
    profile,
    run_arm,
    segment_keys,
)

ROOT = hashlib.sha256(b"ide-root").hexdigest()
SALT = hashlib.sha256(b"ide-salt").hexdigest()[:32]
M1 = hashlib.sha256(b"ide-key-1").hexdigest()
M2 = hashlib.sha256(b"ide-key-2").hexdigest()
M3 = hashlib.sha256(b"ide-key-3").hexdigest()


def entry(epoch="0001", materials=(M1, M2)):
    return {
        "epoch": epoch,
        "keys": [{"id": index, "material": item} for index, item in enumerate(materials)],
    }


def expected_derive(label, epoch, ident):
    material = "|".join(
        ("pcie-ide", label, epoch, "%02x" % ident, ROOT, SALT)
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def expected_iv(direction, ident, counter):
    material = "|".join(("iv", direction, "%02x" % ident, "%08x" % counter))
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:16]


def test_profile_and_key_set_contiguity():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["directions"] == ["rx", "tx"]
    assert prof["max_keys"] == 4
    folded = parse_key_set(entry())
    assert folded["epoch"] == "0001" and len(folded["materials"]) == 2
    with pytest.raises(ValueError):
        parse_key_set({"epoch": "0001", "keys": [{"id": 0, "material": M1}, {"id": 2, "material": M2}]})
    with pytest.raises(ValueError):
        parse_key_set(entry(epoch="1"))


def test_derived_keys_bind_every_field():
    assert derive(ROOT, SALT, "data", "0001", 0) == expected_derive("data", "0001", 0)
    assert derive(ROOT, SALT, "data", "0001", 1) == expected_derive("data", "0001", 1)
    assert derive(ROOT, SALT, "control", "0001", 0) != derive(ROOT, SALT, "data", "0001", 0)
    assert derive(ROOT, SALT, "data", "0002", 0) != derive(ROOT, SALT, "data", "0001", 0)
    with pytest.raises(ValueError):
        derive(ROOT, SALT, "other", "0001", 0)


def test_segment_keys_are_addressed_by_slot():
    expanded = segment_keys(entry(materials=(M1, M2)), ROOT, SALT)
    assert expanded["count"] == 2
    assert expanded["keys"] == {
        "00": expected_derive("data", "0001", 0),
        "01": expected_derive("data", "0001", 1),
    }


def test_initial_values_split_directions():
    assert initial_value(0, "rx", 5) == expected_iv("rx", 0, 5)
    assert initial_value(0, "tx", 5) == expected_iv("tx", 0, 5)
    assert initial_value(0, "rx", 5) != initial_value(0, "tx", 5)
    assert initial_value(3, "tx", 0xFFFFFFFF) == expected_iv("tx", 3, 0xFFFFFFFF)
    with pytest.raises(ValueError):
        initial_value(0, "both", 5)


def test_arm_the_link():
    request = {
        "entry": entry(),
        "root": ROOT,
        "salt": SALT,
        "counter": 5,
        "iv": expected_iv("tx", 1, 5),
    }
    out = run_arm(request)
    assert out["state"] == "armed" and out["armed"] is True
    assert out["stages"] == list(STAGES) and out["epoch"] == "0001"
    assert out["keys"]["01"] == expected_derive("data", "0001", 1)