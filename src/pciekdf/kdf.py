"""PCIe IDE key derivation: key sets, per-key ladder and IV construction."""

from __future__ import annotations

import hashlib

__all__ = (
    "DIRECTIONS",
    "LABELS",
    "POLICIES",
    "STAGES",
    "derive",
    "initial_value",
    "parse_key_set",
    "profile",
    "rotate",
    "run_arm",
    "segment_keys",
)

ERROR = "invalid ide key set"
STAGES = ("key_set", "root", "substream", "iv", "arm")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
DIRECTIONS = ("rx", "tx")
LABELS = ("control", "data")
HEX = frozenset("0123456789abcdef")
MAX_KEYS = 4
MAX_EPOCH = 0xFFFF
MAX_COUNTER = 0xFFFFFFFF
ENTRY_FIELDS = frozenset({"epoch", "keys"})
KEY_FIELDS = frozenset({"id", "material"})
REQUEST_FIELDS = frozenset({"entry", "root", "salt", "counter", "iv"})


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _count(value, limit):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= limit:
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the key set budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "directions": list(DIRECTIONS),
        "labels": list(LABELS),
        "max_keys": MAX_KEYS,
        "max_epoch": MAX_EPOCH,
    }


def parse_key_set(entry):
    """Fold one IDE key set entry keeping identifiers contiguous."""
    if not isinstance(entry, dict) or set(entry) != ENTRY_FIELDS:
        raise ValueError(ERROR)
    epoch = _hex(entry["epoch"], 4)
    if not isinstance(entry["keys"], (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(entry["keys"]) <= MAX_KEYS:
        raise ValueError(ERROR)
    materials = []
    for position, item in enumerate(entry["keys"]):
        if not isinstance(item, dict) or set(item) != KEY_FIELDS:
            raise ValueError(ERROR)
        ident = _count(item["id"], MAX_KEYS - 1)
        # The identifier must equal the item's position, so the ids are
        # exactly 0, 1, ..., n-1 with no gaps or reordering.
        if ident != position:
            raise ValueError(ERROR)
        materials.append(_hex(item["material"], 64))
    return {"epoch": epoch, "materials": materials}


def derive(root, salt, label, epoch, key_id):
    """Derive one key for a key set slot, binding every discriminator."""
    root_key = _hex(root, 64)
    salt_key = _hex(salt, 32)
    epoch_text = _hex(epoch, 4)
    ident = _count(key_id, MAX_KEYS - 1)
    if label not in LABELS:
        raise ValueError(ERROR)
    slot = "%02x" % ident
    material = "|".join(
        ("pcie-ide", label, epoch_text, slot, root_key, salt_key)
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def segment_keys(entry, root, salt):
    """Expand a key set into its per-slot keys addressed by two-digit hex."""
    folded = parse_key_set(entry)
    keys = {}
    for ident, _material in enumerate(folded["materials"]):
        slot = "%02x" % ident
        keys[slot] = derive(root, salt, "data", folded["epoch"], ident)
    return {"keys": keys, "count": len(keys)}


def initial_value(key_id, direction, counter):
    """Build the packet IV for one direction, slot and counter."""
    ident = _count(key_id, MAX_KEYS - 1)
    if direction not in DIRECTIONS:
        raise ValueError(ERROR)
    tick = _count(counter, MAX_COUNTER)
    material = "|".join(
        ("iv", direction, "%02x" % ident, "%08x" % tick)
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:16]


def rotate(entry, next_epoch):
    """Advance one key set to a strictly newer epoch."""
    folded = parse_key_set(entry)
    epoch = _hex(next_epoch, 4)
    if _count(int(epoch, 16), MAX_EPOCH) <= _count(int(folded["epoch"], 16), MAX_EPOCH):
        raise ValueError(ERROR)
    return {"epoch": epoch, "keys": list(entry["keys"])}


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "epoch": "0000",
        "keys": {},
        "iv": "",
        "armed": False,
    }


def run_arm(request, policy=DEFAULT_POLICY):
    """Walk key_set, root, substream, iv and arm."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)
    try:
        entry = parse_key_set(request["entry"])
    except (ValueError, TypeError):
        return _reject("key_set", "key_set_invalid")
    try:
        root = _hex(request["root"], 64)
        salt = _hex(request["salt"], 32)
        # Strict loading provisions exactly two slots; relaxed keeps the
        # key-set budget of one to four.
        if policy == "strict" and len(entry["materials"]) != 2:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("root", "root_invalid")
    try:
        derived = segment_keys(request["entry"], root, salt)
    except (ValueError, TypeError):
        return _reject("substream", "substream_invalid")
    try:
        expected = initial_value(len(entry["materials"]) - 1, "tx", request["counter"])
        if _hex(request["iv"], 16) != expected:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("iv", "iv_mismatch")
    return {
        "state": "armed",
        "stage": "arm",
        "reason": "",
        "stages": list(STAGES),
        "epoch": entry["epoch"],
        "keys": derived["keys"],
        "iv": expected,
        "armed": True,
    }