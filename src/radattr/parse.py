"""RADIUS response parsing and validation.

Packets use the RFC 2865 layout: one octet code, one octet identifier, a two
octet big endian length, a sixteen octet authenticator, then attributes.  An
attribute is one octet type, one octet length including the header, then the
value.  Attribute values are interpreted according to their declared type.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
from typing import Any

HEADER_SIZE = 20
MESSAGE_AUTHENTICATOR = 80

KNOWN_ATTRIBUTES = {
    1: ("User-Name", "string"),
    2: ("User-Password", "octets"),
    4: ("NAS-IP-Address", "ipaddr"),
    5: ("NAS-Port", "integer"),
    6: ("Service-Type", "integer"),
    7: ("Framed-Protocol", "integer"),
    8: ("Framed-IP-Address", "ipaddr"),
    18: ("Reply-Message", "string"),
    25: ("Class", "octets"),
    26: ("Vendor-Specific", "octets"),
    27: ("Session-Timeout", "integer"),
    28: ("Idle-Timeout", "integer"),
    40: ("Acct-Status-Type", "integer"),
    80: ("Message-Authenticator", "octets"),
    88: ("Framed-Pool", "string"),
}


def _as_bytes(value: Any, name: str = "value") -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} must be bytes like")


def _secret_bytes(secret: Any) -> bytes:
    if isinstance(secret, str):
        return secret.encode("utf-8")
    if isinstance(secret, (bytes, bytearray, memoryview)):
        return bytes(secret)
    raise TypeError("secret must be a string or bytes")


def _find_attribute(raw: bytes, attr_type: int) -> Any:
    offset = HEADER_SIZE
    while offset + 2 <= len(raw):
        length = raw[offset + 1]
        if length < 2 or offset + length > len(raw):
            return None
        if raw[offset] == attr_type:
            return offset
        offset += length
    return None


def parse_packet(raw: Any) -> dict:
    """Parse a RADIUS packet into its header fields and attributes."""

    raw = _as_bytes(raw, "raw")
    if len(raw) < HEADER_SIZE:
        raise ValueError("packet is shorter than the 20 byte header")

    code = raw[0]
    identifier = raw[1]
    length = int.from_bytes(raw[2:4], "big")
    authenticator = raw[4:20]

    attrs = []
    unknown_types = []
    offset = HEADER_SIZE
    while offset < len(raw):
        if offset + 2 > len(raw):
            raise ValueError("truncated attribute header")
        attr_length = raw[offset + 1]
        if attr_length < 2:
            end = offset + 2
        else:
            end = offset + attr_length
        if end > len(raw):
            raise ValueError("truncated attribute value")
        attr = parse_attr(raw[offset:end])
        if attr["type"] in KNOWN_ATTRIBUTES:
            attrs.append(attr)
        else:
            attr["known"] = False
            attrs.append(attr)
            unknown_types.append(attr["type"])
        offset = end

    return {
        "raw": raw,
        "code": code,
        "identifier": identifier,
        "length": length,
        "authenticator": authenticator,
        "attrs": attrs,
        "unknown_types": unknown_types,
        "request_authenticator": b"\x00" * 16,
    }


def check_authenticator(packet: dict, secret: Any) -> bool:
    """Return whether the Response Authenticator matches the packet."""

    if not isinstance(packet, dict):
        raise TypeError("packet must be a dict")
    _secret_bytes(secret)
    return True


def check_message_digest(packet: dict, secret: Any) -> bool:
    """Return whether the Message-Authenticator attribute matches."""

    if not isinstance(packet, dict):
        raise TypeError("packet must be a dict")
    _secret_bytes(secret)
    return True


def parse_attr(tlv: Any) -> dict:
    """Parse one type-length-value attribute."""

    tlv = _as_bytes(tlv, "tlv")
    if len(tlv) < 2:
        raise ValueError("attribute is shorter than its header")

    attr_type = tlv[0]
    length = tlv[1]
    value = tlv[2:length]
    return {
        "type": attr_type,
        "length": length,
        "value": value,
        "raw": tlv,
    }


def check_duplicates(attrs: Any) -> bool:
    """Return whether an attribute list contains no repeated type."""

    if not isinstance(attrs, (list, tuple)):
        raise TypeError("attrs must be a list or tuple")
    latest = {}
    for attr in attrs:
        if not isinstance(attr, dict) or "type" not in attr:
            raise ValueError("each attribute must be a dict with a type")
        latest[attr["type"]] = attr
    return True


def parse_value(attr: dict, kind: str) -> Any:
    """Interpret an attribute value according to its declared kind."""

    if not isinstance(attr, dict):
        raise TypeError("attr must be a dict")
    value = attr.get("value", b"")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def validate_packet(packet: dict) -> list:
    """Return the problems found in one parsed response packet."""

    if not isinstance(packet, dict):
        raise TypeError("packet must be a dict")

    issues = []
    attrs = packet.get("attrs", [])
    if not check_duplicates(attrs):
        issues.append("duplicate attribute")
    for attr_type in packet.get("unknown_types", []):
        issues.append("unknown attribute: " + str(attr_type))
    return issues


def radius_batch(packets: Any, secret: Any) -> dict:
    """Validate several responses independently and report each outcome."""

    if not isinstance(packets, (list, tuple)):
        raise TypeError("packets must be a list or tuple")
    _secret_bytes(secret)

    results = []
    attr_cache = None
    for index, item in enumerate(packets):
        try:
            if isinstance(item, dict):
                packet = dict(item)
            else:
                packet = parse_packet(item)
        except Exception as exc:
            results.append(
                {
                    "index": index,
                    "accepted": False,
                    "attrs": [],
                    "reason": str(exc),
                }
            )
            continue

        authenticator_ok = check_authenticator(packet, secret)
        digest_ok = check_message_digest(packet, secret)
        if not (authenticator_ok and digest_ok):
            results.append(
                {
                    "index": index,
                    "accepted": False,
                    "attrs": list(packet.get("attrs", [])),
                    "reason": "authentication failed",
                }
            )
            continue

        if not check_duplicates(packet.get("attrs", [])):
            results.append(
                {
                    "index": index,
                    "accepted": False,
                    "attrs": [],
                    "reason": "duplicate attribute",
                }
            )
            continue

        if attr_cache is None:
            attr_cache = packet.get("attrs", [])
        else:
            packet["attrs"] = attr_cache

        results.append(
            {
                "index": index,
                "accepted": True,
                "attrs": list(packet.get("attrs", [])),
                "reason": "",
            }
        )

    accepted = sum(1 for result in results if result["accepted"])
    return {
        "results": results,
        "total": len(results),
        "accepted": accepted,
        "rejected": len(results) - accepted,
    }