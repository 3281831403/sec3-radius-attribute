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

ZERO_AUTHENTICATOR = b"\x00" * 16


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


def _zero_message_authenticator(body: bytearray) -> bool:
    """Set every Message-Authenticator value in *body* to zero, in place."""

    offset = 0
    while offset < len(body):
        if offset + 2 > len(body):
            return False
        length = body[offset + 1]
        if length < 2 or offset + length > len(body):
            return False
        if body[offset] == MESSAGE_AUTHENTICATOR:
            if length != 18:
                return False
            body[offset + 2 : offset + 18] = b"\x00" * 16
        offset += length
    return True


def _body_segments(raw: bytes, declared: int) -> list | None:
    """Split the attribute region of *raw* into validated TLVs."""

    segments = []
    offset = HEADER_SIZE
    while offset < declared:
        if offset + 2 > declared:
            return None
        length = raw[offset + 1]
        if length < 2 or offset + length > declared:
            return None
        segments.append((raw[offset], length, raw[offset + 2 : offset + length]))
        offset += length
    return segments


def _attrs_match_raw(segments: list, attrs: Any) -> bool:
    """Return whether exposed attributes match the authenticated raw TLVs."""

    if not isinstance(attrs, (list, tuple)):
        return False
    known = [segment for segment in segments if segment[0] in KNOWN_ATTRIBUTES]
    if len(known) != len(attrs):
        return False
    for segment, attr in zip(known, attrs):
        if not isinstance(attr, dict):
            return False
        if attr.get("type") != segment[0] or attr.get("length") != segment[1]:
            return False
        value = attr.get("value")
        if not isinstance(value, (bytes, bytearray, memoryview)):
            return False
        if bytes(value) != segment[2]:
            return False
    return True


def _response_material(packet: dict, zero_digest: bool) -> tuple[bytes, bytes, bytes] | None:
    """Return (header, response authenticator, attribute body) for a packet.

    The header is the four octet RADIUS header, the authenticator is the
    sixteen octet field from the received packet, and the body is exactly the
    attributes covered by the declared packet length.  When *zero_digest* is
    set, Message-Authenticator values are zeroed as required for the HMAC
    calculation.
    """

    raw = packet.get("raw")
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw = bytes(raw)
        if len(raw) < HEADER_SIZE:
            return None
        declared = int.from_bytes(raw[2:4], "big")
        # The declared length must describe the packet exactly; octets past
        # it are not covered by the authenticator and are never trusted.
        if declared != len(raw):
            return None
        body = bytearray(raw[HEADER_SIZE:declared])
        segments = _body_segments(raw, declared)
        if segments is None:
            return None
        if "attrs" in packet and not _attrs_match_raw(segments, packet["attrs"]):
            return None
        if zero_digest and not _zero_message_authenticator(body):
            return None
        return raw[:4], raw[4:20], bytes(body)

    # No raw packet available: rebuild the covered bytes from the parsed
    # fields.  Unknown attributes have already been dropped, so a digest over
    # them cannot be reproduced; such packets will simply fail verification.
    try:
        code = int(packet.get("code", 0)) & 0xFF
        identifier = int(packet.get("identifier", 0)) & 0xFF
    except (TypeError, ValueError):
        return None

    body = bytearray()
    segments = []
    for attr in packet.get("attrs", []):
        if not isinstance(attr, dict):
            return None
        raw_attr = attr.get("raw")
        if not isinstance(raw_attr, (bytes, bytearray, memoryview)):
            # Rebuild the TLV from the parsed fields.
            attr_type = attr.get("type")
            length = attr.get("length")
            value = attr.get("value", b"")
            if not isinstance(attr_type, int) or not isinstance(length, int):
                return None
            try:
                value = _as_bytes(value, "attribute value")
            except TypeError:
                return None
            if length != len(value) + 2:
                return None
            raw_attr = bytes([attr_type & 0xFF, length]) + value
        raw_attr = _as_bytes(raw_attr, "attribute raw")
        if len(raw_attr) < 2 or raw_attr[1] != len(raw_attr):
            return None
        segments.append((raw_attr[0], raw_attr[1], raw_attr[2:]))
        body.extend(raw_attr)
    if not _attrs_match_raw(segments, packet.get("attrs", [])):
        return None

    declared = packet.get("length")
    if declared is None:
        declared = HEADER_SIZE + len(body)
    try:
        declared = int(declared)
    except (TypeError, ValueError):
        return None
    if declared != HEADER_SIZE + len(body):
        return None
    if zero_digest and not _zero_message_authenticator(body):
        return None

    header = bytes([code, identifier]) + declared.to_bytes(2, "big")
    authenticator = packet.get("authenticator", ZERO_AUTHENTICATOR)
    try:
        authenticator = _as_bytes(authenticator, "authenticator")
    except TypeError:
        return None
    if len(authenticator) != 16:
        return None
    return header, authenticator, bytes(body)


def parse_packet(raw: Any, request_authenticator: Any = ZERO_AUTHENTICATOR) -> dict:
    """Parse a RADIUS packet into its header fields and attributes."""

    raw = _as_bytes(raw, "raw")
    if len(raw) < HEADER_SIZE:
        raise ValueError("packet is shorter than the 20 byte header")

    code = raw[0]
    identifier = raw[1]
    length = int.from_bytes(raw[2:4], "big")
    authenticator = raw[4:20]

    if length < HEADER_SIZE:
        raise ValueError("packet length is shorter than the 20 byte header")
    if length != len(raw):
        raise ValueError("packet length does not match the packet size")

    attrs = []
    unknown_types = []
    offset = HEADER_SIZE
    while offset < length:
        if offset + 2 > length:
            raise ValueError("truncated attribute header")
        attr_length = raw[offset + 1]
        if attr_length < 2:
            raise ValueError("attribute length is shorter than its header")
        end = offset + attr_length
        if end > length:
            raise ValueError("truncated attribute value")
        attr = parse_attr(raw[offset:end])
        if attr["type"] in KNOWN_ATTRIBUTES:
            attrs.append(attr)
        else:
            # Unknown attributes are ignored and never passed through.
            unknown_types.append(attr["type"])
        offset = end

    request_auth = _as_bytes(request_authenticator, "request_authenticator")
    if len(request_auth) != 16:
        raise ValueError("request authenticator must be 16 octets")

    return {
        "raw": raw,
        "code": code,
        "identifier": identifier,
        "length": length,
        "authenticator": authenticator,
        "attrs": attrs,
        "unknown_types": unknown_types,
        "request_authenticator": request_auth,
    }


def check_authenticator(packet: dict, secret: Any) -> bool:
    """Return whether the Response Authenticator matches the packet.

    The expected value is MD5(header + request authenticator + attributes +
    secret), as defined by RFC 2865 for a response.
    """

    if not isinstance(packet, dict):
        raise TypeError("packet must be a dict")
    secret_bytes = _secret_bytes(secret)

    material = _response_material(packet, zero_digest=False)
    if material is None:
        return False
    header, authenticator, body = material

    request_auth = packet.get("request_authenticator", ZERO_AUTHENTICATOR)
    try:
        request_auth = _as_bytes(request_auth, "request_authenticator")
    except TypeError:
        return False
    if len(request_auth) != 16:
        return False

    expected = hashlib.md5(header + request_auth + body + secret_bytes).digest()
    return hmac.compare_digest(authenticator, expected)


def check_message_digest(packet: dict, secret: Any) -> bool:
    """Return whether the Message-Authenticator attribute matches.

    The HMAC-MD5 is computed over the packet with the Message-Authenticator
    value zeroed, keyed with the shared secret.  A response without a valid
    Message-Authenticator attribute is treated as unauthenticated.
    """

    if not isinstance(packet, dict):
        raise TypeError("packet must be a dict")
    secret_bytes = _secret_bytes(secret)

    material = _response_material(packet, zero_digest=True)
    if material is None:
        return False
    header, _authenticator, body = material

    request_auth = packet.get("request_authenticator", ZERO_AUTHENTICATOR)
    try:
        request_auth = _as_bytes(request_auth, "request_authenticator")
    except TypeError:
        return False
    if len(request_auth) != 16:
        return False

    expected = hmac.new(
        secret_bytes, header + request_auth + body, hashlib.md5
    ).digest()

    values = []
    for attr in packet.get("attrs", []):
        if isinstance(attr, dict) and attr.get("type") == MESSAGE_AUTHENTICATOR:
            value = attr.get("value", b"")
            if not isinstance(value, (bytes, bytearray, memoryview)):
                return False
            values.append(bytes(value))
    if not values:
        return False
    if any(len(value) != 16 for value in values):
        return False
    return all(hmac.compare_digest(value, expected) for value in values)


def parse_attr(tlv: Any) -> dict:
    """Parse one type-length-value attribute."""

    tlv = _as_bytes(tlv, "tlv")
    if len(tlv) < 2:
        raise ValueError("attribute is shorter than its header")

    attr_type = tlv[0]
    length = tlv[1]
    if length < 2:
        raise ValueError("attribute length is shorter than its header")
    if length != len(tlv):
        raise ValueError("attribute length does not match the attribute size")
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
    seen = set()
    for attr in attrs:
        if not isinstance(attr, dict) or "type" not in attr:
            raise ValueError("each attribute must be a dict with a type")
        attr_type = attr["type"]
        if attr_type in seen:
            return False
        seen.add(attr_type)
    return True


def parse_value(attr: dict, kind: str) -> Any:
    """Interpret an attribute value according to its declared kind."""

    if not isinstance(attr, dict):
        raise TypeError("attr must be a dict")
    value = attr.get("value", b"")
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError("attribute value must be bytes like")
    value = bytes(value)
    kind = (kind or "").lower()

    if kind == "string":
        return value.decode("utf-8", errors="replace")
    if kind == "integer":
        if not 1 <= len(value) <= 4:
            raise ValueError("integer attribute value must be 1 to 4 octets")
        return int.from_bytes(value, "big", signed=False)
    if kind in ("ipaddr", "ipv4addr"):
        if len(value) != 4:
            raise ValueError("IPv4 address attribute value must be 4 octets")
        return str(ipaddress.IPv4Address(value))
    # "octets" and any kind we do not understand stay opaque.
    return value


def validate_packet(packet: dict) -> list:
    """Return the problems found in one parsed response packet."""

    if not isinstance(packet, dict):
        raise TypeError("packet must be a dict")

    issues = []
    attrs = packet.get("attrs", [])
    if not isinstance(attrs, (list, tuple)):
        return ["invalid attribute list"]

    declared = packet.get("length")
    raw = packet.get("raw")
    if raw is not None:
        try:
            raw_bytes = _as_bytes(raw, "raw")
            raw_size = len(raw_bytes)
        except TypeError:
            return ["invalid raw packet"]
        if declared is not None:
            try:
                declared_size = int(declared)
            except (TypeError, ValueError):
                return ["invalid packet length"]
            if declared_size != raw_size:
                issues.append("packet length does not match the packet size")

    for attr in attrs:
        if not isinstance(attr, dict) or "type" not in attr:
            issues.append("invalid attribute")
            continue
        length = attr.get("length")
        value = attr.get("value")
        raw_attr = attr.get("raw")
        if not isinstance(length, int) or length < 2:
            issues.append("attribute length is shorter than its header")
            continue
        if isinstance(value, (bytes, bytearray, memoryview)) and len(value) != length - 2:
            issues.append("attribute value does not match its length")
        if isinstance(raw_attr, (bytes, bytearray, memoryview)) and len(raw_attr) != length:
            issues.append("attribute raw does not match its length")
        if isinstance(value, (bytes, bytearray, memoryview)):
            if not isinstance(raw_attr, (bytes, bytearray, memoryview)) or (
                bytes(raw_attr)[:2] != bytes([attr["type"], length])
            ):
                issues.append("attribute header does not match its value")

    if not check_duplicates(attrs) and attrs:
        issues.append("duplicate attribute")
    return issues


def _copy_attrs(attrs: Any) -> list:
    return [dict(attr) for attr in attrs if isinstance(attr, dict)]


def radius_batch(packets: Any, secret: Any) -> dict:
    """Validate several responses independently and report each outcome."""

    if not isinstance(packets, (list, tuple)):
        raise TypeError("packets must be a list or tuple")
    _secret_bytes(secret)

    results = []
    for index, item in enumerate(packets):
        try:
            if isinstance(item, dict):
                packet = dict(item)
                packet["attrs"] = _copy_attrs(item.get("attrs", []))
            else:
                packet = parse_packet(item)

            # Every response must authenticate on its own; no state is shared
            # between responses in the batch.
            if not check_authenticator(packet, secret) or not check_message_digest(
                packet, secret
            ):
                results.append(
                    {
                        "index": index,
                        "accepted": False,
                        "attrs": [],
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

            issues = validate_packet(packet)
            if issues:
                results.append(
                    {
                        "index": index,
                        "accepted": False,
                        "attrs": [],
                        "reason": issues[0],
                    }
                )
                continue

            results.append(
                {
                    "index": index,
                    "accepted": True,
                    "attrs": _copy_attrs(packet.get("attrs", [])),
                    "reason": "",
                }
            )
        except Exception as exc:  # each response is judged independently
            results.append(
                {
                    "index": index,
                    "accepted": False,
                    "attrs": [],
                    "reason": str(exc),
                }
            )

    accepted = sum(1 for result in results if result["accepted"])
    return {
        "results": results,
        "total": len(results),
        "accepted": accepted,
        "rejected": len(results) - accepted,
    }
