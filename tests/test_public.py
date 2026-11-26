import hashlib
import hmac

import pytest

from radattr.parse import (
    check_authenticator,
    check_duplicates,
    parse_attr,
    parse_packet,
    parse_value,
    radius_batch,
)

SECRET = b"public-shared-secret"
REQUEST_AUTH = b"\x00" * 16


def _tlv(attr_type, value):
    return bytes([attr_type, len(value) + 2]) + value


def _body(attrs):
    return b"".join(_tlv(attr_type, value) for attr_type, value in attrs)


def _build(attrs, identifier=1, with_digest=True):
    attrs = list(attrs)
    if with_digest:
        attrs.append((80, b"\x00" * 16))
    body = _body(attrs)
    length = 20 + len(body)
    header = bytes([2, identifier]) + length.to_bytes(2, "big")

    if with_digest:
        before_digest = 20 + sum(len(_tlv(t, v)) for t, v in attrs[:-1])
        material = bytearray(header + REQUEST_AUTH + body)
        digest = hmac.new(SECRET, bytes(material), hashlib.md5).digest()
        value_start = before_digest - 20 + 2
        body = body[:value_start] + digest + body[value_start + 16 :]
        length = 20 + len(body)
        header = bytes([2, identifier]) + length.to_bytes(2, "big")

    authenticator = hashlib.md5(header + REQUEST_AUTH + body + SECRET).digest()
    return header + authenticator + body


def test_parse_packet_reads_header_and_rejects_bad_length():
    raw = _build([(1, b"alice")], with_digest=False)
    packet = parse_packet(raw)

    assert packet["code"] == 2
    assert packet["identifier"] == 1
    assert packet["length"] == len(raw)
    assert packet["attrs"][0]["type"] == 1
    assert packet["attrs"][0]["value"] == b"alice"

    bad = bytearray(raw)
    bad[2:4] = (len(raw) + 1).to_bytes(2, "big")
    with pytest.raises(ValueError):
        parse_packet(bytes(bad))


def test_authenticator_rejects_tampered_response():
    raw = _build([(1, b"bob")])
    assert check_authenticator(parse_packet(raw), SECRET) is True

    tampered = bytearray(raw)
    tampered[4] ^= 0x80
    assert check_authenticator(parse_packet(bytes(tampered)), SECRET) is False


def test_attribute_parsing_and_typed_value():
    user_name = parse_attr(bytes([1, 7]) + b"alice")
    assert user_name["length"] == 7
    assert user_name["value"] == b"alice"
    assert parse_value(user_name, "string") == "alice"

    port = parse_attr(bytes([5, 6]) + (1234).to_bytes(4, "big"))
    assert parse_value(port, "integer") == 1234


def test_duplicate_attributes_are_rejected():
    first = parse_attr(bytes([1, 3]) + b"a")
    second = parse_attr(bytes([1, 4]) + b"bb")

    assert check_duplicates([first]) is True
    assert check_duplicates([first, second]) is False


def test_batch_keeps_two_responses_independent():
    first_raw = _build([(1, b"alpha")], identifier=1)
    second_raw = _build([(1, b"beta")], identifier=2)

    result = radius_batch([first_raw, second_raw], SECRET)

    assert result["accepted"] == 2
    assert [item["attrs"][0]["value"] for item in result["results"]] == [
        b"alpha",
        b"beta",
    ]