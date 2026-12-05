"""Public smoke tests for Diameter S6a handling."""

from __future__ import annotations

import hashlib

import pytest

from s6a import (
    AMBR,
    APP_ID,
    APN_CONFIG,
    BANDWIDTH_DL,
    BANDWIDTH_UL,
    DEST_REALM,
    RESULT_CODE,
    SERVICE_SELECTION,
    SESSION,
    STAGES,
    SUB_DATA,
    build_message,
    check_pair,
    exchange,
    parse_avp_list,
    parse_message,
    subscription_data,
)

SESSION_ID = b"session-0001"
APN = b"internet"
UL = (500).to_bytes(4, "big")
DL = (1000).to_bytes(4, "big")


def avp(code, value, flags=0x40, vendor=None):
    body = value
    if vendor is not None:
        body = vendor.to_bytes(4, "big") + body
        flags = flags | 0x80
    length = 8 + len(body)
    length += (-length) % 4
    return code.to_bytes(4, "big") + bytes([flags]) + length.to_bytes(3, "big") + body + bytes(
        length - 8 - len(body))


def ambr_group():
    return avp(BANDWIDTH_UL, UL) + avp(BANDWIDTH_DL, DL)


def subscription():
    inner = avp(SERVICE_SELECTION, APN) + avp(AMBR, ambr_group())
    return avp(APN_CONFIG, inner)


def request_avps():
    return [avp(SESSION, SESSION_ID), avp(264, b"mme.example"), avp(296, b"example"),
            avp(DEST_REALM, b"hss.example"), avp(277, b"1"), avp(1, b"ann")]


def answer_avps(code=2001):
    return [avp(SESSION, SESSION_ID), avp(264, b"hss.example"), avp(296, b"example"),
            avp(RESULT_CODE, code.to_bytes(4, "big")), avp(SUB_DATA, subscription())]


def message(avps, command=316, flags=0x80):
    return build_message(command, flags, avps)


def test_header_and_avps_parse() -> None:
    text = message(request_avps())
    parsed = parse_message(text)
    assert parsed["command"] == 316
    assert parsed["application"] == APP_ID
    assert parsed["flags"] == 0x80
    assert [avp["code"] for avp in parsed["avps"]][:2] == [SESSION, 264]
    assert parsed["avps"][0]["value"] == SESSION_ID
    with pytest.raises(ValueError):
        parse_message(text.upper())
    with pytest.raises(ValueError):
        parse_message(text[:-2])


def test_avp_rules() -> None:
    assert parse_avp_list(avp(SESSION, SESSION_ID))[0]["value"] == SESSION_ID
    with pytest.raises(ValueError):
        parse_avp_list(avp(SESSION, SESSION_ID, flags=0x41))
    with pytest.raises(ValueError):
        parse_avp_list(avp(SESSION, SESSION_ID)[:8])
    odd = bytes([0, 0, 1, 7]) + bytes([0x40]) + (11).to_bytes(3, "big") + b"abc"
    with pytest.raises(ValueError):
        parse_avp_list(odd)
    with pytest.raises(ValueError):
        parse_avp_list(b"\x00" * 8)


def test_requests_need_the_mandatory_avps() -> None:
    assert exchange(message(request_avps()), message(answer_avps(), flags=0))["state"] == "granted"
    without_realm = [item for item in request_avps() if item[:4] != DEST_REALM.to_bytes(4, "big")]
    assert exchange(message(without_realm), message(answer_avps(), flags=0))["reason"] == (
        "missing_avp"
    )
    not_request = message(request_avps(), flags=0)
    assert exchange(not_request, message(answer_avps(), flags=0))["reason"] == "not_a_request"
    swapped = request_avps()
    swapped[0], swapped[1] = swapped[1], swapped[0]
    assert exchange(message(swapped), message(answer_avps(), flags=0))["reason"] == (
        "session_id_first"
    )


def test_answer_matching_and_result_codes() -> None:
    request = parse_message(message(request_avps()))
    answer = parse_message(message(answer_avps(), flags=0))
    assert check_pair(request, answer)["state"] == "ok"
    moved = parse_message(message([avp(SESSION, b"session-0002")] + answer_avps()[1:], flags=0))
    assert check_pair(request, moved)["reason"] == "session_mismatch"
    assert exchange(message(request_avps()), message(answer_avps(), flags=0))["state"] == "granted"
    error = exchange(message(request_avps()), message(answer_avps(5001), flags=0))
    assert error["stage"] == "result"
    assert error["reason"] == "result_error"
    odd = exchange(message(request_avps()), message(answer_avps(2002), flags=0))
    assert odd["reason"] == "unexpected_result"


def test_grant_decodes_grouped_subscription() -> None:
    answer = message(answer_avps(), flags=0)
    data = subscription_data(parse_message(answer)["avps"])
    assert data == {"apn": "internet", "ul": 500, "dl": 1000}
    done = exchange(message(request_avps()), answer)
    assert done["state"] == "granted"
    assert done["stage"] == "grant"
    assert done["stages"] == list(STAGES)
    assert done["apn"] == "internet"
    assert done["ul"] == 500
    assert done["dl"] == 1000
    material = "|".join(["session-0001", "internet", "500", "1000"])
    assert done["credential"] == hashlib.sha256(material.encode("ascii")).hexdigest()[:16]
    assert exchange(message(request_avps()), answer) == done
    missing = exchange(message(request_avps()), message(answer_avps()[:4], flags=0))
    assert missing["stage"] == "grant"
    assert missing["stages"] == ["request", "answer", "match", "result", "grant"]
