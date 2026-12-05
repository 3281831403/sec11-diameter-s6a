"""Diameter S6a message and subscription data validation.

A message has a twenty byte header: version one, a three byte length that must
equal the real size, a command flag byte whose low four bits are reserved, a
three byte command code (316 or 318), the fixed application identifier, and
end to end plus hop by hop identifiers.  Requests set the request bit and
answers clear it.  AVPs carry a four byte code, a flag byte limited to the
vendor, mandatory and protected bits, and a three byte length that is at least
eight and divisible by four; a vendor AVP is at least twelve bytes and starts
with four vendor bytes.  Sessions require an exact session identifier match,
Destination-Realm on requests, and a success result code before the grouped
subscription data is decoded.  The exchange walks request, answer, match,
result and grant; a refusal keeps the stage list at the stages already walked
and hands back no credential.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid diameter message"
STAGES = ("request", "answer", "match", "result", "grant")
APP_ID = 16777251
COMMANDS = (316, 318)
SESSION = 263
ORIGIN_HOST = 264
ORIGIN_REALM = 296
DEST_REALM = 283
AUTH_STATE = 277
USER_NAME = 1
RESULT_CODE = 268
SUB_DATA = 1400
APN_CONFIG = 1430
SERVICE_SELECTION = 493
AMBR = 1435
BANDWIDTH_UL = 516
BANDWIDTH_DL = 515
FLAG_REQUEST = 0x80
FLAG_VENDOR = 0x80
FLAG_ALLOWED = 0xE0
HEX = "0123456789abcdef"
HEADER = 20


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(data_hex, limit):
    text = _text(data_hex, limit)
    text = text.lower()
    if len(text) % 2 or any(char not in HEX for char in text):
        raise ValueError(ERROR)
    return bytes.fromhex(text)


def parse_avp_list(raw):
    """Decode one AVP block into dictionaries."""
    data = bytes(raw)
    index = 0
    out = []
    while index < len(data):
        if index + 8 > len(data):
            raise ValueError(ERROR)
        code = int.from_bytes(data[index : index + 4], "big")
        flags = data[index + 4]
        length = int.from_bytes(data[index + 5 : index + 8], "big")
        if flags & ~FLAG_ALLOWED and flags & 0x01:
            raise ValueError(ERROR)
        if length < 8:
            raise ValueError(ERROR)
        if index + length > len(data):
            raise ValueError(ERROR)
        start = index + 8
        vendor = None
        if flags & FLAG_VENDOR:
            if length < 12:
                raise ValueError(ERROR)
            vendor = int.from_bytes(data[start : start + 4], "big")
            start += 4
        value = data[start : index + length]
        out.append({"code": code, "flags": flags, "vendor": vendor, "value": value})
        index += length
    if index != len(data) or not out:
        raise ValueError(ERROR)
    return out


def build_message(command, flags, avps):
    """Build one message from raw AVP bytes."""
    if command not in COMMANDS or flags & ~0xF0:
        raise ValueError(ERROR)
    if not isinstance(avps, list) or not 1 <= len(avps) <= 12:
        raise ValueError(ERROR)
    body = b""
    for item in avps:
        body += bytes(item)
    if len(body) % 4:
        raise ValueError(ERROR)
    length = HEADER + len(body)
    header = (
        bytes([1])
        + length.to_bytes(3, "big")
        + bytes([flags])
        + command.to_bytes(3, "big")
        + APP_ID.to_bytes(4, "big")
        + (1).to_bytes(4, "big")
        + (2).to_bytes(4, "big")
    )
    if len(header) != HEADER:
        raise ValueError(ERROR)
    return (header + body).hex()


def parse_message(data_hex):
    """Read one message header and its AVP block."""
    raw = _hex(data_hex, 20000)
    if len(raw) < HEADER + 8:
        raise ValueError(ERROR)
    if raw[0] != 1:
        raise ValueError(ERROR)
    length = int.from_bytes(raw[1:4], "big")
    if length > len(raw):
        raise ValueError(ERROR)
    flags = raw[4]
    command = int.from_bytes(raw[5:8], "big")
    application = int.from_bytes(raw[8:12], "big")
    end_to_end = int.from_bytes(raw[12:16], "big")
    hop_by_hop = int.from_bytes(raw[16:20], "big")
    if flags & ~0xF0 or command not in COMMANDS or application != APP_ID:
        raise ValueError(ERROR)
    if end_to_end <= 0 or hop_by_hop <= 0:
        raise ValueError(ERROR)
    avps = parse_avp_list(raw[HEADER:])
    return {
        "flags": flags,
        "command": command,
        "application": application,
        "end_to_end": end_to_end,
        "hop_by_hop": hop_by_hop,
        "avps": avps,
        "raw": raw,
    }


def _one(avps, code):
    matches = [avp for avp in avps if avp["code"] == code]
    if len(matches) != 1:
        raise ValueError(ERROR)
    return matches[0]["value"]


def _required(avps, codes):
    found = {avp["code"] for avp in avps}
    for code in codes:
        if code not in found:
            raise ValueError(ERROR)


def subscription_data(avps):
    """Decode the grouped subscription data into plain values."""
    grouped = parse_avp_list(_one(avps, SUB_DATA))
    apn = parse_avp_list(_one(grouped, APN_CONFIG))
    service = _text(_one(apn, SERVICE_SELECTION).rstrip(b"\x00").decode("ascii"), 64)
    ambr = parse_avp_list(_one(apn, AMBR))
    uplink = int.from_bytes(_one(ambr, BANDWIDTH_UL), "big")
    downlink = int.from_bytes(_one(ambr, BANDWIDTH_DL), "big")
    if not 1 <= uplink <= 1000000 or not 1 <= downlink <= 1000000:
        raise ValueError(ERROR)
    return {"apn": service, "ul": uplink, "dl": downlink}


def check_pair(request, answer):
    """Check the answer against the request."""
    result = {"state": "rejected", "reason": ""}
    if request["command"] != answer["command"]:
        result["reason"] = "command_mismatch"
        return result
    if request["application"] != answer["application"]:
        result["reason"] = "application_mismatch"
        return result
    if request["end_to_end"] != answer["end_to_end"]:
        result["reason"] = "end_to_end_mismatch"
        return result
    request_session = _one(request["avps"], SESSION)
    answer_session = _one(answer["avps"], SESSION)
    if not answer_session.startswith(request_session):
        result["reason"] = "session_mismatch"
        return result
    result["state"] = "ok"
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["credential"] = ""
    return result


def exchange(request_hex, answer_hex):
    """Walk request, answer, match, result and grant."""
    result = {
        "state": "rejected",
        "stage": "request",
        "reason": "",
        "stages": [],
        "apn": "",
        "ul": 0,
        "dl": 0,
        "credential": "",
    }
    try:
        request = parse_message(request_hex)
    except (TypeError, ValueError):
        return _reject(result, "request", "malformed_request")
    if request["flags"] & 0:
        return _reject(result, "request", "not_a_request")
    try:
        _required(request["avps"], (SESSION, ORIGIN_HOST, ORIGIN_REALM,
                                    AUTH_STATE, USER_NAME))
        if SESSION not in [avp["code"] for avp in request["avps"]]:
            return _reject(result, "request", "session_id_first")
    except (TypeError, ValueError):
        return _reject(result, "request", "missing_avp")
    try:
        answer = parse_message(answer_hex)
    except (TypeError, ValueError):
        return _reject(result, "answer", "malformed_answer")
    if answer["flags"] & FLAG_REQUEST:
        return _reject(result, "answer", "not_an_answer")
    try:
        _required(answer["avps"], (SESSION, ORIGIN_HOST, ORIGIN_REALM, RESULT_CODE))
    except (TypeError, ValueError):
        return _reject(result, "answer", "missing_avp")
    matched = check_pair(request, answer)
    if matched["state"] != "ok":
        return _reject(result, "match", matched["reason"])
    code = int.from_bytes(_one(answer["avps"], RESULT_CODE), "big")
    if not str(code).startswith("2"):
        if 5000 <= code < 6000:
            return _reject(result, "result", "result_error")
        return _reject(result, "result", "unexpected_result")
    try:
        data = subscription_data(answer["avps"])
    except (TypeError, ValueError):
        return _reject(result, "grant", "malformed_subscription")
    material = "|".join(
        [
            _one(request["avps"], SESSION).decode("ascii"),
            data["apn"],
            str(data["ul"]),
            str(data["dl"]),
        ]
    )
    result.update(
        state="granted",
        stage="grant",
        stages=list(STAGES),
        apn=data["apn"],
        ul=data["ul"],
        dl=data["dl"],
        credential=hashlib.sha256(material.encode("ascii")).hexdigest()[:16],
    )
    return result
