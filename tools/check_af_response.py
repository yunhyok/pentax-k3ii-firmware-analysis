"""Compare published K-3 II lens observations and model what a request can identify.

SPDX-License-Identifier: GPL-2.0-only
"""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
BASE = 0x02000000
BYTE = range(256)
WORD = range(65536)


def require(ok, name):
    if not ok:
        raise ValueError(name)


def predicate(cache):
    return (cache >> 6) & 1


def acquire(state, prior, reply, status):
    """0x94DC4 prefix only. Compare the post-query branch to the accepted byte."""
    if not state & 64:
        return prior, None, []
    if prior:
        return prior, BASE + 0x94E78, []
    require(reply in BYTE and status in (0, 7), "missing capability transfer")
    cache = reply if status == 0 else 0
    end = 0x94E0C if cache & 1 else 0x94E70
    return cache, BASE + end, [[0x8205, 1]]


def request(word):
    """Signed interpretation under the enabled calculation conditions."""
    return word if word < 0x8000 else 0


def check_paths(control, drive):
    a, b = control["acquisition"], drive["capability"]
    q = control["control"]["lens_calculation_query"]
    for doc in (control, drive):
        require(doc["decoded_sha256"] == SOURCE and doc["firmware_version"] == "1.12"
                and doc["image_base"] == BASE, "source identity")
    require(a["entry"] == 0x94DC4 and a["status_mask"] == 64
            and a["cached_capability_offset"] == b["lens_object_offset"] == 6
            and a["query_if_cache_zero"] == b["command"] == 0x8205
            and a["query_payload_size"] == b["response_bytes"] == 1
            and b["accepted_transport_status"] == 0
            and a["status_zero_store"] == b["write"] == 0xB9B5C
            and a["drive_predicate"] == b["predicate"] == 0x4C500
            and a["drive_predicate_mask"] == b["mask"] == 64
            and a["cached_nonzero_continuation"] == 0x94E78
            and a["post_query_raw_bit0_continuations"] == {"clear": 0x94E70, "set": 0x94E0C},
            "capability path")
    require(q["command"] == 0x8211 and q["reply_bytes"] == 2
            and q["response_word_order"] == "big-endian"
            and q["pulse_bookkeeping_offset"] == 0xBA and b["dispatch"] == 0x94204
            and control["control"]["motor_prepare"] == drive["drive"]["prepare"] == 0x52E38
            and control["control"]["motor_prepare_arg"] == 8, "request path")

    def edges(doc):
        return {row["file_offset"]: row["target_va"] - BASE for row in doc["branch_checks"]}

    left, right = edges(control), edges(drive)
    shared = left.keys() & right.keys()
    require(len(shared) == 9 and all(left[k] == right[k] for k in shared)
            and left[b["query_caller"]] == b["dispatch"] == left[0x4E694]
            and left[0x94858] == left[0x94478] == 0x93F94
            and left[0x94868] == b["write"] and left[0x4E6A0] == 0xB995C
            and right[0x94564] == 0x94844 and left[0x94E14] == b["dispatch"]
            and all(0x93F94 in doc["numeric"]["stubbed_file_offsets"]
                    for doc in (control, drive)), "shared branch records")
    return len(shared)


def check_records(control, drive):
    shared = check_paths(control, drive)
    acquisition = control["numeric"]["acquisition_cases"]
    direct = drive["numeric"]["drive_cases"]
    lens = control["numeric"]["lens_control_cases"]
    for row in acquisition:
        cache, end, tx = acquire(row["injected_status_byte"], row["prior_capability"],
                                 row["reply"], row["transport_status"])
        require(row["transactions"] == tx and row["end_va"] == end
                and (tx or row["reply"] is row["transport_status"] is None)
                and row["stored_capability"] == cache
                and row["drive_predicate"] == predicate(cache), row["case"])
    cases = {row["case"]: row for row in acquisition}
    require(len(cases) == len(acquisition) == 8
            and cases["nonzero_cached_lens"]["prior_capability"] == 0x40
            and cases["fresh_lens"]["stored_capability"] == 0x40
            and cases["fresh_bit_zero_set"]["reply"] == cases["failed_reply"]["reply"] == 0x41
            and cases["fresh_bit_zero_set"]["transport_status"] == 0
            and cases["failed_reply"]["transport_status"] == 7
            and cases["fresh_zero"]["end_va"] == cases["failed_reply"]["end_va"],
            "acquisition coverage")

    # Direct dispatcher calls bypass the cache test. On error the hook still
    # writes a response byte, regardless of whether the cache accepts it.
    direct_inputs = set()
    for row in direct:
        prior, reply, status = (row[k] for k in ("prior_capability", "reply", "transport_status"))
        direct_inputs.add((prior, reply, status))
        cache = prior if status else reply
        use_lens = predicate(cache)
        require(row["stored_capability"] == cache and row["lens_af_predicate"] == use_lens
                and row["route"] == ("lens_transaction" if use_lens else "body_driver")
                and row["lens_transactions"] == ([[0x8920, 1], [0x8900, 2]] if use_lens else [])
                and row["outbound_payloads"] == ([[0], [3, 69]] if use_lens else [])
                and row["body_target"] == (None if use_lens else 0x12), "direct dispatcher")
    require(len(direct) == 6 and direct_inputs == {
        (0, 0, 0), (0, 64, 0), (0, 192, 0), (0, 128, 0), (0, 64, 7), (64, 0, 7)
    }, "dispatcher coverage")

    for row in lens:
        reply, prior = row["reply"], row["previous_response_word"]
        status = row["transport_status"]
        require(prior == 0x0201 and ((status == 0 and reply in WORD)
                                    or (status == 7 and reply is None)), row["case"])
        q = request(prior if reply is None else reply)
        require(row["transactions"] == [[0x8211, 2]] and row["computed_request"] == q
                and row["pulse_remaining_halfword"] == 1024 - q
                and row["prepare_argument"] == (8 if q else None)
                and row["continuation_va"] == (BASE + 0x52E98 if q else 0x2350), row["case"])
    require(len(lens) == 3 and {row["reply"] for row in lens} == {0x0102, 0xFFFF, None},
            "request coverage")
    return {"shared_branch_sites": shared, "acquisition_cases": len(acquisition),
            "direct_dispatch_cases": len(direct), "lens_request_cases": len(lens)}


def acquisition_contrast():
    counts = Counter()
    for reply in BYTE:
        ok, ok_end, _ = acquire(64, 0, reply, 0)
        err, err_end, _ = acquire(64, 0, reply, 7)
        counts["predicate"] += predicate(ok) != predicate(err)
        counts["predicate_and_end"] += (predicate(ok), ok_end) != (predicate(err), err_end)
        counts["cache"] += ok != err
    return {"scope": "0x94DC4, status byte 64, empty cache. Compare transport 0 and 7 "
                     "for each injected byte. Model the first continuation by accepted bit 0.",
            "reply_bytes_tested": len(BYTE), "distinguishable_by": dict(counts)}


def updates(old, fresh):
    high, low = 0xFF00, 0xFF
    return {"neither": request(old), "high_only": request((fresh & high) | (old & low)),
            "low_only": request((old & high) | (fresh & low)), "both": request(fresh)}


def word_contrast(prior):
    ties = 0
    distinct = 0
    for fresh in WORD:
        outcomes = updates(prior, fresh)
        ties += outcomes["both"] == outcomes["neither"]
        unique = len(set(outcomes.values())) == 4
        require(unique == (prior < 32768 and fresh < 32768 and prior >> 8 != fresh >> 8
                           and prior % 256 != fresh % 256), "byte separation")
        distinct += unique
    return {"prior_word": prior, "fresh_words_tested": len(WORD),
            "full_and_no_write_same_request": ties, "four_distinct_requests": distinct}


def summarize(words):
    freq = Counter(map(request, words))
    intervals = []
    for q in sorted(freq):
        if intervals and q == intervals[-1][1] + 1:
            intervals[-1][1] = q
        else:
            intervals.append([q, q])
    return {"words": freq.total(), "zero_requests": freq[0], "distinct_requests": len(freq),
            "inclusive_request_ranges": intervals}


def analyze():
    control, drive = (json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))
                      for name in ("af-control.json", "af-drive.json"))
    checked = check_records(control, drive)
    hooks = {name: sha256((ROOT / name).read_bytes()).hexdigest()
             for name in ("verify_af_control.py", "verify_af_drive.py")}
    # Only the postulated last byte write is retained. No scheduling,
    # initialization after the prefix, or motion is inferred from this join.
    high_bytes = [b for b in BYTE if predicate(b)]
    return {
        "scope": "Published fixtures and conditional models only. No firmware or camera run. "
                 "0x8211 uses enabled signed big-endian calculation. The partial writes are "
                 "hypotheses, not recorded outcomes. No drive behavior extrapolated.",
        "decoded_sha256_from_records": SOURCE, "public_verifier_sha256": hooks, "checked": checked,
        "capability_0x8205": acquisition_contrast(),
        "request_0x8211": {
            "word_comparisons": [word_contrast(p) for p in (0x0201, 0, 0xFFFF)],
            "byte_example": {"prior": 0x0201, "candidate": 0x0102,
                             "requests_by_write": updates(0x0201, 0x0102)},
            "no_write": {
                "assumption": "Same CLensSdm+4 buffer. With fresh successful 0x8205 and bit 6 "
                              "set, retain its byte as high byte until 0x8211, low byte unknown. "
                              "A cache hit alone imposes no buffer constraint in this model.",
                "unknown_prior_word": summarize(WORD),
                "fresh_lens_capability": summarize(256 * b + lo for b in high_bytes for lo in BYTE),
                "fresh_0x40": summarize(0x4000 + lo for lo in BYTE),
                "fresh_0xc0": summarize(0xC000 + lo for lo in BYTE),
            },
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
