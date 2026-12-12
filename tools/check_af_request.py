"""Compare the K-3 II body AF model with published fixtures, without firmware.

SPDX-License-Identifier: GPL-2.0-only
"""
import argparse
import json
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "analysis"
SOURCE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
N = 1 << 16
LIMIT = N // 2
OFFSET = 40


def require(ok, name):
    if not ok:
        raise ValueError(name)


def normalize(x, direction):
    return (0, (~x) % N) if direction else (x, 0)


def request(x, additive, direction):
    raw = (x + additive + direction) % N
    return raw if raw < LIMIT else 0


def handoff(q, ready):
    """Call observed, new band written (None includes a call without a write)."""
    if q <= 230:
        return q > 0 and ready == 1, None
    return True, (q > 365) + (q > 400)


def check_records(inputs, control):
    p, c = inputs["additive_and_request"], control["control"]
    b = c["body_calculation_input"]
    require(all(d["decoded_sha256"] == SOURCE and d["firmware_version"] == "1.12"
                for d in (inputs, control)), "source identity")
    require(inputs["ranges"]["motor_request_calculator"] == control["ranges"]["motor_target_calculation"]
            and p["additive_halfword_va"] == b["add_halfword_va"]
            and p["direction_flag_va"] == b["direction_flag_va"]
            and p["calculator_file_offset"] == c["producer_entry"]
            and p["request_halfword_pulse_object_offset"] == c["producer_output_pulse_offset"]
            and p["prepare_entry_file_offset"] == c["motor_prepare"], "shared AF path")
    require(p["unsigned_counter_exclusive_threshold"] == p["normal_subtrahend"] == OFFSET
            and p["alternate_subtrahend"] == 0 and c["consumer_low_request_cutoff"] == 230
            and c["body_large_request_band_cutoffs"] == [365, 400], "cutoffs")

    rows = inputs["numeric"]["cases"]
    retained, injected = [], []
    for row in rows:
        label = row["case"]
        initial = row["injected_counter_word"] % N
        state = row["state_10311a"]
        require(state in (0, 1, 2, 5), label)
        writes = (initial > OFFSET and state in (1, 2) and not row["motor_flag_4d"]
                  and not row["mode_flag_1030ab"] and not row["lens_capability_byte"] & 64)
        alternate = not row["control_103120"] or state == 2
        add = (initial if alternate else initial - OFFSET) if writes else row["previous_additive"]
        require(row["native_additive"] == add and
                [w["value"] for w in row["native_additive_writes"]] == ([add] if writes else []), label)
        x = row["next_injected_counter_word"]
        if x is None:
            require(row["native_request"] is row["calculator_direction"] is None, label)
            continue
        d = row["calculator_direction"]
        q = request(x % N, add, d)
        require(d in (0, 1) and q == row["native_request"], label)
        if row["calculator_uses_producer_direction"]:
            require(writes and d == row["native_direction_flag_after_producer"] == int(alternate)
                    and handoff(q, 1)[0] and row["verified_prepare_entry_file_offset"] == c["motor_prepare"]
                    and row["native_prepare_argument"] == c["motor_prepare_arg"], label)
            retained.append(label)
        else:
            injected.append(label)

    body = control["numeric"]["body_control_cases"]
    for row in body:
        label = row["case"]
        x, d = row["step_halfword"], row["direction_flag"]
        allowed = row["configuration_value"] in c["body_calculation_gate_raw_values"]
        fields = normalize(x, d) if allowed else (None, None)
        require(fields == (row["normalized_pulse_halfword"], row["normalized_subtract_halfword"]), label)
        enabled = allowed and row["calculation_flag"] == 1
        q = request(x, row["add_halfword"], d) if enabled else 0
        call, band = handoff(q, row["ready_byte"])
        require((q, band) == (row["computed_request"], row["band"])
                and row["prepare_argument"] == (c["motor_prepare_arg"] if call else None)
                and row["no_prepare_return"] == (None if call else int(q == 0)), label)
    require((len(rows), len(injected), len(body)) == (14, 10, 14)
            and retained == ["normal", "alternate_state_2"], "fixture coverage")
    return {"af-input.json": {"additive_cases": len(rows), "requests_with_injected_direction": len(injected),
                              "requests_with_retained_direction_and_entry": retained},
            "af-control.json": {"body_request_and_handoff_cases": len(body)}}


def intervals(values):
    """Closed ranges for ordered, distinct halfwords."""
    out = []
    for v in values:
        if out and out[-1][1] == v - 1:
            out[-1][1] = v
        else:
            out.append([v, v])
    return {"count": sum(b - a + 1 for a, b in out), "ranges": out}


def differences(delta):
    """y is the first hypothesis' pre-clamp residue. For fixed add, x -> y is bijective."""
    pairs = [(request(y, 0, 0), request(y, delta, 0)) for y in range(N)]
    result = {"residue_delta": delta,
              "request": intervals(y for y, (q, r) in enumerate(pairs) if q != r)}
    for ready in (0, 1):
        calls, outcomes = [], []
        for y, (q, r) in enumerate(pairs):
            a, b = handoff(q, ready), handoff(r, ready)
            if a[0] != b[0]:
                calls.append(y)
            if a != b:
                outcomes.append(y)
        result[f"ready_{ready}"] = {"call": intervals(calls), "call_and_band": intervals(outcomes)}
    return result


def branches():
    """Each branch uses an independent initial halfword above the write threshold."""
    initial = range(OFFSET + 1, N)
    normal = {v - OFFSET: v for v in initial}
    alternate = {(v + 1) % N: v for v in initial}
    common = normal.keys() & alternate.keys()
    require(len(normal.keys() | alternate.keys()) == N, "shift coverage")
    require(all(normal[s] - alternate[s] == OFFSET + 1 for s in common), "initial separation")
    return {"common_shift": intervals(sorted(common)),
            "common_normal_initial": intervals(sorted(normal[s] for s in common)),
            "common_alternate_initial": intervals(sorted(alternate[s] for s in common)),
            "normal_only_shift": intervals(sorted(normal.keys() - common)),
            "alternate_only_shift": intervals(sorted(alternate.keys() - common))}


def shift_probes():
    # Each zero observation leaves N/2+1 shifts. Any two leave at least two.
    zero = sum(request(0, s, 0) == 0 for s in range(N))
    probes = [0, N // 3, 2 * N // 3]
    signatures = {tuple(request(x, s, 0) for x in probes) for s in range(N)}
    require(2 * zero - N >= 2 and len(signatures) == N and (0, 0, 0) not in signatures,
            "three probes for fixed shift")
    return {"zero_candidates": zero, "two_zeros_lower_bound": 2 * zero - N,
            "next_counters": probes, "distinct_request_triples": len(signatures)}


def analyze():
    inputs, control = (json.loads((DATA / name).read_text(encoding="utf-8"))
                       for name in ("af-input.json", "af-control.json"))
    checked = check_records(inputs, control)
    for x in range(N):
        forward, reverse = normalize(x, 0), normalize(x, 1)
        require(forward != reverse and (reverse[0] - reverse[1]) % N == (x + 1) % N,
                "direction normalization")
    observed, = (r for r in inputs["numeric"]["cases"] if r["case"] == "alternate_state_2")
    c, x = observed["injected_counter_word"] % N, observed["next_injected_counter_word"] % N
    other = c + OFFSET + 1
    require(OFFSET < c < other < N and request(x, other - OFFSET, 0) == observed["native_request"],
            "paired example")
    return {
        "scope": "Public body AF model, no new ARM or device run. Enabled calculation. "
                 "s=(additive+direction)%65536; y=(next+s)%65536 before signed clamp. "
                 "Differences list inclusive y ranges for the first hypothesis. "
                 "Same initial compares (initial-40,0) with (initial,1) for initial>40. "
                 "Consumer categories use af-control conditions. Independent trials restore state.",
        "decoded_sha256_from_records": SOURCE, "checked": checked,
        "same_additive": differences(1), "same_initial": differences(OFFSET + 1),
        "unknown_initial": branches(),
        "example": {"observed_alternate_initial": c, "modeled_normal_initial": other,
                    "shift": other - OFFSET, "next_counter": x, "request": observed["native_request"]},
        "fixed_shift_recovery": shift_probes(),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
