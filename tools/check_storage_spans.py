"""Check public K-3 II storage traces and invert a conditional sector model.

No firmware execution, card I/O or DMA. Synthetic inputs match the four
public Python verifiers identified by the output digests.
SPDX-License-Identifier: GPL-2.0-only
"""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
NAMES = ("exif-output", "filesystem-backend", "backend-b", "sd-controller")
BLOCK, SEGMENT = 512, 65536
B_SOURCE, B_CACHE, B_LBA, B_SIZE = 0x10010000, 0x10020000, 0x120, 4096


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def exif_boundary(exif, fs):
    """Compare each intercepted call against its own scatter record."""
    cases = exif["numeric"]["cases"]
    require(not exif["numeric"]["physical_file_output"]
            and not fs["physical_media_executed"] and "0x7589e8" in fs["intercepted_entries"],
            "intercept boundaries")
    expected = [(route, err) for route in ("interface", "filesystem_adapter")
                for err in (None, 0, 1, 2, 3)]
    require([(r["route"], r["failure_at_call"]) for r in cases] == expected, "Exif cases")
    scatter = cases[0]["scatter"]
    require(scatter == [0, 0x10005000, 32, 32, 0x10006000, 47], "Exif layout")
    data = [bytes(range(32)), bytes(range(100, 147))]
    handle = 0x2468
    for case in cases:
        fail = case["failure_at_call"]
        calls = []
        for i, payload in enumerate(data):
            pos, addr, count = scatter[i * 3:i * 3 + 3]
            calls.extend([
                {"operation": "seek", "args": [handle, pos, 0], "success": fail != i * 2},
                {"operation": "write", "args": [handle, addr, count], "success": fail != i * 2 + 1,
                 "source_sha256": digest(payload)},
            ])
        require(case["scatter"] == scatter and case["return_value"] == int(fail is None)
                and case["calls"] == (calls if fail is None else calls[:fail + 1]), "Exif sequence")
    wrappers = fs["backend_writes"]
    require(len(wrappers) == 6, "wrapper coverage")
    for entry, target in (("0x573044", "0xe8a1d8"), ("0x5cb860", "0xe86818")):
        group = [r for r in wrappers if r["entry"] == entry]
        require([(r["library_return"], r["result"]) for r in group] == [(47, 1), (0, 1), (-1, 0)]
                and all(r["calls"] == [{"entry": target, "handle": 5, "source": 0x10004000,
                                       "bytes": scatter[5]}] for r in group), "wrapper calls")
    partial = fs["partial_sector"]
    sector = bytearray([0xCC]) * BLOCK
    sector[7:19] = b"JPEG-PARTIAL"
    require(partial == {"offset": 7, "bytes": 12, "cache_sha256": digest(sector),
                        "calls": [{"lba": 0x100, "blocks": 1, "source": 0x10003000}]}
            and fs["whole_sector"] == [{"lba": 0x100, "blocks": 2, "source": 0x10004000}],
            "backend A cached and direct requests")
    write = wrappers[0]["calls"][0]
    return {
        "exif_cases": len(cases), "wrapper_cases": len(wrappers),
        "exif_file_intervals_half_open": [[p, p + n] for p, _, n in (scatter[:3], scatter[3:])],
        "exif_handle_address_length": [hex(handle), hex(scatter[4]), scatter[5]],
        "separate_wrapper_handle_address_length": [hex(write["handle"]), hex(write["source"]), write["bytes"]],
        "backend_a_direct_then_separate_flush_sources":
            [hex(fs["whole_sector"][0]["source"]), hex(partial["calls"][0]["source"])],
    }


def descriptors(source, blocks):
    """Active ADMA rows only. The B fixture also hashes the zero-filled suffix."""
    size = blocks * BLOCK
    require(0 < size <= SEGMENT * 256, "command span")
    return b"".join(struct.pack("<HHI", 0x23 if i + SEGMENT >= size else 0x21,
                                min(size - i, SEGMENT) % SEGMENT, source + i)
                    for i in range(0, size, SEGMENT))


def b_shape(offset, count):
    """One existing extent. Cache each partial sector and group the direct interior."""
    require(0 <= offset < BLOCK and 0 <= count <= B_SIZE - offset, "B fixture range")
    end = offset + count
    if not count:
        return ()
    first = (offset + BLOCK - 1) // BLOCK
    last = end // BLOCK
    parts = []
    if offset:
        parts.append((B_LBA, 1, B_CACHE))
    if last > first:
        parts.append((B_LBA + first, last - first, B_SOURCE + first * BLOCK - offset))
    if end % BLOCK and last >= first:
        parts.append((B_LBA + last, 1, B_CACHE))
    return tuple(parts)


def synthetic(count):
    return bytes((7 * i + 3) % 256 for i in range(count))


def b_buffers(offset, payload, fill):
    """Project the request onto a filled extent, then slice at card-call boundaries."""
    shape = b_shape(offset, len(payload))
    extent = bytearray([fill]) * B_SIZE
    extent[offset:offset + len(payload)] = payload
    return [bytes(extent[(a - B_LBA) * BLOCK:(a + n - B_LBA) * BLOCK]) for a, n, _ in shape]


def b_registers(shape):
    mmio = []
    previous = 0
    for lba, blocks, addr in shape:
        table = descriptors(addr, blocks).ljust(2048, b"\0")
        mmio.extend([
            {"first_descriptor": list(struct.unpack_from("<HHI", table)), "adma_table_sha256": digest(table)},
            ["0xc6000004", hex((previous << 16) | BLOCK)],
            ["0xc6000004", hex((blocks << 16) | BLOCK)],
            ["0xc6000008", hex(lba)],
            ["0xc600000c", "0x183a0001" if blocks == 1 else "0x193a0027"],
        ])
        previous = blocks
    return mmio


def backend_b(cases):
    wrapper = "0x5cb860"
    require([(c["entry"], c["offset"], c["count"], c["result"]) for c in cases] == [
        (wrapper, 0, 1024, 1), (wrapper, 7, 12, 1), (wrapper, 7, 1030, 1),
        ("0xeade54", 0, 12, 12), ("0xeae0f4", 0, 12, 12),
        (wrapper, 0, 1024, 0), (wrapper, 0, 0, 0)], "B controls")
    cache_hashes, table_hashes = set(), set()
    for c in cases:
        offset, count = c["offset"], c["count"]
        fill = 0 if c["entry"] == "0xeae0f4" else 0xCC
        shape = b_shape(offset, count)
        buffers = b_buffers(offset, synthetic(count), fill)
        writes = [{"lba": a, "blocks": n, "source": p, "buffer_sha256": digest(data)}
                  for (a, n, p), data in zip(shape, buffers, strict=True)]
        reads = [{"lba": a, "blocks": n, "source": p} for a, n, p in shape if p == B_CACHE and fill]
        require(c["writes"] == writes and c["reads"] == reads, "B requests or buffer digest")
        require(c["mmio"] == (b_registers(shape) if c["result"] else [])
                and ("0x7589e8" in c["stubs"]) == bool(count and not c["result"]), "B MMIO or stub")
        for i, w in enumerate(writes):
            if w["source"] == B_CACHE:
                cache_hashes.add(w["buffer_sha256"])
                table_hashes.add(c["mmio"][5 * i]["adma_table_sha256"])
    mixed = cases[2]
    require(mixed["mmio"][0] == mixed["mmio"][10] and cases[1]["mmio"] == cases[3]["mmio"] == cases[4]["mmio"]
            and len(cache_hashes) == 5 and len(table_hashes) == 1, "cache table reuse")
    return {
        "cases": len(cases), "distinct_cached_buffer_hashes": len(cache_hashes),
        "distinct_cache_table_hashes": len(table_hashes),
        "same_single_write_registers": ["wrapper at 7", "preserve at 0", "zero tail at 0"],
        "mixed_lbas": [hex(w["lba"]) for w in mixed["writes"]],
        "mixed_sources": [hex(w["source"]) for w in mixed["writes"]],
        "mixed_card_bytes": sum(w["blocks"] for w in mixed["writes"]) * BLOCK,
        "mixed_request_bytes": mixed["count"],
        "mixed_preserved_bytes": mixed["offset"] + (-(mixed["offset"] + mixed["count"]) % BLOCK),
    }


def infer_counts(case):
    """Hide B's request count, return fields and buffer hashes for the first pass."""
    offset, writes = case["offset"], case["writes"]
    shape = tuple((w["lba"], w["blocks"], w["source"]) for w in writes)
    require(len(shape) == 3 and shape[0][2] == shape[-1][2] == B_CACHE
            and shape[1][2] != B_CACHE and b_registers(shape) == case["mmio"], "mixed target")
    matches = [n for n in range(1, B_SIZE - offset + 1) if b_shape(offset, n) == shape]
    require(matches and matches == list(range(matches[0], matches[-1] + 1)), "contiguous solutions")
    tail_start = (shape[-1][0] - B_LBA) * BLOCK - offset
    payload = synthetic(max(matches))
    content = defaultdict(list)
    digest_matches, recovered = [], []
    for n in matches:
        buffers = b_buffers(offset, payload[:n], 0xCC)
        content[tuple(buffers)].append(n)
        if [digest(data) for data in buffers] == [w["buffer_sha256"] for w in writes]:
            digest_matches.append(n)
        other = b_buffers(offset, payload[:n], 0)
        require(buffers[0] != other[0] and buffers[1] == other[1], "preserved head, direct middle")
        mismatch = next(i for i, (a, b) in enumerate(zip(buffers[-1], other[-1])) if a != b)
        recovered.append(tail_start + mismatch)
    # A length n and n+1 produce identical sectors iff the next byte
    # equals the preserved fill. Check all possible uniform fills.
    next_bytes = Counter(payload[n] for n in matches[:-1])
    losses = Counter(next_bytes[fill] for fill in range(256))
    pairs = [group for group in content.values() if len(group) > 1]
    require(all(len(group) == 2 and group[1] == group[0] + 1 and payload[group[0]] == 0xCC
                for group in pairs), "equal bytes, not a hash collision")
    require(0 not in losses and next_bytes[0xCC] == len(pairs), "single-fill ambiguity")
    require(digest_matches == [case["count"]] and recovered == matches, "recovered lengths")
    return {
        "assumptions": "B preserve path, same offset, source, cache and existing 4096-byte extent. "
                       "No retry, rounding, allocation or merging across calls.",
        "positive_counts_examined": B_SIZE - offset,
        "matching_write_shapes": len(matches),
        "matching_lengths_inclusive": [matches[0], matches[-1]],
        "first_partial_plus_full_bytes": tail_start,
        "distinct_buffer_sequences": len(content),
        "identical_byte_groups": pairs,
        "matching_public_buffer_digests": digest_matches,
        "uniform_fills_by_indistinguishable_adjacent_pairs":
            {str(k): losses[k] for k in sorted(losses)},
        "two_fill_model": {"old_bytes": ["0xcc", "0x00"], "recovered_counts": len(recovered)},
    }


def sd_commands(case):
    """Read the final size/count write at each command, and validate active rows."""
    tables = case["descriptor_tables"]
    current, spans = {}, []
    for key, value in case["mmio_writes"]:
        current[int(key, 16)] = int(value, 16)
        if int(key, 16) != 0x0C:
            continue
        blocks, size = divmod(current[4], 65536)
        t = tables[len(spans)]
        addr = t["first"][2]
        rows = descriptors(addr, blocks)
        require(size == BLOCK and case["card_address_mode"] == 2
                and current[12] == (0x183A0001 if blocks == 1 else 0x193A0027)
                and t == {"count": len(rows) // 8, "sha256": digest(rows),
                          "first": list(struct.unpack_from("<HHI", rows)),
                          "last": list(struct.unpack_from("<HHI", rows, len(rows) - 8))},
                "active SD rows or register values")
        spans.append((current[8], blocks, addr, current[0x58]))
        current = {}
    require(not current and len(spans) == len(tables) and sum(r[1] for r in spans) == case["blocks"],
            "SD command coverage")
    return spans


def split(span, limit):
    lba, blocks, source = span
    return [(lba + i, min(limit, blocks - i), source + i * BLOCK) for i in range(0, blocks, limit)]


def split_check(fs, sd):
    require(sd["adma2"]["segment_bytes_max"] == sd["adma2"]["zero_length_encoding_bytes"] == SEGMENT
            and sd["adma2"]["default_max_command_sectors"] == 32768, "ADMA parameters")
    chunks = fs["block_chunks"]
    require([(c["blocks"], c["failure_at"]) for c in chunks]
            == [(0, None), (65535, None), (65536, None), (65536, 0)], "A cases")
    start = fs["whole_sector"][0]["source"]
    for c in chunks:
        calls = split((0x100, c["blocks"], start), 65535)
        if c["failure_at"] == 0:
            calls = calls[:1]
        require(calls == [(r["lba"], r["blocks"], r["source"]) for r in c["calls"]]
                and c["result"] == int(c["failure_at"] is None), "callback span")
    cases = {c["name"]: c for c in sd["original_code"]["cases"]}
    success, fault, large = (cases[k] for k in ("write-single", "write-adma-error", "write-rechunk-65535"))
    require(all(success[k] == fault[k] for k in ("port", "entry", "mmio_writes", "descriptor_tables", "wait_masks"))
            and [success["return"], fault["return"], large["return"]] == [1, 0, 1]
            and [success["fault"], fault["fault"], large["fault"]] == [None, "adma", None],
            "same SD setup with distinct returns")
    single, = sd_commands(success)
    spans = sd_commands(large)
    require(single == (0x1234, 1, 0x10010000, start)
            and [r[:3] for r in spans] == split((0x1234, 65535, single[2]), 32768)
            and all(r[3] == start for r in spans), "separate SD addresses")
    request = (0x100, 65536, start)
    nested = [cmd for callback in split(request, 65535) for cmd in split(callback, 32768)]
    direct = split(request, 32768)

    def summary(parts):
        return {"blocks": [n for _, n, _ in parts], "lbas": [hex(a) for a, _, _ in parts],
                "sources": [hex(p) for _, _, p in parts],
                "active_rows": [len(descriptors(p, n)) // 8 for _, n, p in parts]}

    return {
        "separate_records": {
            "filesystem_data_and_sd_table_address": hex(start), "sd_data_address": hex(single[2]),
            "sd_rechunk_blocks": [n for _, n, _, _ in spans],
            "sd_active_rows_verified": sum(t["count"] for t in large["descriptor_tables"]),
            "same_registers_tables_and_wait_masks": [success["name"], fault["name"]],
            "returns": [success["return"], fault["return"]],
        },
        "conditional_model": {
            "assumptions": "Preserve each A callback boundary, contiguous sectors, success, "
                           "no retry or wrap, 32768-block command cap. No joint execution.",
            "nested": summary(nested), "without_callback_limit": summary(direct),
        },
    }


def analyze():
    files = [ROOT / "analysis" / f"{name}.json" for name in NAMES]
    scripts = [ROOT / f"verify_{name.replace('-', '_')}.py" for name in NAMES]
    exif, a, b, sd = docs = [json.loads(path.read_bytes()) for path in files]
    require(all(d["decoded_sha256"] == IMAGE for d in docs), "public source identities")
    return {
        "scope": "Public K-3 II 1.12 records and conditional models only. No original run or physical I/O.",
        "decoded_sha256_from_records": IMAGE,
        "public_sha256": {p.name: digest(p.read_bytes()) for p in files + scripts},
        "separate_exif_and_filesystem": exif_boundary(exif, a["numeric"]),
        "backend_b": backend_b(b["cases"]),
        "conditional_b_model": infer_counts(b["cases"][2]),
        "block_splits": split_check(a["numeric"], sd),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = analyze()
    if args.compare:
        require(report == json.loads(args.compare.read_bytes()), "snapshot differs")
    print(json.dumps(report, indent=2))
