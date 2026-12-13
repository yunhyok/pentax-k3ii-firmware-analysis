"""Compare public StoreImage fixture writes with recorded recipe stage indices."""
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def main():
    fixture = ast.parse((ROOT / "verify_store_image_records.py").read_text())
    writes = []
    for node in ast.walk(fixture):
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "put":
            args = tuple(map(ast.unparse, node.args))
            if args in (("capture + 56", "7"), ("recipe + 270", "9", "2")):
                writes.append((node.lineno, args[0]))
    writes.sort()
    require([addr for _, addr in writes] == ["capture + 56", "recipe + 270"] * 2,
            "expected two synthetic capture/recipe pairs")
    lines = [line for line, _ in writes]
    require(all(b == a + 1 for a, b in zip(lines[::2], lines[1::2])), "write order")

    replay = ast.parse((ROOT / "verify_jpeg_buffers.py").read_text())
    constants = {ast.unparse(n.targets[0]): ast.literal_eval(n.value)
                 for n in replay.body if isinstance(n, ast.Assign)
                 and ast.unparse(n.targets[0]) in ("RECIPE_SELECTORS", "RECIPE_STAGES")}
    require(constants["RECIPE_STAGES"]["store_image"] == 9, "module ID")
    predicate = "range(128) if values[i] == 5 and values[i + 128] == module"
    require(predicate in ast.unparse(replay) and "unpack('<385H'," in ast.unparse(replay),
            "recheck the public halfword layout")
    row = 7
    require(2 * (128 + row) == 0x10E, "fixture module offset")
    data = json.loads((ROOT / "analysis/jpeg-buffers.json").read_text())
    rows = {k: v["store_image"] for k, v in data["replay"]["recipes"].items()}
    require(set(rows) == set(map(hex, constants["RECIPE_SELECTORS"])), "selector coverage")
    require(rows == {"0xc": [34], "0x10": [], "0x13": [42], "0x15": [77]},
            "recorded stage rows changed")
    print(json.dumps({
        "basis": "Public Python fixtures and recorded stage indices only",
        "fixture_write_lines": lines, "capture_0x38": row,
        "module_offset": hex(2 * (128 + row)), "module": 9,
        "type_5_module_9_rows_zero_based": rows,
        "selectors_matching_fixture_row": [k for k, indices in rows.items() if row in indices],
        "limits": "Raw row 7 contents and runtime handoff are unverified."
    }, indent=2))


if __name__ == "__main__":
    main()
