"""The reproducible scorecard bundle: a ZIP whose bytes depend only on the signed plan and the receipts.

Entries, stored uncompressed (no compressor version can change a byte), in sorted order, each stamped
1980-01-01 00:00:00 with fixed attributes:

    NOTICE.txt              the offline-fixture disclaimer
    SHA256SUMS              ``<sha256>  <name>`` for every entry except itself and the manifest
    manifest.json           final, signed: SHA256SUMS digest, Merkle root, plan digest, frozen-protocol digest
    merkle.json             leaf count and root over the receipts, in their order
    plan.json               the signed pre-registered plan
    receipts.jsonl          canonical receipts, one per LF-terminated line
    tables/comparisons.csv  McNemar, Holm and paired-bootstrap rows per planned comparison
    tables/summary.csv      pass@1, pass@k, nearest-rank p99, cost per success and labels per arm and suite

Every table is a pure function of the plan and the primary receipts (``build_tables``), which is what the
verifier replays. CSVs are ASCII with LF line ends only.
"""
from __future__ import annotations

import csv
import hashlib
import io
import zipfile
from fractions import Fraction
from pathlib import Path

from eval.competition import receipt as receipt_mod
from eval.competition.receipt import canonical_json, fraction_text
from eval.competition.safeio import safe_relative
from eval.scorecard import register, stats

MANIFEST_SCHEMA = "recursion-scorecard-manifest/1"
ZIP_DATE = (1980, 1, 1, 0, 0, 0)
NOTICE = ("Offline conformance fixture scorecard. The tasks, tools and graders are synthetic local stand-ins;\n"
          "no public benchmark score is claimed. A public score needs the suite's official pinned grader.\n"
          "The example HMAC key that may sign this bundle is published for fixtures and proves no authorship.\n")
SUMMED = ("NOTICE.txt", "merkle.json", "plan.json", "receipts.jsonl", "tables/comparisons.csv",
          "tables/summary.csv")
ENTRIES = tuple(sorted(SUMMED + ("SHA256SUMS", "manifest.json")))
TABLES = ("tables/comparisons.csv", "tables/summary.csv")
COMPARISON_COLUMNS = ("comparison", "candidate", "baseline", "tasks", "n10", "n01", "mcnemar_p",
                      "holm_adjusted_p", "holm_reject", "alpha", "mean_diff", "pct_lo", "pct_hi", "bca_lo",
                      "bca_hi", "resamples", "level")
FROZEN_FILE = Path(__file__).resolve().parents[1] / "competition" / "FROZEN.sha256"


def frozen_digest() -> str:
    """SHA-256 of the competition FROZEN.sha256, LF-normalised so a CRLF checkout gives the same value."""
    return hashlib.sha256(FROZEN_FILE.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _csv(header, rows) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    for row in rows:
        writer.writerow([row[name] for name in header])
    return buffer.getvalue().encode("ascii")


def comparison_rows(plan: dict, receipts) -> list:
    register.validate_plan(plan)
    by_key = register.primary_outcomes(plan, receipts)
    tasks = [(t["suite"], t["task_id"]) for t in plan["tasks"]]
    k = plan["k"]
    level = Fraction(plan["bootstrap"]["level"])
    rows = []
    for candidate, baseline in plan["comparisons"]:
        pairs = [(by_key[(candidate, s, t, 0)], by_key[(baseline, s, t, 0)]) for s, t in tasks]
        rate_c = [Fraction(sum(by_key[(candidate, s, t, i)] for i in range(k)), k) for s, t in tasks]
        rate_b = [Fraction(sum(by_key[(baseline, s, t, i)] for i in range(k)), k) for s, t in tasks]
        name = canonical_json([candidate, baseline]).decode("ascii")
        seed = bytes.fromhex(plan["bootstrap"]["seed"]) + name.encode("ascii")
        boot = stats.paired_bootstrap(rate_c, rate_b, resamples=plan["bootstrap"]["resamples"], seed=seed,
                                      level=level)
        test = stats.mcnemar_exact(pairs)
        rows.append({"comparison": name, "candidate": candidate, "baseline": baseline, "tasks": len(tasks),
                     "n10": test["n10"], "n01": test["n01"], "p": test["p"], "mean_diff": boot["estimate"],
                     "pct": boot["percentile"], "bca": boot["bca"]})
    decisions = {row["name"]: row for row in stats.holm([(r["comparison"], r["p"]) for r in rows], plan["alpha"])}
    out = []
    for row in rows:
        decision = decisions[row["comparison"]]
        out.append({"comparison": row["comparison"], "candidate": row["candidate"], "baseline": row["baseline"],
                    "tasks": row["tasks"], "n10": row["n10"], "n01": row["n01"],
                    "mcnemar_p": fraction_text(row["p"]), "holm_adjusted_p": fraction_text(decision["adjusted"]),
                    "holm_reject": "yes" if decision["reject"] else "no", "alpha": plan["alpha"],
                    "mean_diff": fraction_text(row["mean_diff"]), "pct_lo": fraction_text(row["pct"][0]),
                    "pct_hi": fraction_text(row["pct"][1]), "bca_lo": fraction_text(row["bca"][0]),
                    "bca_hi": fraction_text(row["bca"][1]), "resamples": plan["bootstrap"]["resamples"],
                    "level": plan["bootstrap"]["level"]})
    return out


def build_tables(plan: dict, receipts) -> dict:
    """Every table, as bytes, from the plan and the receipts alone."""
    receipts = list(receipts)
    register.audit(plan, receipts)
    summary = receipt_mod.summary_rows(receipts)
    return {"tables/comparisons.csv": _csv(COMPARISON_COLUMNS, comparison_rows(plan, receipts)),
            "tables/summary.csv": _csv(receipt_mod.SUMMARY_COLUMNS, summary)}


def sha256sums(entries: dict) -> bytes:
    lines = [f"{hashlib.sha256(entries[name]).hexdigest()}  {name}\n" for name in sorted(SUMMED)]
    return "".join(lines).encode("ascii")


def manifest_for(entries: dict, plan: dict, receipts, key: bytes, key_id: str) -> dict:
    body = {"schema": MANIFEST_SCHEMA, "final": True, "entries": list(ENTRIES),
            "sha256sums_sha256": hashlib.sha256(entries["SHA256SUMS"]).hexdigest(),
            "merkle_root": receipt_mod.merkle_root(receipts), "leaf_count": len(receipts),
            "plan_sha256": hashlib.sha256(entries["plan.json"]).hexdigest(),
            "competition_frozen_sha256": frozen_digest(),
            "disclaimer": "offline conformance fixture; no public benchmark score is claimed"}
    return register.sign(body, key, key_id)


def zip_bytes(entries: dict) -> bytes:
    for name, data in entries.items():
        safe_relative(name)  # no archive this module writes may name a path outside its folder
        if type(data) is not bytes:
            raise TypeError("bundle entries must be bytes")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.create_version = 20
            info.extract_version = 20
            info.external_attr = 0o100644 << 16
            info.flag_bits = 0
            archive.writestr(info, entries[name])
    return buffer.getvalue()


def bundle_entries(plan: dict, receipts, key: bytes, key_id: str = register.EXAMPLE_KEY_ID) -> dict:
    """The bundle's entries before zipping; the plan must carry a valid signature under ``key``."""
    receipts = list(receipts)
    if not register.signature_ok(plan, key, key_id):
        raise register.PlanError("plan_signature")
    tables = build_tables(plan, receipts)
    entries = {"NOTICE.txt": NOTICE.encode("ascii"), "plan.json": canonical_json(plan) + b"\n",
               "receipts.jsonl": b"".join(canonical_json(r) + b"\n" for r in receipts),
               "merkle.json": canonical_json({"leaf_count": len(receipts),
                                              "root": receipt_mod.merkle_root(receipts)}) + b"\n"}
    entries.update(tables)
    entries["SHA256SUMS"] = sha256sums(entries)
    entries["manifest.json"] = canonical_json(manifest_for(entries, plan, receipts, key, key_id)) + b"\n"
    return entries


def build_bundle(plan: dict, receipts, key: bytes, key_id: str = register.EXAMPLE_KEY_ID) -> bytes:
    return zip_bytes(bundle_entries(plan, receipts, key, key_id))
