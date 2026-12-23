"""
Creates an EMPTY schema-only CSV template for verified SafeScope AI findings.
Does NOT fabricate any training rows or labels.
"""
import csv
from pathlib import Path
from schema import CSV_HEADER


def main() -> None:
    out_path = Path(__file__).parent / "datasets" / "verified_findings.csv"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        print(f"Template already exists at {out_path}; leaving it untouched.")
        return
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(CSV_HEADER)
    print(f"Created empty CSV template at {out_path}")
    print("Populate it with independently verified findings from controlled lab scans.")


if __name__ == "__main__":
    main()
