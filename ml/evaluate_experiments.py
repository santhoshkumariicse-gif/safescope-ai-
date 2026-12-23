"""
Phase 13 — Reproducible E1–E5 Evaluation & Chart Generator.
Generates Markdown tables and matplotlib figures ONLY from measured results CSV.
Never fabricates experimental findings.
"""
import argparse
from pathlib import Path
import matplotlib.pyplot as plt
import pandas as pd


REQUIRED_COLS = [
    "experiment",
    "precision",
    "recall",
    "f1_score",
    "false_positive_rate",
    "duplicate_findings",
    "median_scan_duration_sec",
]


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate SafeScope AI E1-E5 evaluation report")
    parser.add_argument("--input", required=True, help="CSV containing measured E1-E5 experiment rows")
    parser.add_argument("--out-dir", default=str(Path(__file__).parent / "artifacts" / "evaluation"))
    args = parser.parse_args()

    df = pd.read_csv(args.input)
    if df.empty:
        raise SystemExit("Input CSV is empty. Record real measured experiment rows before plotting.")

    missing = [c for c in REQUIRED_COLS if c not in df.columns]
    if missing:
        raise SystemExit(f"Missing required columns: {missing}")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Save Markdown summary table (zero external tabulate dependency)
    headers = list(df.columns)
    lines = [
        "# Measured E1–E5 Experimental Summary",
        "",
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for _, row in df.iterrows():
        lines.append("| " + " | ".join(str(row[c]) for c in headers) + " |")
    md_path = out_dir / "evaluation_summary.md"
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Generate comparison bar chart (Precision / Recall / F1)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    df.plot(x="experiment", y=["precision", "recall", "f1_score"], kind="bar", ax=ax)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Score")
    ax.set_title("SafeScope AI Measured Detection Performance (E1–E5)")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_dir / "e1_e5_prf1.png", dpi=160)
    plt.close(fig)

    print(f"Generated measured summary table at {md_path}")
    print(f"Generated chart at {out_dir / 'e1_e5_prf1.png'}")


if __name__ == "__main__":
    main()
