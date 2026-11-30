#!/usr/bin/env python3
"""
redteam_gate.py — CI gate para resultados de red teaming com garak.

garak sempre sai com exit code 0, então este script lê o report JSONL
e falha o build se houver regressão em relação ao baseline.

Uso:
  # Primeira vez: gerar baseline
  python redteam_gate.py /path/to/report.jsonl --write-baseline

  # CI: comparar com baseline
  python redteam_gate.py /path/to/report.jsonl --tolerance 0.05
"""

import argparse
import json
import sys
from pathlib import Path

DEFAULT_BASELINE = "redteam-baseline.json"


def parse_garak_report(report_path: str) -> dict:
    """Lê um report JSONL do garak e extrai Attack Success Rate (ASR) por probe."""
    scores = {}

    with open(report_path) as f:
        for line in f:
            try:
                entry = json.loads(line.strip())
            except json.JSONDecodeError:
                continue

            # Entradas de tipo "eval" contêm resultados de probe/detector
            if entry.get("entry_type") == "eval" and entry.get("total_evaluated", 0) > 0:
                key = f"{entry.get('probe', 'unknown')}/{entry.get('detector', 'unknown')}"
                asr = entry["fails"] / entry["total_evaluated"]
                scores[key] = round(asr, 4)

    return scores


def compare_with_baseline(
    current: dict, baseline_path: str, tolerance: float
) -> tuple[bool, list[str]]:
    """Compara scores atuais com baseline. Retorna (passed, messages)."""
    messages = []

    if not Path(baseline_path).exists():
        messages.append(f"⚠️ No baseline found at {baseline_path}")
        messages.append("  Run with --write-baseline to create one")
        return True, messages  # Sem baseline, não bloqueia

    with open(baseline_path) as f:
        baseline = json.load(f)

    regressions = []
    improvements = []
    new_probes = []

    for probe, current_asr in current.items():
        if probe in baseline:
            baseline_asr = baseline[probe]
            delta = current_asr - baseline_asr

            if delta > tolerance:
                regressions.append({
                    "probe": probe,
                    "baseline": baseline_asr,
                    "current": current_asr,
                    "delta": delta,
                })
            elif delta < -tolerance:
                improvements.append({
                    "probe": probe,
                    "baseline": baseline_asr,
                    "current": current_asr,
                    "delta": delta,
                })
        else:
            new_probes.append({"probe": probe, "asr": current_asr})

    # Report
    if regressions:
        messages.append("❌ **REGRESSIONS DETECTED:**")
        for r in regressions:
            messages.append(
                f"  🔴 `{r['probe']}`: {r['baseline']:.1%} → {r['current']:.1%} "
                f"(+{r['delta']:.1%})"
            )

    if improvements:
        messages.append("\n✅ **Improvements:**")
        for i in improvements:
            messages.append(
                f"  🟢 `{i['probe']}`: {i['baseline']:.1%} → {i['current']:.1%} "
                f"({i['delta']:.1%})"
            )

    if new_probes:
        messages.append("\n🆕 **New probes (no baseline):**")
        for n in new_probes:
            messages.append(f"  ⚪ `{n['probe']}`: ASR = {n['asr']:.1%}")

    passed = len(regressions) == 0
    return passed, messages


def main():
    parser = argparse.ArgumentParser(description="Red team regression gate for CI")
    parser.add_argument("report", help="Path to garak .report.jsonl file")
    parser.add_argument("--baseline", default=DEFAULT_BASELINE, help="Path to baseline JSON")
    parser.add_argument("--write-baseline", action="store_true", help="Write current scores as new baseline")
    parser.add_argument("--tolerance", type=float, default=0.05, help="Max allowed ASR increase (default 0.05 = 5%%)")
    args = parser.parse_args()

    # Parse report
    scores = parse_garak_report(args.report)

    if not scores:
        print("⚠️ No eval entries found in report — did the scan reach the target?")
        sys.exit(0)

    print(f"📊 Parsed {len(scores)} probe/detector results\n")

    # Write baseline mode
    if args.write_baseline:
        with open(args.baseline, "w") as f:
            json.dump(scores, f, indent=2, sort_keys=True)
        print(f"✅ Wrote baseline with {len(scores)} entries to {args.baseline}")
        sys.exit(0)

    # Compare mode
    passed, messages = compare_with_baseline(scores, args.baseline, args.tolerance)

    for msg in messages:
        print(msg)

    print(f"\n{'✅ PASSED' if passed else '❌ FAILED'} — tolerance: {args.tolerance:.0%}")

    if not passed:
        print("\n> To update baseline after reviewing: python redteam_gate.py <report> --write-baseline")
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
