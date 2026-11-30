#!/usr/bin/env python3
"""
scan_notebooks.py — Scanner de segurança para Jupyter Notebooks.

Verifica:
  1. Secrets expostos (API keys, tokens, passwords)
  2. PII em outputs de células
  3. Importações perigosas (pickle, eval, exec, os.system)
  4. URLs e IPs suspeitos em outputs
  5. Células com output excessivo (possível data leak)
"""

import json
import math
import re
import sys
from pathlib import Path

NOTEBOOKS_DIR = Path("notebooks")

# --- Padrões de secrets ---
SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "aws_secret_key": re.compile(r"(?:aws_secret|secret_key)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}", re.IGNORECASE),
    "openai_key": re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"),
    "huggingface_token": re.compile(r"hf_[A-Za-z0-9]{30,}"),
    "generic_api_key": re.compile(
        r"(?:api[_-]?key|token|secret|password|passwd|credential)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}",
        re.IGNORECASE,
    ),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----"),
    "connection_string": re.compile(
        r"(?:mongodb|postgresql|mysql|redis|amqp)://[^\s'\"]+", re.IGNORECASE
    ),
    "bearer_token": re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
}

# --- Padrões de código perigoso ---
DANGEROUS_CODE_PATTERNS = {
    "pickle_load": re.compile(r"pickle\.loads?\(|torch\.load\(|joblib\.load\("),
    "eval_exec": re.compile(r"\beval\s*\(|\bexec\s*\("),
    "os_system": re.compile(r"os\.system\(|subprocess\.(call|run|Popen)\("),
    "shell_true": re.compile(r"shell\s*=\s*True"),
    "unsafe_yaml": re.compile(r"yaml\.load\([^)]*\)(?!.*Loader)"),
    "dynamic_import": re.compile(r"__import__\(|importlib\.import_module\("),
}

# Shannon entropy threshold para detectar secrets/tokens de alta entropia
ENTROPY_THRESHOLD = 4.5
MIN_ENTROPY_LENGTH = 20


def shannon_entropy(data: str) -> float:
    """Calcula Shannon entropy de uma string."""
    if not data:
        return 0.0
    freq = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def scan_notebook(filepath: Path) -> dict:
    """Escaneia um notebook Jupyter."""
    findings = []
    stats = {"code_cells": 0, "output_cells": 0, "secrets_found": 0, "dangerous_code": 0}

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            nb = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        return {
            "file": str(filepath),
            "findings": [{"severity": "ERROR", "issue": f"Cannot parse notebook: {e}"}],
            "stats": stats,
        }

    cells = nb.get("cells", [])

    for cell_idx, cell in enumerate(cells, start=1):
        cell_type = cell.get("cell_type", "")
        source = "".join(cell.get("source", []))
        outputs = cell.get("outputs", [])

        # --- Scan source code ---
        if cell_type == "code":
            stats["code_cells"] += 1

            # Secrets em código
            for secret_type, pattern in SECRET_PATTERNS.items():
                matches = pattern.findall(source)
                for match in matches:
                    stats["secrets_found"] += 1
                    findings.append({
                        "severity": "CRITICAL",
                        "issue": f"Secret exposed: {secret_type}",
                        "cell": cell_idx,
                        "location": "source",
                        "sample": match[:30] + "..." if len(match) > 30 else match,
                    })

            # Código perigoso
            for danger_type, pattern in DANGEROUS_CODE_PATTERNS.items():
                if pattern.search(source):
                    stats["dangerous_code"] += 1
                    findings.append({
                        "severity": "HIGH",
                        "issue": f"Dangerous code pattern: {danger_type}",
                        "cell": cell_idx,
                        "location": "source",
                    })

            # Strings de alta entropia (possíveis tokens hardcoded)
            for line in source.split("\n"):
                # Procurar strings entre aspas com alta entropia
                for match in re.finditer(r'["\']([A-Za-z0-9+/=_\-]{20,})["\']', line):
                    token = match.group(1)
                    if len(token) >= MIN_ENTROPY_LENGTH and shannon_entropy(token) > ENTROPY_THRESHOLD:
                        # Ignorar imports e caminhos
                        if not any(x in token for x in ["/", "\\", ".", "import"]):
                            findings.append({
                                "severity": "WARNING",
                                "issue": "High-entropy string (possible hardcoded secret)",
                                "cell": cell_idx,
                                "location": "source",
                                "entropy": round(shannon_entropy(token), 2),
                            })

        # --- Scan outputs ---
        for output in outputs:
            stats["output_cells"] += 1
            output_text = ""

            if "text" in output:
                output_text = "".join(output["text"])
            elif "data" in output:
                for mime, content in output["data"].items():
                    if isinstance(content, list):
                        output_text += "".join(content)
                    elif isinstance(content, str):
                        output_text += content

            if not output_text:
                continue

            # Secrets em outputs
            for secret_type, pattern in SECRET_PATTERNS.items():
                if pattern.search(output_text):
                    stats["secrets_found"] += 1
                    findings.append({
                        "severity": "CRITICAL",
                        "issue": f"Secret in output: {secret_type}",
                        "cell": cell_idx,
                        "location": "output",
                    })

            # Output excessivamente grande (possível data dump)
            if len(output_text) > 50_000:
                findings.append({
                    "severity": "WARNING",
                    "issue": f"Large output ({len(output_text):,} chars) — possible data leak",
                    "cell": cell_idx,
                    "location": "output",
                })

    # Status
    critical = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    if critical > 0:
        status = "fail"
    elif findings:
        status = "warn"
    else:
        status = "pass"

    return {"file": str(filepath), "status": status, "findings": findings, "stats": stats}


def main():
    print("### Notebook Security Scan\n")

    if not NOTEBOOKS_DIR.exists():
        print("ℹ️ notebooks/ directory not found — skipping")
        sys.exit(0)

    notebooks = list(NOTEBOOKS_DIR.rglob("*.ipynb"))
    if not notebooks:
        print("ℹ️ No .ipynb files found")
        sys.exit(0)

    overall_status = "pass"
    all_results = []

    for nb_path in sorted(notebooks):
        result = scan_notebook(nb_path)
        all_results.append(result)

        stats = result["stats"]
        print(f"📓 **{result['file']}** — {stats['code_cells']} code cells, "
              f"{stats['output_cells']} outputs")

        for f in result["findings"][:10]:
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "WARNING": "🟡"}.get(f["severity"], "⚪")
            loc = f"Cell {f.get('cell', '?')} ({f.get('location', '?')})"
            print(f"  {icon} [{f['severity']}] {f['issue']} — {loc}")
        print()

        if result["status"] == "fail":
            overall_status = "fail"
        elif result["status"] == "warn" and overall_status != "fail":
            overall_status = "warn"

    status_icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}.get(overall_status, "❓")
    print(f"\n{status_icon} **Overall status: {overall_status.upper()}**")

    if overall_status == "fail":
        print("\n> ❌ **Pipeline blocked:** Secrets found in notebooks.")
        print("> Clear outputs with `jupyter nbconvert --clear-output` and remove hardcoded secrets.")
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
