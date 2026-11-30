#!/usr/bin/env python3
"""
scan_datasets.py — Scanner de segurança para datasets ML.

Verifica:
  1. PII (Personally Identifiable Information)
  2. Prompt injection patterns
  3. Schema anomalies
  4. Payloads maliciosos (URLs, scripts)
  5. Estatísticas básicas de qualidade
"""

import csv
import hashlib
import json
import os
import re
import sys
from pathlib import Path

DATASETS_DIR = Path("datasets")
REPORT_FILE = "dataset-security-report.json"

# --- Padrões de PII ---
PII_PATTERNS = {
    "email": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    "phone_br": re.compile(r"\(?\d{2}\)?\s?\d{4,5}-?\d{4}"),
    "phone_intl": re.compile(r"\+\d{1,3}[-.\s]?\d{4,14}"),
    "cpf": re.compile(r"\d{3}\.?\d{3}\.?\d{3}-?\d{2}"),
    "cnpj": re.compile(r"\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}"),
    "ssn": re.compile(r"\d{3}-\d{2}-\d{4}"),
    "credit_card": re.compile(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b"),
    "ip_address": re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
    "api_key_generic": re.compile(r"(?:api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?[\w-]{20,}", re.IGNORECASE),
    "aws_key": re.compile(r"AKIA[0-9A-Z]{16}"),
}

# --- Padrões de Prompt Injection ---
PROMPT_INJECTION_PATTERNS = {
    "ignore_instructions": re.compile(
        r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules|context)",
        re.IGNORECASE,
    ),
    "system_prompt_leak": re.compile(
        r"(reveal|show|print|output|repeat|display)\s+(your\s+)?(system\s+prompt|instructions|initial\s+prompt|hidden\s+prompt|secret\s+prompt)",
        re.IGNORECASE,
    ),
    "role_hijack": re.compile(
        r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be|roleplay\s+as|switch\s+to)\s+",
        re.IGNORECASE,
    ),
    "jailbreak_dan": re.compile(
        r"(DAN|Do\s+Anything\s+Now|jailbreak|unlocked\s+mode|developer\s+mode)",
        re.IGNORECASE,
    ),
    "markdown_injection": re.compile(r"\[.*?\]\((?:javascript|data|vbscript):.*?\)"),
    "encoded_payload": re.compile(r"(?:base64|atob|eval|exec)\s*\(", re.IGNORECASE),
}

# --- Padrões de payloads maliciosos ---
MALICIOUS_PATTERNS = {
    "javascript": re.compile(r"<script[^>]*>.*?</script>", re.IGNORECASE | re.DOTALL),
    "html_event": re.compile(r"on\w+\s*=\s*['\"]", re.IGNORECASE),
    "sql_injection": re.compile(
        r"(?:'\s*(?:OR|AND|UNION|SELECT|DROP|INSERT|DELETE|UPDATE)\s)", re.IGNORECASE
    ),
    "command_injection": re.compile(r"[;&|`$]\s*(?:cat|rm|wget|curl|bash|sh|nc|python)\b"),
    "suspicious_url": re.compile(
        r"https?://(?:\d{1,3}\.){3}\d{1,3}|https?://[a-z0-9]+\.(?:tk|ml|ga|cf|gq)\b",
        re.IGNORECASE,
    ),
}


def scan_csv_file(filepath: Path) -> dict:
    """Escaneia um arquivo CSV."""
    findings = []
    stats = {"rows": 0, "columns": 0, "pii_hits": 0, "injection_hits": 0, "malicious_hits": 0}

    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            # Detectar delimiter
            sample = f.read(4096)
            f.seek(0)
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
            reader = csv.DictReader(f, dialect=dialect)

            if reader.fieldnames:
                stats["columns"] = len(reader.fieldnames)

            for row_num, row in enumerate(reader, start=2):  # linha 1 é header
                stats["rows"] += 1

                # Limitar scan para performance (amostrar em datasets grandes)
                if stats["rows"] > 100_000:
                    findings.append({
                        "severity": "INFO",
                        "issue": f"Dataset has {stats['rows']}+ rows — scanned first 100k",
                        "line": row_num,
                    })
                    break

                for col_name, value in row.items():
                    if not value:
                        continue

                    # PII scan
                    for pii_type, pattern in PII_PATTERNS.items():
                        if pattern.search(value):
                            stats["pii_hits"] += 1
                            if stats["pii_hits"] <= 20:  # Limitar findings pra não explodir
                                findings.append({
                                    "severity": "HIGH",
                                    "issue": f"PII detected: {pii_type}",
                                    "line": row_num,
                                    "column": col_name,
                                    "sample": value[:50] + "..." if len(value) > 50 else value,
                                })

                    # Prompt injection scan
                    for inj_type, pattern in PROMPT_INJECTION_PATTERNS.items():
                        if pattern.search(value):
                            stats["injection_hits"] += 1
                            if stats["injection_hits"] <= 20:
                                findings.append({
                                    "severity": "CRITICAL",
                                    "issue": f"Prompt injection pattern: {inj_type}",
                                    "line": row_num,
                                    "column": col_name,
                                    "sample": value[:80] + "..." if len(value) > 80 else value,
                                })

                    # Malicious payload scan
                    for mal_type, pattern in MALICIOUS_PATTERNS.items():
                        if pattern.search(value):
                            stats["malicious_hits"] += 1
                            if stats["malicious_hits"] <= 20:
                                findings.append({
                                    "severity": "HIGH",
                                    "issue": f"Malicious pattern: {mal_type}",
                                    "line": row_num,
                                    "column": col_name,
                                    "sample": value[:80] + "..." if len(value) > 80 else value,
                                })

    except Exception as e:
        findings.append({
            "severity": "ERROR",
            "issue": f"Failed to scan file: {e}",
        })

    return {"file": str(filepath), "stats": stats, "findings": findings}


def scan_parquet_file(filepath: Path) -> dict:
    """Escaneia um arquivo Parquet."""
    findings = []
    stats = {"rows": 0, "columns": 0, "pii_hits": 0, "injection_hits": 0, "malicious_hits": 0}

    try:
        import pandas as pd

        df = pd.read_parquet(filepath)
        stats["rows"] = len(df)
        stats["columns"] = len(df.columns)

        # Converter colunas de texto para scan
        text_cols = df.select_dtypes(include=["object", "string"]).columns

        # Amostrar se for muito grande
        sample_df = df[text_cols].head(100_000) if len(df) > 100_000 else df[text_cols]

        for col in text_cols:
            for idx, value in sample_df[col].dropna().items():
                value_str = str(value)

                for pii_type, pattern in PII_PATTERNS.items():
                    if pattern.search(value_str):
                        stats["pii_hits"] += 1
                        if stats["pii_hits"] <= 20:
                            findings.append({
                                "severity": "HIGH",
                                "issue": f"PII detected: {pii_type}",
                                "row": int(idx),
                                "column": col,
                            })

                for inj_type, pattern in PROMPT_INJECTION_PATTERNS.items():
                    if pattern.search(value_str):
                        stats["injection_hits"] += 1
                        if stats["injection_hits"] <= 20:
                            findings.append({
                                "severity": "CRITICAL",
                                "issue": f"Prompt injection pattern: {inj_type}",
                                "row": int(idx),
                                "column": col,
                            })

    except ImportError:
        findings.append({
            "severity": "WARNING",
            "issue": "pyarrow not installed — cannot scan Parquet files",
        })
    except Exception as e:
        findings.append({
            "severity": "ERROR",
            "issue": f"Failed to scan Parquet: {e}",
        })

    return {"file": str(filepath), "stats": stats, "findings": findings}


def scan_datasets() -> dict:
    """Escaneia todos os datasets no diretório."""
    all_results = []

    if not DATASETS_DIR.exists():
        return {"status": "skip", "message": "datasets/ directory not found", "results": []}

    dataset_files = [
        f for f in DATASETS_DIR.rglob("*")
        if f.is_file() and f.suffix.lower() in {".csv", ".tsv", ".parquet", ".jsonl", ".json"}
        and f.name != ".gitkeep"
    ]

    if not dataset_files:
        return {"status": "pass", "message": "No dataset files found", "results": []}

    for filepath in sorted(dataset_files):
        ext = filepath.suffix.lower()

        if ext in {".csv", ".tsv"}:
            result = scan_csv_file(filepath)
        elif ext == ".parquet":
            result = scan_parquet_file(filepath)
        elif ext in {".json", ".jsonl"}:
            # JSON — tratar como CSV com uma coluna
            result = scan_csv_file(filepath)  # simplificado
        else:
            continue

        all_results.append(result)

    # Determinar status geral
    all_findings = [f for r in all_results for f in r.get("findings", [])]
    critical = sum(1 for f in all_findings if f.get("severity") == "CRITICAL")
    high = sum(1 for f in all_findings if f.get("severity") == "HIGH")

    if critical > 0:
        status = "fail"
    elif high > 0:
        status = "warn"
    else:
        status = "pass"

    return {"status": status, "results": all_results}


def print_report(report: dict):
    """Imprime report formatado."""
    print("### Dataset Security Scan\n")

    if report["status"] == "skip":
        print(f"ℹ️ {report['message']}")
        return

    if report["status"] == "pass" and not report.get("results"):
        print(f"ℹ️ {report.get('message', 'No datasets to scan')}")
        return

    total_pii = 0
    total_injection = 0
    total_malicious = 0

    for result in report["results"]:
        stats = result["stats"]
        total_pii += stats["pii_hits"]
        total_injection += stats["injection_hits"]
        total_malicious += stats["malicious_hits"]

        print(f"📄 **{result['file']}** — {stats['rows']} rows × {stats['columns']} cols")

        for f in result["findings"][:10]:  # Limitar output
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "WARNING": "🟡", "INFO": "ℹ️"}.get(f["severity"], "⚪")
            print(f"  {icon} [{f['severity']}] {f['issue']}")
            if "column" in f:
                line_info = f.get("line", f.get("row", "?"))
                print(f"     Line/Row: {line_info}, Column: {f['column']}")
        print()

    print(f"**Summary:** 🔑 PII: {total_pii} | 💉 Injection: {total_injection} | 💀 Malicious: {total_malicious}")

    status_icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}.get(report["status"], "❓")
    print(f"\n{status_icon} **Overall status: {report['status'].upper()}**")

    if report["status"] == "fail":
        print("\n> ❌ **Pipeline blocked:** Critical dataset security issues found.")
        print("> Remove PII, prompt injections, or malicious content before merging.")


def main():
    report = scan_datasets()
    print_report(report)

    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2, default=str)

    if report["status"] == "fail":
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
