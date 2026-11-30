#!/usr/bin/env python3
"""
scan_models.py — Scanner de segurança para artefatos de modelo ML.

Verifica:
  1. Formatos inseguros (pickle, joblib, dill, cloudpickle)
  2. Formato obrigatório (safetensors preferido)
  3. Integridade via SHA-256
  4. Tamanho anômalo de arquivos
"""

import hashlib
import json
import os
import sys
from pathlib import Path

# Extensões que indicam formatos inseguros (permitem execução arbitrária)
UNSAFE_EXTENSIONS = {
    ".pkl", ".pickle", ".joblib", ".dill", ".cloudpickle",
    ".npy",  # numpy pode conter pickled objects
}

# Extensões de risco moderado (podem conter pickle internamente)
RISKY_EXTENSIONS = {
    ".pt", ".pth", ".bin", ".ckpt",  # PyTorch/checkpoint (pickle por padrão)
    ".h5", ".hdf5",                   # Keras HDF5 (pode ter config insegura)
}

# Extensões seguras (formatos declarativos, sem execução de código)
SAFE_EXTENSIONS = {
    ".safetensors",  # HuggingFace safetensors — recomendado
    ".onnx",         # ONNX — cross-framework, sem execução
    ".tflite",       # TFLite — deploy, sem execução
}

# Tamanho máximo aceitável para um modelo (em bytes) — ajuste conforme necessário
MAX_MODEL_SIZE_GB = 10

MODELS_DIR = Path("models")
REPORT_FILE = "model-security-report.json"


def sha256_file(filepath: Path) -> str:
    """Calcula SHA-256 de um arquivo."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_models() -> dict:
    """Escaneia o diretório de modelos e retorna report."""
    findings = []
    model_hashes = {}
    stats = {
        "total_files": 0,
        "unsafe_files": 0,
        "risky_files": 0,
        "safe_files": 0,
        "unknown_files": 0,
    }

    if not MODELS_DIR.exists():
        return {"status": "skip", "message": "models/ directory not found", "findings": [], "stats": stats}

    model_files = [f for f in MODELS_DIR.rglob("*") if f.is_file() and f.name != ".gitkeep"]

    if not model_files:
        return {"status": "pass", "message": "No model files found", "findings": [], "stats": stats}

    for filepath in sorted(model_files):
        stats["total_files"] += 1
        ext = filepath.suffix.lower()
        size_mb = filepath.stat().st_size / (1024 * 1024)

        # Calcular hash para integridade
        file_hash = sha256_file(filepath)
        model_hashes[str(filepath)] = file_hash

        # Verificar formato inseguro
        if ext in UNSAFE_EXTENSIONS:
            stats["unsafe_files"] += 1
            findings.append({
                "severity": "CRITICAL",
                "file": str(filepath),
                "issue": f"Unsafe serialization format: {ext}",
                "detail": (
                    f"The file uses {ext} format which allows arbitrary code execution "
                    f"during deserialization. Convert to .safetensors or .onnx format."
                ),
                "sha256": file_hash,
                "size_mb": round(size_mb, 2),
            })

        elif ext in RISKY_EXTENSIONS:
            stats["risky_files"] += 1
            findings.append({
                "severity": "HIGH",
                "file": str(filepath),
                "issue": f"Risky serialization format: {ext}",
                "detail": (
                    f"The file uses {ext} format which may internally use pickle. "
                    f"Scan with ModelScan and consider converting to .safetensors."
                ),
                "sha256": file_hash,
                "size_mb": round(size_mb, 2),
            })

        elif ext in SAFE_EXTENSIONS:
            stats["safe_files"] += 1

        else:
            stats["unknown_files"] += 1

        # Verificar tamanho anômalo
        size_gb = size_mb / 1024
        if size_gb > MAX_MODEL_SIZE_GB:
            findings.append({
                "severity": "WARNING",
                "file": str(filepath),
                "issue": f"Unusually large model file: {size_gb:.1f} GB",
                "detail": f"File exceeds {MAX_MODEL_SIZE_GB} GB threshold. Verify this is expected.",
                "sha256": file_hash,
                "size_mb": round(size_mb, 2),
            })

    # Determinar status
    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high_count = sum(1 for f in findings if f["severity"] == "HIGH")

    if critical_count > 0:
        status = "fail"
    elif high_count > 0:
        status = "warn"
    else:
        status = "pass"

    return {
        "status": status,
        "stats": stats,
        "findings": findings,
        "hashes": model_hashes,
    }


def print_report(report: dict):
    """Imprime report formatado para console/CI."""
    print("### Model Security Scan\n")

    if report["status"] == "skip":
        print(f"ℹ️ {report['message']}")
        return

    stats = report["stats"]
    print(f"📁 **Files scanned:** {stats['total_files']}")
    print(f"✅ Safe: {stats['safe_files']} | ⚠️ Risky: {stats['risky_files']} | "
          f"❌ Unsafe: {stats['unsafe_files']} | ❓ Unknown: {stats['unknown_files']}\n")

    if not report["findings"]:
        print("✅ **No security issues found in model files**")
    else:
        for f in report["findings"]:
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "WARNING": "🟡"}.get(f["severity"], "⚪")
            print(f"{icon} **[{f['severity']}]** `{f['file']}`")
            print(f"   {f['issue']}")
            print(f"   {f['detail']}")
            if "sha256" in f:
                print(f"   SHA-256: `{f['sha256'][:16]}...`")
            print()

    # Status final
    status_icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}.get(report["status"], "❓")
    print(f"\n{status_icon} **Overall status: {report['status'].upper()}**")

    if report["status"] == "fail":
        print("\n> ❌ **Pipeline blocked:** Critical model security issues found.")
        print("> Convert unsafe formats to `.safetensors` or `.onnx` before merging.")


def main():
    report = scan_models()
    print_report(report)

    # Salvar report JSON
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2)

    # Exit code baseado no status
    if report["status"] == "fail":
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
