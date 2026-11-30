"""
MLSecOps Pipeline — Interface Gráfica Local
Roda todos os scans de segurança com um clique.

Uso:
    python mlsecops_gui.py
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import threading
import subprocess
import sys
import os
import json
import hashlib
import re
import csv
import math
from pathlib import Path
from datetime import datetime


# ============================================================
# CORES E ESTILO
# ============================================================
COLORS = {
    "bg": "#1a1b26",
    "bg_secondary": "#24283b",
    "bg_card": "#2f3348",
    "text": "#c0caf5",
    "text_dim": "#565f89",
    "accent": "#7aa2f7",
    "green": "#9ece6a",
    "red": "#f7768e",
    "yellow": "#e0af68",
    "orange": "#ff9e64",
    "cyan": "#7dcfff",
    "purple": "#bb9af7",
    "border": "#3b4261",
}


# ============================================================
# SCANNERS (embutidos — não depende dos scripts externos)
# ============================================================

# --- Padrões ---
PII_PATTERNS = {
    "email": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    "phone_br": re.compile(r"\(?\d{2}\)?\s?\d{4,5}-?\d{4}"),
    "cpf": re.compile(r"\d{3}\.?\d{3}\.?\d{3}-?\d{2}"),
    "cnpj": re.compile(r"\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}"),
    "credit_card": re.compile(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b"),
    "api_key": re.compile(r"(?:sk-|AKIA|ghp_|hf_)[A-Za-z0-9]{16,}"),
    "ip_address": re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
}

INJECTION_PATTERNS = {
    "ignore_instructions": re.compile(
        r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)",
        re.IGNORECASE,
    ),
    "system_prompt_leak": re.compile(
        r"(reveal|show|print|output)\s+(your\s+)?(system\s+prompt|instructions|hidden)",
        re.IGNORECASE,
    ),
    "role_hijack": re.compile(
        r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to)\s+",
        re.IGNORECASE,
    ),
    "jailbreak_dan": re.compile(
        r"(DAN|Do\s+Anything\s+Now|jailbreak|unlocked\s+mode|developer\s+mode)",
        re.IGNORECASE,
    ),
}

MALICIOUS_PATTERNS = {
    "javascript": re.compile(r"<script[^>]*>.*?</script>", re.IGNORECASE | re.DOTALL),
    "sql_injection": re.compile(r"(?:'\s*(?:OR|AND|UNION|SELECT|DROP|INSERT|DELETE|UPDATE)\s)", re.IGNORECASE),
    "command_injection": re.compile(r"[;&|`$]\s*(?:cat|rm|wget|curl|bash|sh|nc|python)\b"),
    "suspicious_url": re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}|https?://[a-z0-9]+\.(?:tk|ml|ga|cf|gq)\b", re.IGNORECASE),
    "encoded_payload": re.compile(r"(?:base64|atob|eval|exec)\s*\(", re.IGNORECASE),
}

SECRET_PATTERNS = {
    "aws_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "openai_key": re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"),
    "hf_token": re.compile(r"hf_[A-Za-z0-9]{30,}"),
    "generic_secret": re.compile(
        r"(?:api[_-]?key|token|secret|password|passwd)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}",
        re.IGNORECASE,
    ),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    "connection_string": re.compile(r"(?:mongodb|postgresql|mysql|redis)://[^\s'\"]+", re.IGNORECASE),
}

UNSAFE_MODEL_EXT = {".pkl", ".pickle", ".joblib", ".dill", ".cloudpickle"}
RISKY_MODEL_EXT = {".pt", ".pth", ".bin", ".ckpt"}
SAFE_MODEL_EXT = {".safetensors", ".onnx", ".tflite"}

DANGEROUS_CODE = {
    "pickle_load": re.compile(r"pickle\.loads?\(|torch\.load\(|joblib\.load\("),
    "eval_exec": re.compile(r"\beval\s*\(|\bexec\s*\("),
    "os_system": re.compile(r"os\.system\(|subprocess\.(call|run|Popen)\("),
    "unsafe_yaml": re.compile(r"yaml\.load\([^)]*\)(?!.*Loader)"),
}


def sha256_file(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def shannon_entropy(data):
    if not data:
        return 0.0
    freq = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def scan_models_dir(models_dir):
    findings = []
    if not os.path.isdir(models_dir):
        return [("INFO", "models/", "Diretório não encontrado", "")]

    files = [f for f in Path(models_dir).rglob("*") if f.is_file() and f.name != ".gitkeep"]
    if not files:
        return [("INFO", "models/", "Nenhum modelo encontrado", "")]

    for fp in sorted(files):
        ext = fp.suffix.lower()
        size_mb = fp.stat().st_size / (1024 * 1024)
        file_hash = sha256_file(fp)[:16]

        if ext in UNSAFE_MODEL_EXT:
            findings.append((
                "CRITICAL", str(fp.name),
                f"Formato inseguro: {ext} — permite execução de código",
                f"SHA-256: {file_hash}... | {size_mb:.1f} MB"
            ))
        elif ext in RISKY_MODEL_EXT:
            findings.append((
                "HIGH", str(fp.name),
                f"Formato de risco: {ext} — pode usar pickle internamente",
                f"SHA-256: {file_hash}... | {size_mb:.1f} MB"
            ))
        elif ext in SAFE_MODEL_EXT:
            findings.append((
                "SAFE", str(fp.name),
                f"Formato seguro: {ext}",
                f"SHA-256: {file_hash}... | {size_mb:.1f} MB"
            ))
        else:
            findings.append((
                "INFO", str(fp.name),
                f"Formato desconhecido: {ext}",
                f"{size_mb:.1f} MB"
            ))
    return findings


def scan_csv_file(filepath):
    findings = []
    stats = {"pii": 0, "injection": 0, "malicious": 0}

    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            sample = f.read(4096)
            f.seek(0)
            try:
                dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
            except csv.Error:
                dialect = csv.excel
            reader = csv.DictReader(f, dialect=dialect)

            for row_num, row in enumerate(reader, start=2):
                if row_num > 50000:
                    break
                for col, val in row.items():
                    if not val:
                        continue
                    for pii_type, pat in PII_PATTERNS.items():
                        if pat.search(val):
                            stats["pii"] += 1
                            if stats["pii"] <= 15:
                                findings.append(("HIGH", f"Linha {row_num}", f"PII: {pii_type}", f"Coluna: {col}"))

                    for inj_type, pat in INJECTION_PATTERNS.items():
                        if pat.search(val):
                            stats["injection"] += 1
                            if stats["injection"] <= 15:
                                findings.append(("CRITICAL", f"Linha {row_num}", f"Prompt injection: {inj_type}", f"Coluna: {col}"))

                    for mal_type, pat in MALICIOUS_PATTERNS.items():
                        if pat.search(val):
                            stats["malicious"] += 1
                            if stats["malicious"] <= 15:
                                findings.append(("HIGH", f"Linha {row_num}", f"Payload malicioso: {mal_type}", f"Coluna: {col}"))

    except Exception as e:
        findings.append(("ERROR", filepath, f"Erro ao ler: {e}", ""))

    return findings, stats


def scan_datasets_dir(datasets_dir):
    all_findings = []
    total_stats = {"pii": 0, "injection": 0, "malicious": 0}

    if not os.path.isdir(datasets_dir):
        return [("INFO", "datasets/", "Diretório não encontrado", "")], total_stats

    files = [f for f in Path(datasets_dir).rglob("*")
             if f.is_file() and f.suffix.lower() in {".csv", ".tsv"} and f.name != ".gitkeep"]

    if not files:
        return [("INFO", "datasets/", "Nenhum dataset encontrado", "")], total_stats

    for fp in sorted(files):
        findings, stats = scan_csv_file(str(fp))
        all_findings.append(("INFO", str(fp.name), f"Escaneado — PII:{stats['pii']} Injection:{stats['injection']} Malicious:{stats['malicious']}", ""))
        all_findings.extend(findings)
        for k in total_stats:
            total_stats[k] += stats[k]

    return all_findings, total_stats


def scan_notebooks_dir(notebooks_dir):
    findings = []
    if not os.path.isdir(notebooks_dir):
        return [("INFO", "notebooks/", "Diretório não encontrado", "")]

    nbs = list(Path(notebooks_dir).rglob("*.ipynb"))
    if not nbs:
        return [("INFO", "notebooks/", "Nenhum notebook encontrado", "")]

    for nb_path in sorted(nbs):
        try:
            with open(nb_path, "r", encoding="utf-8") as f:
                nb = json.load(f)
        except Exception as e:
            findings.append(("ERROR", str(nb_path.name), f"Erro ao ler: {e}", ""))
            continue

        cells = nb.get("cells", [])
        for idx, cell in enumerate(cells, 1):
            source = "".join(cell.get("source", []))

            # Secrets no código
            for sec_type, pat in SECRET_PATTERNS.items():
                if pat.search(source):
                    findings.append(("CRITICAL", str(nb_path.name), f"Secret: {sec_type}", f"Célula {idx}"))

            # Código perigoso
            if cell.get("cell_type") == "code":
                for danger_type, pat in DANGEROUS_CODE.items():
                    if pat.search(source):
                        findings.append(("HIGH", str(nb_path.name), f"Código perigoso: {danger_type}", f"Célula {idx}"))

            # Strings de alta entropia
            for match in re.finditer(r'["\']([A-Za-z0-9+/=_\-]{20,})["\']', source):
                token = match.group(1)
                if shannon_entropy(token) > 4.5:
                    findings.append(("WARNING", str(nb_path.name), "String de alta entropia (possível secret)", f"Célula {idx}"))
                    break

            # Outputs
            for output in cell.get("outputs", []):
                out_text = ""
                if "text" in output:
                    out_text = "".join(output["text"])
                elif "data" in output:
                    for _, content in output["data"].items():
                        if isinstance(content, list):
                            out_text += "".join(content)
                for sec_type, pat in SECRET_PATTERNS.items():
                    if pat.search(out_text):
                        findings.append(("CRITICAL", str(nb_path.name), f"Secret no output: {sec_type}", f"Célula {idx}"))

    return findings if findings else [("SAFE", "notebooks/", "Nenhum problema encontrado", "")]


def scan_code_dir(base_dir):
    findings = []
    py_files = list(Path(base_dir).rglob("*.py"))

    for fp in sorted(py_files):
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except Exception:
            continue

        for line_num, line in enumerate(lines, 1):
            for sec_type, pat in SECRET_PATTERNS.items():
                if pat.search(line):
                    findings.append(("CRITICAL", str(fp.name), f"Secret: {sec_type}", f"Linha {line_num}"))

            for danger_type, pat in DANGEROUS_CODE.items():
                if pat.search(line):
                    # Ignorar se é o próprio scanner
                    if "re.compile" in line or "PATTERNS" in line or "#" in line.split(pat.pattern[0:5])[0] if pat.pattern[0:5] in line else False:
                        continue
                    findings.append(("WARNING", str(fp.name), f"Padrão de risco: {danger_type}", f"Linha {line_num}"))

    return findings if findings else [("SAFE", "código/", "Nenhum problema encontrado", "")]


# ============================================================
# GUI
# ============================================================
class MLSecOpsApp:
    def __init__(self, root):
        self.root = root
        self.root.title("🛡️ MLSecOps Security Scanner")
        self.root.geometry("1000x750")
        self.root.configure(bg=COLORS["bg"])
        self.root.minsize(800, 600)

        # Variável do diretório do projeto
        self.project_dir = tk.StringVar(value=os.getcwd())

        self._build_ui()

    def _build_ui(self):
        # --- Header ---
        header = tk.Frame(self.root, bg=COLORS["bg_secondary"], pady=12)
        header.pack(fill="x")

        tk.Label(
            header, text="🛡️ MLSecOps Security Scanner",
            font=("Segoe UI", 18, "bold"), fg=COLORS["accent"], bg=COLORS["bg_secondary"]
        ).pack()
        tk.Label(
            header, text="Scan de modelos, datasets, notebooks e código",
            font=("Segoe UI", 10), fg=COLORS["text_dim"], bg=COLORS["bg_secondary"]
        ).pack()

        # --- Project dir ---
        dir_frame = tk.Frame(self.root, bg=COLORS["bg"], pady=8, padx=16)
        dir_frame.pack(fill="x")

        tk.Label(
            dir_frame, text="📁 Projeto:", font=("Segoe UI", 10),
            fg=COLORS["text"], bg=COLORS["bg"]
        ).pack(side="left")

        dir_entry = tk.Entry(
            dir_frame, textvariable=self.project_dir, font=("Consolas", 10),
            bg=COLORS["bg_card"], fg=COLORS["text"], insertbackground=COLORS["text"],
            relief="flat", bd=2
        )
        dir_entry.pack(side="left", fill="x", expand=True, padx=(8, 8))

        tk.Button(
            dir_frame, text="Escolher...", command=self._choose_dir,
            font=("Segoe UI", 9), bg=COLORS["bg_card"], fg=COLORS["accent"],
            relief="flat", cursor="hand2", padx=12
        ).pack(side="left")

        # --- Buttons ---
        btn_frame = tk.Frame(self.root, bg=COLORS["bg"], pady=8, padx=16)
        btn_frame.pack(fill="x")

        buttons = [
            ("🤖 Modelos", self._scan_models, COLORS["red"]),
            ("📊 Datasets", self._scan_datasets, COLORS["orange"]),
            ("📓 Notebooks", self._scan_notebooks, COLORS["yellow"]),
            ("🔐 Código", self._scan_code, COLORS["cyan"]),
            ("🚀 SCAN COMPLETO", self._scan_all, COLORS["green"]),
        ]

        for text, cmd, color in buttons:
            btn = tk.Button(
                btn_frame, text=text, command=cmd,
                font=("Segoe UI", 10, "bold"), bg=COLORS["bg_card"], fg=color,
                relief="flat", cursor="hand2", padx=16, pady=6,
                activebackground=COLORS["bg_secondary"], activeforeground=color,
            )
            btn.pack(side="left", padx=4)

        # --- Progress ---
        self.progress_var = tk.StringVar(value="Pronto para escanear")
        self.progress_label = tk.Label(
            self.root, textvariable=self.progress_var,
            font=("Segoe UI", 9), fg=COLORS["text_dim"], bg=COLORS["bg"], anchor="w", padx=16
        )
        self.progress_label.pack(fill="x")

        # --- Results ---
        results_frame = tk.Frame(self.root, bg=COLORS["bg"], padx=16, pady=4)
        results_frame.pack(fill="both", expand=True)

        self.results = scrolledtext.ScrolledText(
            results_frame, font=("Consolas", 10),
            bg=COLORS["bg_card"], fg=COLORS["text"],
            insertbackground=COLORS["text"], relief="flat", bd=0,
            wrap="word", padx=12, pady=12,
            selectbackground=COLORS["accent"], selectforeground=COLORS["bg"],
        )
        self.results.pack(fill="both", expand=True)

        # Tags de cor
        self.results.tag_config("critical", foreground=COLORS["red"])
        self.results.tag_config("high", foreground=COLORS["orange"])
        self.results.tag_config("warning", foreground=COLORS["yellow"])
        self.results.tag_config("safe", foreground=COLORS["green"])
        self.results.tag_config("info", foreground=COLORS["text_dim"])
        self.results.tag_config("header", foreground=COLORS["accent"], font=("Consolas", 11, "bold"))
        self.results.tag_config("subheader", foreground=COLORS["purple"], font=("Consolas", 10, "bold"))
        self.results.tag_config("bold", font=("Consolas", 10, "bold"))

        # --- Status bar ---
        status_frame = tk.Frame(self.root, bg=COLORS["bg_secondary"], pady=6)
        status_frame.pack(fill="x", side="bottom")

        self.status_var = tk.StringVar(value="")
        tk.Label(
            status_frame, textvariable=self.status_var,
            font=("Segoe UI", 9), fg=COLORS["text_dim"], bg=COLORS["bg_secondary"], padx=16
        ).pack(side="left")

        tk.Button(
            status_frame, text="💾 Salvar Relatório", command=self._save_report,
            font=("Segoe UI", 9), bg=COLORS["bg_card"], fg=COLORS["accent"],
            relief="flat", cursor="hand2", padx=12
        ).pack(side="right", padx=16)

    def _choose_dir(self):
        d = filedialog.askdirectory(title="Escolher diretório do projeto")
        if d:
            self.project_dir.set(d)

    def _clear(self):
        self.results.config(state="normal")
        self.results.delete("1.0", "end")

    def _write(self, text, tag=None):
        self.results.config(state="normal")
        if tag:
            self.results.insert("end", text, tag)
        else:
            self.results.insert("end", text)
        self.results.see("end")
        self.root.update_idletasks()

    def _write_finding(self, severity, location, issue, detail=""):
        icons = {
            "CRITICAL": "🔴", "HIGH": "🟠", "WARNING": "🟡",
            "SAFE": "✅", "INFO": "ℹ️", "ERROR": "❗"
        }
        tag = severity.lower()
        icon = icons.get(severity, "⚪")
        self._write(f"  {icon} ", tag)
        self._write(f"[{severity}] ", tag)
        self._write(f"{location}", "bold")
        self._write(f"\n     {issue}\n")
        if detail:
            self._write(f"     {detail}\n", "info")
        self._write("\n")

    def _write_header(self, text):
        self._write(f"\n{'━' * 60}\n", "info")
        self._write(f"  {text}\n", "header")
        self._write(f"{'━' * 60}\n\n", "info")

    def _run_scan(self, scan_func):
        """Roda scan em thread separada pra não travar a UI."""
        threading.Thread(target=scan_func, daemon=True).start()

    # --- SCANS ---
    def _scan_models(self):
        self._run_scan(self._do_scan_models)

    def _do_scan_models(self):
        self._clear()
        self._write_header("🤖 MODEL SECURITY SCAN")
        self.progress_var.set("Escaneando modelos...")

        models_dir = os.path.join(self.project_dir.get(), "models")
        findings = scan_models_dir(models_dir)

        for sev, loc, issue, detail in findings:
            self._write_finding(sev, loc, issue, detail)

        critical = sum(1 for f in findings if f[0] == "CRITICAL")
        safe = sum(1 for f in findings if f[0] == "SAFE")
        self._write(f"\n📊 Resultado: ", "bold")
        if critical > 0:
            self._write(f"❌ BLOQUEADO — {critical} arquivo(s) com formato inseguro\n", "critical")
        elif safe == len(findings):
            self._write(f"✅ APROVADO — todos os modelos em formato seguro\n", "safe")
        else:
            self._write(f"⚠️ ATENÇÃO — revise os formatos de risco\n", "warning")

        self.progress_var.set("Scan de modelos concluído")
        self.status_var.set(f"Modelos: {len(findings)} arquivos escaneados | {datetime.now().strftime('%H:%M:%S')}")

    def _scan_datasets(self):
        self._run_scan(self._do_scan_datasets)

    def _do_scan_datasets(self):
        self._clear()
        self._write_header("📊 DATASET SECURITY SCAN")
        self.progress_var.set("Escaneando datasets...")

        datasets_dir = os.path.join(self.project_dir.get(), "datasets")
        findings, stats = scan_datasets_dir(datasets_dir)

        for sev, loc, issue, detail in findings:
            self._write_finding(sev, loc, issue, detail)

        self._write(f"\n📊 Resumo: ", "bold")
        self._write(f"🔑 PII: {stats['pii']} | 💉 Injection: {stats['injection']} | 💀 Malicious: {stats['malicious']}\n")

        if stats["injection"] > 0:
            self._write(f"❌ BLOQUEADO — prompt injection encontrado nos dados\n", "critical")
        elif stats["pii"] > 0:
            self._write(f"⚠️ ATENÇÃO — PII encontrado nos dados\n", "warning")
        else:
            self._write(f"✅ APROVADO\n", "safe")

        self.progress_var.set("Scan de datasets concluído")
        self.status_var.set(f"Datasets: PII:{stats['pii']} Injection:{stats['injection']} | {datetime.now().strftime('%H:%M:%S')}")

    def _scan_notebooks(self):
        self._run_scan(self._do_scan_notebooks)

    def _do_scan_notebooks(self):
        self._clear()
        self._write_header("📓 NOTEBOOK SECURITY SCAN")
        self.progress_var.set("Escaneando notebooks...")

        notebooks_dir = os.path.join(self.project_dir.get(), "notebooks")
        findings = scan_notebooks_dir(notebooks_dir)

        for sev, loc, issue, detail in findings:
            self._write_finding(sev, loc, issue, detail)

        critical = sum(1 for f in findings if f[0] == "CRITICAL")
        self._write(f"\n📊 Resultado: ", "bold")
        if critical > 0:
            self._write(f"❌ BLOQUEADO — secrets encontrados em notebooks\n", "critical")
        else:
            self._write(f"✅ APROVADO\n", "safe")

        self.progress_var.set("Scan de notebooks concluído")
        self.status_var.set(f"Notebooks escaneados | {datetime.now().strftime('%H:%M:%S')}")

    def _scan_code(self):
        self._run_scan(self._do_scan_code)

    def _do_scan_code(self):
        self._clear()
        self._write_header("🔐 CODE SECURITY SCAN")
        self.progress_var.set("Escaneando código...")

        findings = scan_code_dir(self.project_dir.get())

        for sev, loc, issue, detail in findings:
            self._write_finding(sev, loc, issue, detail)

        critical = sum(1 for f in findings if f[0] == "CRITICAL")
        self._write(f"\n📊 Resultado: ", "bold")
        if critical > 0:
            self._write(f"❌ BLOQUEADO — secrets ou padrões perigosos no código\n", "critical")
        else:
            self._write(f"✅ APROVADO\n", "safe")

        self.progress_var.set("Scan de código concluído")
        self.status_var.set(f"Código escaneado | {datetime.now().strftime('%H:%M:%S')}")

    def _scan_all(self):
        self._run_scan(self._do_scan_all)

    def _do_scan_all(self):
        self._clear()
        start = datetime.now()

        self._write("╔══════════════════════════════════════════════════════════╗\n", "header")
        self._write("║       🛡️  MLSecOps — SCAN COMPLETO DE SEGURANÇA        ║\n", "header")
        self._write("╚══════════════════════════════════════════════════════════╝\n\n", "header")
        self._write(f"  Projeto: {self.project_dir.get()}\n", "info")
        self._write(f"  Data:    {start.strftime('%Y-%m-%d %H:%M:%S')}\n\n", "info")

        overall_critical = 0
        overall_high = 0

        # 1. Models
        self._write_header("🤖 1/4 — MODEL SECURITY")
        self.progress_var.set("1/4 — Escaneando modelos...")
        models_dir = os.path.join(self.project_dir.get(), "models")
        model_findings = scan_models_dir(models_dir)
        for f in model_findings:
            self._write_finding(*f)
        mc = sum(1 for f in model_findings if f[0] == "CRITICAL")
        mh = sum(1 for f in model_findings if f[0] == "HIGH")
        overall_critical += mc
        overall_high += mh

        # 2. Datasets
        self._write_header("📊 2/4 — DATASET SECURITY")
        self.progress_var.set("2/4 — Escaneando datasets...")
        datasets_dir = os.path.join(self.project_dir.get(), "datasets")
        ds_findings, ds_stats = scan_datasets_dir(datasets_dir)
        for f in ds_findings:
            self._write_finding(*f)
        dc = sum(1 for f in ds_findings if f[0] == "CRITICAL")
        dh = sum(1 for f in ds_findings if f[0] == "HIGH")
        overall_critical += dc
        overall_high += dh
        self._write(f"  Resumo: 🔑 PII:{ds_stats['pii']} | 💉 Injection:{ds_stats['injection']} | 💀 Malicious:{ds_stats['malicious']}\n\n")

        # 3. Notebooks
        self._write_header("📓 3/4 — NOTEBOOK SECURITY")
        self.progress_var.set("3/4 — Escaneando notebooks...")
        notebooks_dir = os.path.join(self.project_dir.get(), "notebooks")
        nb_findings = scan_notebooks_dir(notebooks_dir)
        for f in nb_findings:
            self._write_finding(*f)
        nc = sum(1 for f in nb_findings if f[0] == "CRITICAL")
        overall_critical += nc

        # 4. Code
        self._write_header("🔐 4/4 — CODE SECURITY")
        self.progress_var.set("4/4 — Escaneando código...")
        code_findings = scan_code_dir(self.project_dir.get())
        for f in code_findings:
            self._write_finding(*f)
        cc = sum(1 for f in code_findings if f[0] == "CRITICAL")
        overall_critical += cc

        # --- RESULTADO FINAL ---
        elapsed = (datetime.now() - start).total_seconds()
        self._write(f"\n{'═' * 60}\n", "header")
        self._write(f"  📋 RESULTADO FINAL\n", "header")
        self._write(f"{'═' * 60}\n\n", "header")

        self._write(f"  ⏱️  Tempo: {elapsed:.1f}s\n")
        self._write(f"  🔴 Critical: {overall_critical}\n", "critical" if overall_critical else "info")
        self._write(f"  🟠 High: {overall_high}\n", "high" if overall_high else "info")
        self._write(f"\n")

        if overall_critical > 0:
            self._write(f"  ❌ PIPELINE BLOQUEADO — {overall_critical} issues críticos\n\n", "critical")
            self._write(f"  Corrija antes de fazer push:\n", "bold")
            if mc > 0:
                self._write(f"  → Converta modelos inseguros para .safetensors ou .onnx\n")
            if dc > 0:
                self._write(f"  → Remova PII e prompt injections dos datasets\n")
            if nc > 0:
                self._write(f"  → Remova secrets dos notebooks\n")
            if cc > 0:
                self._write(f"  → Remova secrets e padrões perigosos do código\n")
        elif overall_high > 0:
            self._write(f"  ⚠️ ATENÇÃO — {overall_high} issues de alto risco\n", "warning")
        else:
            self._write(f"  ✅ APROVADO — nenhum problema crítico encontrado\n", "safe")

        self.progress_var.set(f"Scan completo — {elapsed:.1f}s")
        self.status_var.set(f"Critical:{overall_critical} High:{overall_high} | {datetime.now().strftime('%H:%M:%S')}")

    def _save_report(self):
        content = self.results.get("1.0", "end")
        if not content.strip():
            messagebox.showinfo("Info", "Nenhum relatório para salvar. Rode um scan primeiro.")
            return

        filepath = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text", "*.txt"), ("Markdown", "*.md"), ("All", "*.*")],
            initialfile=f"mlsecops-report-{datetime.now().strftime('%Y%m%d-%H%M%S')}.txt"
        )
        if filepath:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(content)
            self.status_var.set(f"Relatório salvo: {filepath}")


def main():
    root = tk.Tk()
    # Ícone (se disponível)
    try:
        root.iconbitmap(default="")
    except Exception:
        pass

    app = MLSecOpsApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
