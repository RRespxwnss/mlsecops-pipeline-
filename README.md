# 🛡️ MLSecOps Pipeline — GitHub Actions

Pipeline de segurança completo para projetos de IA/ML, implementado com GitHub Actions.

## O que este pipeline faz

```
PR / Push na main
       │
       ▼
┌──────────────────────────────────────────────────────┐
│  Job 1: dependency-security                          │
│  ├─ pip-audit (CVEs em dependências Python)          │
│  ├─ Safety CLI (vulnerabilidades conhecidas)         │
│  └─ Licenças (verificar licenças restritas)          │
├──────────────────────────────────────────────────────┤
│  Job 2: code-security                                │
│  ├─ Bandit (SAST para Python)                        │
│  ├─ Semgrep (regras de segurança ML-specific)        │
│  └─ Gitleaks (secrets no código)                     │
├──────────────────────────────────────────────────────┤
│  Job 3: model-security                               │
│  ├─ ModelScan (pickle/deserialization attacks)        │
│  ├─ Formato enforcement (bloquear pickle, exigir     │
│  │  safetensors)                                     │
│  └─ Hash integrity (SHA-256 de artefatos)            │
├──────────────────────────────────────────────────────┤
│  Job 4: dataset-security                             │
│  ├─ PII detection (dados pessoais nos datasets)      │
│  ├─ Prompt injection scan (inputs maliciosos)        │
│  ├─ Schema validation (estrutura esperada)           │
│  └─ Anomaly detection (outliers estatísticos)        │
├──────────────────────────────────────────────────────┤
│  Job 5: notebook-security                            │
│  ├─ Secrets em notebooks Jupyter                     │
│  ├─ Outputs sensíveis (PII, tokens)                  │
│  └─ Dependências inseguras                           │
├──────────────────────────────────────────────────────┤
│  Job 6: llm-red-teaming (opcional, scheduled)        │
│  ├─ garak probes (prompt injection, jailbreak)       │
│  └─ Regression gate (comparar com baseline)          │
├──────────────────────────────────────────────────────┤
│  Job 7: security-report                              │
│  └─ Consolidar todos os reports + PR comment         │
└──────────────────────────────────────────────────────┘
```

## Estrutura do projeto

```
mlsecops-pipeline/
├── .github/
│   └── workflows/
│       ├── mlsecops-pipeline.yml    # Pipeline principal (PR/push)
│       └── llm-redteam.yml          # Red teaming scheduled (nightly)
├── models/                          # Artefatos de modelo
│   └── .gitkeep
├── datasets/                        # Datasets do projeto
│   └── .gitkeep
├── notebooks/                       # Jupyter notebooks
│   └── .gitkeep
├── sample_app/                      # App de exemplo com LLM
│   ├── __init__.py
│   ├── app.py
│   └── guardrails.py
├── scripts/
│   ├── scan_models.py               # Scanner de modelos customizado
│   ├── scan_datasets.py             # Scanner de datasets customizado
│   ├── scan_notebooks.py            # Scanner de notebooks customizado
│   ├── redteam_gate.py              # Gate de red teaming para CI
│   └── generate_report.py           # Gerador de relatório consolidado
├── tests/
│   └── test_guardrails.py           # Testes das guardrails
├── requirements.txt                 # Dependências do projeto
├── requirements-security.txt        # Dependências de segurança (CI)
├── veritensor.yaml                  # Policy-as-code para ML artifacts
├── .bandit.yml                      # Config do Bandit
├── .semgrep.yml                     # Regras customizadas Semgrep
└── README.md
```

## Como usar

### 1. Copie para seu repositório

```bash
cp -r .github/ /seu/repo/
cp requirements-security.txt /seu/repo/
cp scripts/ /seu/repo/
cp veritensor.yaml /seu/repo/
```

### 2. Configure os secrets no GitHub

| Secret | Descrição | Obrigatório |
|--------|-----------|-------------|
| `OPENAI_API_KEY` | Para red teaming com garak | Só se usar LLM red teaming |
| `SEMGREP_APP_TOKEN` | Para Semgrep Cloud | Opcional |

### 3. Adapte ao seu projeto

- Edite `veritensor.yaml` com suas políticas
- Ajuste os thresholds em `scripts/scan_datasets.py`
- Configure probes do garak no workflow de red teaming

### 4. Faça um push e veja a mágica

O pipeline roda automaticamente em PRs e pushes na `main`.

## Ferramentas usadas

| Ferramenta | O que faz | Licença |
|------------|-----------|---------|
| [pip-audit](https://github.com/pypa/pip-audit) | CVEs em dependências Python | Apache-2.0 |
| [Safety](https://github.com/pyupio/safety) | Vulnerabilidades em pacotes Python | MIT |
| [Bandit](https://github.com/PyCQA/bandit) | SAST para Python | Apache-2.0 |
| [Semgrep](https://github.com/semgrep/semgrep) | SAST com regras customizáveis | LGPL-2.1 |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Detecção de secrets | MIT |
| [ModelScan](https://github.com/protectai/modelscan) | Scan de modelos (pickle attacks) | Apache-2.0 |
| [garak](https://github.com/NVIDIA/garak) | LLM vulnerability scanner | Apache-2.0 |

## Referências

- [OWASP AISVS](https://owasp.org/www-project-artificial-intelligence-security-verification-standard-aisvs-docs)
- [OWASP LLM Top 10](https://owaspai.org)
- [MITRE ATLAS](https://atlas.mitre.org)
- [OpenSSF MLSecOps Whitepaper](https://openssf.org)
