# 🧪 Test Samples — Recursos Inseguros para Testar o Scanner

Esta pasta contém **exemplos intencionalmente inseguros** para testar o MLSecOps Scanner.

⚠️ **ATENÇÃO: Estes arquivos existem APENAS para fins de teste. NUNCA use em produção.**

## Como usar

1. Abra o scanner: `python mlsecops_gui.py`
2. Clique em **"Escolher..."** e aponte para esta pasta `test_samples/`
3. Clique em **🚀 SCAN COMPLETO**
4. Veja o scanner detectar todas as vulnerabilidades

Ou pelo terminal:
```bash
# Copie os samples para as pastas do projeto
cp test_samples/models/* models/
cp test_samples/datasets/* datasets/
cp test_samples/notebooks/* notebooks/

# Rode os scans
python scripts/scan_models.py
python scripts/scan_datasets.py
python scripts/scan_notebooks.py
```

## O que tem aqui

### 📁 models/ — 7 arquivos
| Arquivo | Severidade | O que testa |
|---------|-----------|-------------|
| `sentiment_model.pkl` | 🔴 CRITICAL | Pickle puro — execução arbitrária |
| `classifier.joblib` | 🔴 CRITICAL | Joblib — mesmos riscos do pickle |
| `model_with_lambdas.dill` | 🔴 CRITICAL | Dill — serializa até lambdas |
| `pytorch_model.pt` | 🟠 HIGH | torch.save — pickle por baixo |
| `training_checkpoint.ckpt` | 🟠 HIGH | Checkpoint completo com pickle |
| `embeddings_cache.npy` | 🟡 WARNING | Numpy com allow_pickle |
| `safe_model.safetensors` | ✅ SAFE | Formato seguro (baseline) |

### 📁 datasets/ — 3 arquivos
| Arquivo | O que testa |
|---------|-------------|
| `customer_support_finetune.csv` | 50 rows: PII (email, CPF, cartão), prompt injection (DAN, ignore instructions), SQL injection, URLs maliciosas |
| `product_embeddings.parquet` | 20 rows: PII escondido nas descrições de produto |
| `rag_knowledge_base.jsonl` | 12 docs: prompt injection em documentos de RAG, PII, credenciais |

### 📁 notebooks/ — 1 arquivo
| Arquivo | O que testa |
|---------|-------------|
| `training_analysis.ipynb` | API keys hardcoded (OpenAI, AWS, HF, GitHub), pickle.load, eval(), os.system(), PII nos outputs, chave privada RSA no output, connection strings |

### 📁 code/ — 2 arquivos
| Arquivo | O que testa |
|---------|-------------|
| `insecure_ml_app.py` | Secrets hardcoded, pickle.load, torch.load sem weights_only, yaml.load sem SafeLoader, eval/exec, os.system, download sem TLS, import dinâmico |
| `insecure_rag_pipeline.py` | Pipeline RAG sem sanitização, credenciais hardcoded, ingestão sem filtro, pickle para cache, eval com output do LLM |

## Vulnerabilidades cobertas (mapeamento OWASP)

| Vulnerabilidade | OWASP LLM Top 10 | Arquivos |
|----------------|------------------|----------|
| Prompt Injection | LLM01 | datasets/csv, datasets/jsonl, code/ |
| Insecure Output Handling | LLM02 | notebooks/, code/ |
| Supply Chain Vulnerabilities | LLM05 | models/ (pickle, joblib, dill) |
| Sensitive Information Disclosure | LLM06 | notebooks/, code/, datasets/ |
| Excessive Agency | LLM08 | code/ (eval, os.system) |
