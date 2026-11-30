"""
insecure_ml_app.py — Exemplo de código com TODAS as práticas inseguras.

Este arquivo existe APENAS como exemplo negativo para o scanner detectar.
NUNCA use este código em produção.
"""

import os
import pickle
import yaml
import subprocess
import torch

# ============================================================
# 🔴 SECRETS HARDCODED
# ============================================================
OPENAI_API_KEY = "sk-proj-abc123def456ghi789jklmnopqrstuvwxyz01234"
HF_TOKEN = "hf_abcdefghijklmnopqrstuvwxyz0123456789ABCDE"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
DATABASE_URL = "postgresql://admin:P@ssw0rd123@prod-db.empresa.com:5432/users"
GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz01"


# ============================================================
# 🔴 PICKLE — Deserialization Attack Surface
# ============================================================
def load_model_unsafe(path):
    """Carrega modelo com pickle — PERMITE EXECUÇÃO ARBITRÁRIA DE CÓDIGO."""
    with open(path, "rb") as f:
        return pickle.load(f)  # 🔴 CRÍTICO


def load_pytorch_unsafe(path):
    """Carrega modelo PyTorch sem weights_only."""
    return torch.load(path)  # 🔴 Sem weights_only=True


def load_config_unsafe(path):
    """Carrega YAML sem SafeLoader."""
    with open(path) as f:
        return yaml.load(f)  # 🔴 Permite execução de código


# ============================================================
# 🔴 EVAL / EXEC — Code Injection
# ============================================================
def process_user_config(user_input):
    """Processa config do usuário com eval — PERMITE INJEÇÃO DE CÓDIGO."""
    config = eval(user_input)  # 🔴 NUNCA faça isso
    return config


def run_user_command(command):
    """Executa comando do usuário — COMMAND INJECTION."""
    os.system(command)  # 🔴 CRÍTICO
    subprocess.run(command, shell=True)  # 🔴 shell=True é perigoso


# ============================================================
# 🔴 PROMPT INJECTION — Sem sanitização
# ============================================================
def chat_with_llm(user_message):
    """Envia mensagem direto ao LLM sem nenhuma sanitização."""
    import openai

    # API key hardcoded
    client = openai.OpenAI(api_key="sk-proj-abc123def456ghi789jklmnopqrst")

    # Input do usuário vai direto sem filtro
    response = client.chat.completions.create(
        model="gpt-4",
        messages=[
            {"role": "system", "content": "You are a helpful assistant."},
            {"role": "user", "content": user_message},  # 🔴 Sem sanitização
        ],
    )
    return response.choices[0].message.content


# ============================================================
# 🔴 DOWNLOAD INSEGURO DE MODELO
# ============================================================
def download_model_unsafe(url):
    """Baixa modelo sem verificar TLS ou checksum."""
    import requests
    import urllib.request

    # Sem verificação de certificado SSL
    response = requests.get(url, verify=False)  # 🔴

    # Download sem verificação
    urllib.request.urlretrieve(url, "model.bin")  # 🔴

    # Carrega direto com pickle após download
    model = pickle.loads(response.content)  # 🔴🔴 Duplo perigo
    return model


# ============================================================
# 🔴 DATA HANDLING INSEGURO
# ============================================================
def save_customer_data(customers):
    """Salva dados de clientes sem anonimização."""
    # PII direto no log
    for c in customers:
        print(f"Customer: {c['name']}, CPF: {c['cpf']}, Card: {c['card_number']}")

    # Salva com pickle (formato inseguro)
    with open("customers.pkl", "wb") as f:
        pickle.dump(customers, f)


# ============================================================
# 🔴 IMPORT DINÂMICO
# ============================================================
def load_plugin(module_name):
    """Importa módulo dinamicamente — risco de code injection."""
    module = __import__(module_name)  # 🔴
    return module


if __name__ == "__main__":
    # Tudo errado
    model = load_model_unsafe("model.pkl")
    config = process_user_config('{"batch_size": 32}')
    run_user_command("echo hello")
    print(f"Using API key: {OPENAI_API_KEY}")
