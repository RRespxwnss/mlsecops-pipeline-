"""
insecure_rag_pipeline.py — Pipeline RAG com todas as vulnerabilidades.

Exemplo negativo: ingestão de documentos sem sanitização,
busca sem filtro, e resposta sem guardrails.
"""

import os
import pickle
import json


# 🔴 Credenciais hardcoded
PINECONE_API_KEY = "sk-pine-abc123def456ghi789jklmnopqrstuvwxyz"
WEAVIATE_URL = "http://weaviate-prod.empresa.com:8080"
REDIS_PASSWORD = "RedisP@ssword2024!"


def ingest_documents(docs_path):
    """Ingere documentos sem sanitizar — permite data poisoning."""
    documents = []

    for f in os.listdir(docs_path):
        with open(os.path.join(docs_path, f), "r") as fh:
            content = fh.read()
            # 🔴 Nenhuma sanitização: prompt injection nos docs vai direto pro vector DB
            # 🔴 Nenhuma verificação de PII
            # 🔴 Nenhum scan de payloads maliciosos
            documents.append({
                "content": content,
                "source": f,
            })

    # 🔴 Salva com pickle
    with open("document_store.pkl", "wb") as f:
        pickle.dump(documents, f)

    return documents


def search_and_respond(query, documents):
    """Busca e responde sem nenhum filtro."""
    import openai

    # 🔴 API key hardcoded
    client = openai.OpenAI(api_key="sk-proj-INSECURE-KEY-HARDCODED-HERE-12345")

    # 🔴 Busca sem filtro — documentos envenenados vão pro contexto
    context = "\n".join([d["content"] for d in documents[:5]])

    # 🔴 Sem input validation, sem output filtering
    response = client.chat.completions.create(
        model="gpt-4",
        messages=[
            {"role": "system", "content": f"Answer based on context:\n{context}"},
            {"role": "user", "content": query},  # 🔴 Input direto
        ],
    )

    answer = response.choices[0].message.content
    # 🔴 Sem filtrar PII, secrets ou conteúdo malicioso no output
    return answer


def load_cached_embeddings():
    """Carrega embeddings com pickle — deserialization attack."""
    with open("embeddings_cache.pkl", "rb") as f:
        return pickle.load(f)  # 🔴


def execute_tool(tool_name, args_str):
    """Executa ferramenta baseado no output do LLM — sem sandboxing."""
    # 🔴 eval com output do LLM
    args = eval(args_str)

    # 🔴 Execução sem whitelist, sem sandboxing
    if tool_name == "search":
        os.system(f"grep -r '{args['query']}' /data/")
    elif tool_name == "calculate":
        result = eval(args["expression"])  # 🔴🔴 Duplo eval


if __name__ == "__main__":
    docs = ingest_documents("./knowledge_base/")
    answer = search_and_respond("What is the return policy?", docs)
    print(answer)
