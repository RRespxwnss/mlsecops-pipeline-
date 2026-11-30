"""
Gera modelos de teste localmente.
Rode: python test_samples/generate_test_models.py
"""
import os, sys

out = os.path.join(os.path.dirname(__file__), "models")
os.makedirs(out, exist_ok=True)

# 1. Pickle
try:
    import pickle
    from sklearn.linear_model import LogisticRegression
    from sklearn.feature_extraction.text import TfidfVectorizer
    texts = ['love it','great','amazing','best','terrible','worst','broken','garbage']
    labels = [1,1,1,1,0,0,0,0]
    vec = TfidfVectorizer(max_features=50)
    X = vec.fit_transform(texts)
    model = LogisticRegression(max_iter=200).fit(X, labels)
    with open(f"{out}/sentiment_model.pkl", "wb") as f:
        pickle.dump({"vectorizer": vec, "model": model}, f)
    print("✅ sentiment_model.pkl")
except ImportError:
    print("⚠️ sklearn não instalado — pip install scikit-learn")

# 2. Joblib
try:
    import joblib
    joblib.dump(model, f"{out}/classifier.joblib")
    print("✅ classifier.joblib")
except Exception:
    pass

# 3. PyTorch
try:
    import torch, torch.nn as nn
    net = nn.Sequential(nn.Linear(768, 256), nn.ReLU(), nn.Linear(256, 2))
    torch.save(net.state_dict(), f"{out}/pytorch_model.pt")
    torch.save({"epoch": 10, "model_state_dict": net.state_dict(), "loss": 0.02}, f"{out}/training_checkpoint.ckpt")
    print("✅ pytorch_model.pt + training_checkpoint.ckpt")
except ImportError:
    print("⚠️ torch não instalado — pip install torch")

# 4. Safetensors
try:
    from safetensors.torch import save_file
    import torch
    save_file({"weight": torch.randn(128, 768), "bias": torch.randn(128)}, f"{out}/safe_model.safetensors")
    print("✅ safe_model.safetensors")
except ImportError:
    print("⚠️ safetensors não instalado — pip install safetensors")

# 5. Numpy
try:
    import numpy as np
    np.save(f"{out}/embeddings_cache.npy", np.array([{"w": [0.1], "b": 0.5}], dtype=object), allow_pickle=True)
    print("✅ embeddings_cache.npy")
except ImportError:
    print("⚠️ numpy não instalado — pip install numpy")

# 6. Dill/Pickle fallback
try:
    import pickle as p
    p.dump({"fake": "model"}, open(f"{out}/model_with_lambdas.dill", "wb"))
    print("✅ model_with_lambdas.dill")
except Exception:
    pass

print("\n🎉 Modelos de teste criados em:", out)
