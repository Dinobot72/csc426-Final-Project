import os
import time
import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

DATA_PATH = "CleanedCSV/Cleaned_CICIDS2017_Combined.csv"
MODEL_DIR = "models"
RESULTS_DIR = "results"
os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(RESULTS_DIR, exist_ok=True)

print(f"Loading dataset from {DATA_PATH}...")
df = pd.read_csv(DATA_PATH)

# Keep Attack_Type separate so it is never used as an input feature
attack_types = df["Attack_Type"]
y = df["Label"]
X = df.drop(columns=["Label", "Attack_Type"])

# 80/20 Stratified Split (preserving indices to map Attack_Type on test set)
X_train, X_test, y_train, y_test, _, attacks_test = train_test_split(
    X, y, attack_types, test_size=0.20, random_state=42, stratify=y
)

# Define models
models = {
    "Random Forest": RandomForestClassifier(
        n_estimators=100,
        max_depth=25,
        random_state=42,
        n_jobs=-1,
    ),
    "SVM (LinearSVC)": Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LinearSVC(C=1.0, max_iter=2000, dual="auto", random_state=42)),
    ]),
    "Neural Network (MLP)": Pipeline([
        ("scaler", StandardScaler()),
        ("clf", MLPClassifier(
            hidden_layer_sizes=(64, 32),
            max_iter=30,
            early_stopping=True,
            random_state=42,
        )),
    ]),
}

results = []
security_validation = {}

for name, model in models.items():
    print(f"\nTraining {name}...")
    start = time.time()
    model.fit(X_train, y_train)
    train_time = time.time() - start

    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()

    results.append({
        "Model": name,
        "Accuracy": acc,
        "Precision": prec,
        "Recall": rec,
        "F1-Score": f1,
        "False Positives": fp,
        "False Negatives": fn,
        "Train Time (s)": round(train_time, 2),
    })

    # Save trained model
    safe_name = name.lower().replace(" ", "_").replace("(", "").replace(")", "")
    model_path = os.path.join(MODEL_DIR, f"{safe_name}.joblib")
    joblib.dump(model, model_path)
    print(f"Saved {name} -> {model_path} ({train_time:.2f}s)")

    # Security Validation: Detection Rate (Recall) per isolated attack vector
    attack_rates = {}
    for atk in sorted(attacks_test.unique()):
        if atk == "BENIGN":
            continue
        mask = attacks_test == atk
        if mask.sum() > 0:
            # % of this specific attack vector correctly flagged as malicious (1)
            attack_rates[atk] = float((y_pred[mask] == 1).mean())
    security_validation[name] = attack_rates

# 1. Comparative Performance Table
results_df = pd.DataFrame(results)
print("\n=== MODEL COMPARISON SUMMARY ===")
print(results_df.to_string(index=False))
results_df.to_csv(os.path.join(RESULTS_DIR, "model_comparison.csv"), index=False)

# 2. Security Validation Table (Per-Attack Detection Rate)
sec_df = pd.DataFrame(security_validation)
print("\n=== SECURITY VALIDATION (DETECTION RATE BY ATTACK VECTOR) ===")
print((sec_df * 100).round(2).astype(str) + "%")
sec_df.to_csv(os.path.join(RESULTS_DIR, "security_validation.csv"))

# 3. Plot Model Comparison Chart
metrics = ["Accuracy", "Precision", "Recall", "F1-Score"]
x = np.arange(len(metrics))
width = 0.25

fig, ax = plt.subplots(figsize=(9, 5))
for idx, row in results_df.iterrows():
    vals = [row[m] for m in metrics]
    ax.bar(x + (idx - 1) * width, vals, width, label=row["Model"])

ax.set_ylabel("Score")
ax.set_title("Anomaly-Based IDS Model Comparison")
ax.set_xticks(x)
ax.set_xticklabels(metrics)
ax.set_ylim(0, 1.08)
ax.legend()
ax.grid(axis="y", linestyle="--", alpha=0.5)

chart_path = os.path.join(RESULTS_DIR, "model_comparison.png")
plt.tight_layout()
plt.savefig(chart_path, dpi=150)
print(f"\nSaved comparison chart to {chart_path}")