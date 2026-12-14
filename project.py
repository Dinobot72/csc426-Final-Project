import os
import joblib
import pandas as pd
from sklearn.model_selection import train_test_split, RandomizedSearchCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

# 1. Load the cleaned dataset
DATA_PATH = "CleanedCSV/Cleaned_Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "rf_baseline.joblib")

print(f"Loading dataset from {DATA_PATH}...")
df = pd.read_csv(DATA_PATH)

# 2. Separate features (X) and target (y)
X = df.drop(columns=["Label", "Attack_Type"], errors="ignore")
y = df["Label"]

print(f"Dataset shape: {X.shape}")
print("Class distribution (0=Benign, 1=Malicious):")
print(y.value_counts(normalize=True).round(4))

# 3. 80/20 Train-Test Split (stratified to preserve class ratio)
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.20, random_state=42, stratify=y
)

# 4. Train Baseline Random Forest Model
print("\nTraining baseline Random Forest...")
rf_baseline = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1,  # Uses all available CPU cores
)
rf_baseline.fit(X_train, y_train)


# 5. Evaluation Helper
def evaluate_model(model, X_eval, y_eval, name="Model"):
    y_pred = model.predict(X_eval)
    acc = accuracy_score(y_eval, y_pred)
    prec = precision_score(y_eval, y_pred)
    rec = recall_score(y_eval, y_pred)
    f1 = f1_score(y_eval, y_pred)
    cm = confusion_matrix(y_eval, y_pred)

    print(f"\n--- {name} Performance ---")
    print(f"Accuracy:  {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall:    {rec:.4f}")
    print(f"F1-Score:  {f1:.4f}")
    print("\nConfusion Matrix (rows=Actual, cols=Predicted):")
    print(cm)
    print("\nClassification Report:")
    print(
        classification_report(
            y_eval, y_pred, target_names=["Benign (0)", "Malicious (1)"]
        )
    )


evaluate_model(rf_baseline, X_test, y_test, name="Baseline Random Forest")

# 6. Hyperparameter Tuning (set to True once the baseline runs cleanly)
RUN_TUNING = False

if RUN_TUNING:
    print("\nRunning hyperparameter tuning (RandomizedSearchCV)...")
    param_dist = {
        "n_estimators": [50, 100, 200],
        "max_depth": [None, 10, 20, 30],
        "min_samples_split": [2, 5, 10],
        "min_samples_leaf": [1, 2, 4],
    }
    search = RandomizedSearchCV(
        RandomForestClassifier(random_state=42, n_jobs=-1),
        param_distributions=param_dist,
        n_iter=10,
        cv=3,
        scoring="f1",
        random_state=42,
        n_jobs=-1,
        verbose=1,
    )
    search.fit(X_train, y_train)
    best_model = search.best_estimator_
    print("Best Hyperparameters:", search.best_params_)
    evaluate_model(best_model, X_test, y_test, name="Tuned Random Forest")
else:
    best_model = rf_baseline

# 7. Inspect Top 10 Most Important Features
feature_importances = pd.Series(best_model.feature_importances_, index=X.columns)
print("\nTop 10 Most Important Features:")
print(feature_importances.nlargest(10).round(4))

# 8. Save the trained model for offline traffic evaluation
os.makedirs(MODEL_DIR, exist_ok=True)
joblib.dump(best_model, MODEL_PATH)
print(f"\nSaved model to {MODEL_PATH}")