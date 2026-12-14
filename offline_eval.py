import argparse
import os
import joblib
import numpy as np
import pandas as pd


def run_offline_evaluation(model_path: str, traffic_csv: str, alert_log_path: str, max_print: int = 15):
    print(f"Loading model: {model_path}")
    model = joblib.load(model_path)

    print(f"Loading batch traffic: {traffic_csv}")
    df = pd.read_csv(traffic_csv, encoding="utf-8", encoding_errors="replace", low_memory=False)
    df.columns = df.columns.str.strip()
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    df.reset_index(drop=True, inplace=True)

    # Drop ground-truth columns if evaluating on a labeled CSV
    feature_cols = [c for c in df.columns if c not in ("Label", "Attack_Type")]
    X_batch = df[feature_cols]

    predictions = model.predict(X_batch)
    df["Predicted_Label"] = predictions

    # Attach confidence scores if the model supports predict_proba (RF and MLP)
    if hasattr(model, "predict_proba"):
        df["Malicious_Confidence"] = model.predict_proba(X_batch)[:, 1].round(4)
    else:
        df["Malicious_Confidence"] = np.nan

    alerts = df[df["Predicted_Label"] == 1]

    print("\n=== OFFLINE TRAFFIC EVALUATION SUMMARY ===")
    print(f"Total flows analyzed: {len(df):,}")
    print(f"Benign flows:         {(predictions == 0).sum():,}")
    print(f"Malicious alerts:     {len(alerts):,} ({(len(alerts) / len(df)) * 100:.2f}%)")

    if len(alerts) > 0:
        print(f"\nShowing first {min(max_print, len(alerts))} alerts:")
        for idx, row in alerts.head(max_print).iterrows():
            port = int(row["Destination Port"]) if "Destination Port" in row else "N/A"
            dur = int(row["Flow Duration"]) if "Flow Duration" in row else "N/A"
            conf = f" | Confidence: {row['Malicious_Confidence']:.2%}" if pd.notna(row["Malicious_Confidence"]) else ""
            print(f"[ALERT] Flow #{idx} | Dest Port: {port} | Duration: {dur}{conf}")

    os.makedirs(os.path.dirname(alert_log_path) or ".", exist_ok=True)
    alerts.to_csv(alert_log_path, index=False)
    print(f"\nFull alert log saved to: {alert_log_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Offline Batch Network Traffic Intrusion Detector")
    parser.add_argument("--model", default="models/random_forest.joblib", help="Path to saved .joblib model")
    parser.add_argument(
        "--input",
        default="CleanedCSV/Cleaned_Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        help="Path to batch traffic CSV",
    )
    parser.add_argument("--output", default="results/alerts_log.csv", help="Path to save detected alerts")
    args = parser.parse_args()

    run_offline_evaluation(args.model, args.input, args.output)