import glob
import os
import numpy as np
import pandas as pd

INPUT_DIR = "MachineLearningCSV/MachineLearningCVE"
OUTPUT_DIR = "CleanedCSV"
COMBINED_OUTPUT = os.path.join(OUTPUT_DIR, "Cleaned_CICIDS2017_Combined.csv")

# Optional: cap rows per file if RAM is tight (set to None to keep all rows)
MAX_ROWS_PER_FILE = 100_000

os.makedirs(OUTPUT_DIR, exist_ok=True)
csv_files = sorted(glob.glob(os.path.join(INPUT_DIR, "*.csv")))

if not csv_files:
    raise FileNotFoundError(f"No CSV files found in {INPUT_DIR}")

cleaned_frames = []

for path in csv_files:
    filename = os.path.basename(path)
    print(f"Cleaning {filename}...")

    # encoding_errors="replace" avoids crashes on non-UTF8 dashes in Web Attack labels
    df = pd.read_csv(path, encoding="utf-8", encoding_errors="replace", low_memory=False)
    df.columns = df.columns.str.strip()

    # Replace infinities and drop missing values
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)

    # Preserve specific attack type for Security Validation, then create binary Label
    df["Attack_Type"] = df["Label"].astype(str).str.strip()
    df["Label"] = (df["Attack_Type"] != "BENIGN").astype(int)

    # Save individual cleaned file
    out_path = os.path.join(OUTPUT_DIR, f"Cleaned_{filename}")
    df.to_csv(out_path, index=False)

    # Optionally downsample large files for the combined multi-attack dataset
    if MAX_ROWS_PER_FILE and len(df) > MAX_ROWS_PER_FILE:
        df = df.sample(n=MAX_ROWS_PER_FILE, random_state=42)

    cleaned_frames.append(df)

combined_df = pd.concat(cleaned_frames, ignore_index=True)
combined_df.to_csv(COMBINED_OUTPUT, index=False)

print(f"\nSaved combined dataset ({len(combined_df):,} rows) to: {COMBINED_OUTPUT}")
print("\nAttack types included:")
print(combined_df["Attack_Type"].value_counts())