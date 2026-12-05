import pandas as pd
import numpy as np
import os

# 1. Define your input and output paths
input_path = "MachineLearningCSV/MachineLearningCVE/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
output_dir = "CleanedCSV"
output_path = os.path.join(output_dir, "Cleaned_Friday-WorkingHours-Afternoon-DDos.csv")

# 2. Load the original dataset (reads into memory, original file remains untouched)
df = pd.read_csv(input_path)

# 3. Clean column names (strip whitespace)
df.columns = df.columns.str.strip()

# 4. Handle Missing and Infinite values
# Replace infinities with NaN, then drop all NaNs
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)

# 5. Encode the Label (Binary Classification)
# 0 = BENIGN (Normal), 1 = DDoS (Malicious)
df['Label'] = df['Label'].apply(lambda x: 0 if x == 'BENIGN' else 1)

# 6. Ensure the target directory exists
# exist_ok=True prevents the script from crashing if the folder is already there
os.makedirs(output_dir, exist_ok=True)

# 7. Save the cleaned dataset to the new location
# index=False prevents pandas from writing row numbers as an extra column
df.to_csv(output_path, index=False)

print(f"Original file at '{input_path}' was not modified.")
print(f"Cleaned dataset saved successfully to: {output_path}")