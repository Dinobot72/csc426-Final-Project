# Anomaly-Based Intrusion Detection System (IDS)

**Authors:** Dylan Regan, Sean Seurer  
**Course:** CSC 426 – Cybersecurity  

## 1. Project Purpose
Traditional signature-based Intrusion Detection Systems (IDS) struggle to detect novel or zero-day attacks because they rely on predefined signatures of known threats. This project implements a behavioral, machine-learning-based IDS trained on the **CICIDS 2017** network traffic benchmark dataset. It preprocesses raw network flow captures, trains and compares three classifiers (**Random Forest**, **Linear SVM**, and **Neural Network / MLP**), validates detection performance across isolated attack vectors, and provides an offline batch evaluation script that flags malicious traffic with confidence scores.

## 2. Repository Structure
```text
.
├── csvCleaner.py          # Cleans raw CICIDS 2017 CSVs and builds combined multi-attack dataset
├── project.py             # Baseline Random Forest prototype on DDoS traffic
├── train_compare.py       # Trains RF, LinearSVC, and MLP; runs security validation & generates charts
├── offline_eval.py        # Offline batch traffic evaluator that outputs detection alerts & logs
├── requirements.txt       # Python dependencies
├── models/                # Saved trained model(s) (.joblib)
├── sample_data/           # Small sample dataset included for quick testing without full CICIDS download
│   └── sample_traffic.csv
└── results/               # Generated metrics tables and comparison chart
    ├── model_comparison.csv
    ├── security_validation.csv
    └── model_comparison.png
```

## 3. Setup Instructions
1. **Create and activate a virtual environment (Python 3.10+):**
   ```bash
   python3 -m venv vrtenv
   source vrtenv/bin/activate
   ```
2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
3. **Dataset Setup:**
   - **Quick Test (Included):** Use `sample_data/sample_traffic.csv` to test the offline evaluator immediately without downloading the full dataset.
   - **Full Dataset:** Download the CICIDS 2017 `MachineLearningCSV` archive and place the 8 CSV files inside `MachineLearningCSV/MachineLearningCVE/`.

## 4. How to Run

### Step 1: Data Cleaning & Preprocessing
Strips column whitespace, removes `NaN` and infinite values, preserves `Attack_Type` for security validation, and encodes binary labels (`0 = BENIGN`, `1 = Malicious`):
```bash
python3 csvCleaner.py
```

### Step 2: Baseline Model (Random Forest on DDoS)
Trains and evaluates the baseline Random Forest classifier on `Friday-WorkingHours-Afternoon-DDos`:
```bash
python3 project.py
```

### Step 3: Multi-Model Comparison & Security Validation
Trains Random Forest, LinearSVC, and MLP on an 80/20 stratified split of the 800,000-row combined dataset, evaluates per-attack detection rates, saves `.joblib` models to `models/`, and exports results to `results/`:
```bash
python3 train_compare.py
```

### Step 4: Offline Batch Traffic Evaluation
Feeds a batch CSV into a saved model, prints detection alerts to the terminal, and saves the full alert log to `results/alerts_log.csv`:
```bash
python3 offline_eval.py --model models/random_forest.joblib --input sample_data/sample_traffic.csv
```

## 5. Testing Procedures & Results

### Evaluation Methodology
- **Train/Test Split:** Stratified 80/20 split (`random_state=42`) to preserve class ratios across training and testing sets.
- **Data Leakage Prevention:** `StandardScaler` is wrapped inside a `scikit-learn` `Pipeline` for SVM and MLP so scaling parameters are fit strictly on training data. `Attack_Type` is excluded from model features.
- **Metrics:** Accuracy, Precision, Recall, F1-Score, False Positives (alert fatigue), False Negatives (missed intrusions), and per-attack-vector recall (Security Validation).

### Baseline Performance (DDoS Only — 225,711 flows)
- **Random Forest:** `99.99%` Accuracy | `99.99%` Precision | `99.99%` Recall | `99.99%` F1-Score (`2` False Positives, `3` False Negatives out of `45,143` test flows).
- Top features (`Avg Fwd Segment Size`, `Init_Win_bytes_forward`, `Fwd Packet Length Max/Mean`) confirmed the model learned genuine flow behavior rather than memorizing port numbers.

### Multi-Attack Model Comparison (Combined Dataset — 800,000 flows)
| Model | Accuracy | Precision | Recall | F1-Score | False Positives | False Negatives | Train Time (s) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest** | **0.9984** | **0.9957** | **0.9959** | **0.9958** | **132** | **128** | **31.22** |
| **Neural Network (MLP)** | 0.9936 | 0.9887 | 0.9781 | 0.9834 | 345 | 677 | 92.09 |
| **SVM (LinearSVC)** | 0.9326 | 0.8311 | 0.8163 | 0.8237 | 5,119 | 5,668 | 278.45 |

### Security Validation (Detection Rate by Isolated Attack Vector)
| Attack Vector | Random Forest | SVM (LinearSVC) | Neural Network (MLP) |
| :--- | :---: | :---: | :---: |
| Bot | 78.01% | 20.94% | 58.12% |
| DDoS | 99.95% | 85.60% | 99.89% |
| DoS GoldenEye | 98.61% | 77.43% | 96.18% |
| DoS Hulk | 99.62% | 66.79% | 96.57% |
| DoS Slowhttptest | 99.33% | 18.79% | 97.99% |
| DoS slowloris | 100.00% | 66.67% | 97.66% |
| FTP-Patator | 99.72% | 51.94% | 99.17% |
| PortScan | 99.65% | 93.59% | 99.02% |
| SSH-Patator | 99.29% | 1.06% | 98.23% |
| Web Attack - Brute Force | 98.90% | 0.00% | 18.78% |
| Web Attack - SQL Injection | 100.00% | 0.00% | 50.00% |
| Web Attack - XSS | 92.21% | 1.30% | 3.90% |

### Offline Evaluation Verification
Running `offline_eval.py` with the combined Random Forest model against the 225,711-row DDoS file flagged **128,042 malicious alerts (56.73%)**, closely matching the dataset's true malicious distribution (56.72%).

## 6. Known Limitations
- **Severe Class Imbalance for Rare Attacks:** Extremely rare attack classes in CICIDS 2017 (`Infiltration`: 10 rows, `Heartbleed`: 1 row) fell entirely into the training split because stratification was performed on the binary `Label`. Additionally, `Bot` traffic recall peaked at `78.01%` even for Random Forest.
- **Linear Separability Limits:** `LinearSVC` struggled on non-linear, application-layer attacks (0%–1.3% on Web Attacks and SSH-Patator). Non-linear kernel SVMs (RBF) are computationally prohibitive on 800,000 rows without heavy downsampling.
- **MLP Convergence Budget:** The MLP classifier was capped at 30 epochs (`max_iter=30`) for training speed and triggered a `ConvergenceWarning`; increasing epochs and applying class weighting (e.g., SMOTE) would likely improve its recall on minority web attacks.
- **Offline Batch Processing Only:** The current system evaluates pre-captured flow CSVs rather than sniffing live packets directly on a network interface.

## 7. Team Contributions
- **Dylan Regan:** Data preprocessing pipeline (`csvCleaner.py`), baseline Random Forest prototyping (`project.py`), multi-model comparison and security validation (`train_compare.py`), offline batch evaluation script (`offline_eval.py`), and final documentation.
- **Sean Seurer:** *(Update with Sean's specific contributions—e.g., dataset research and acquisition, feature exploration, testing, demo recording, and report/slide preparation.)*