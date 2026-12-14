# Anomaly-Based Intrusion Detection System (IDS)

**Authors:** Dylan Regan, Sean Seurer  
**Course:** CSC 426 – Cybersecurity  

## 1. Project Purpose
Traditional signature-based Intrusion Detection Systems struggle to detect novel or zero-day attacks because they rely on known attack patterns. This project implements a behavioral, machine-learning-based IDS trained on the **CICIDS 2017** network traffic benchmark dataset. It preprocesses raw network flow captures, trains and compares three classifiers (**Random Forest**, **Linear SVM**, and **Neural Network / MLP**), validates detection performance across isolated attack vectors, and provides an offline batch evaluation script that flags malicious traffic with confidence scores.

## 2. Repository Structure
```text
.
├── csvCleaner.py          # Cleans raw CICIDS 2017 CSVs and builds combined multi-attack dataset
├── project.py             # Baseline Random Forest prototype on DDoS traffic
├── train_compare.py       # Trains RF, LinearSVC, and MLP; runs security validation & generates charts
├── offline_eval.py        # Offline batch traffic evaluator that outputs detection alerts & logs
├── requirements.txt       # Python dependencies
├── sample_data/           # Small sample dataset included for quick testing without full CICIDS download
│   └── sample_traffic.csv
└── results/               # Generated metrics tables and comparison chart
    ├── model_comparison.csv
    ├── security_validation.csv
    └── model_comparison.png

## 3. Run the offline evaluator

Run these commands from the `csc426-Final-Project` directory. A virtual environment avoids installing packages into the operating system's managed Python environment. The included `random_forest.joblib` was saved with scikit-learn 1.9.1, so install that version when using this model.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt "scikit-learn==1.9.1"
python offline_eval.py --model models/random_forest.joblib --input sample_data/sample_traffic.csv
```

The evaluator saves detected flows to `results/alerts_log.csv` by default. Set `--output path/to/file.csv` to choose another location. To use the environment again later, activate it with `source .venv/bin/activate` before running the evaluator.

If virtual environment creation fails because `venv` or `ensurepip` is missing, install your system's `python3-venv` package and retry. If pip cannot install scikit-learn 1.9.1 for your Python version, use a supported Python version for this environment or retrain the model with the scikit-learn version you install. Serialized scikit-learn models may fail to load with a different version.
