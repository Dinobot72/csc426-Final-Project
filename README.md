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