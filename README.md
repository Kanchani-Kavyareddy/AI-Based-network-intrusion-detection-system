# AI-Based Network Intrusion Detection System

## Overview
An AI-based Network Intrusion Detection System (NIDS) built using Machine Learning to classify network traffic as **Benign** or **Malicious**.  
The system uses the **CIC-IDS-2017 dataset** and is deployed using **Streamlit**.

## Dataset
- CIC-IDS-2017 (CSV format)
- One CSV file is sufficient for training and evaluation  
- Example: Friday-WorkingHours-Afternoon-DDos.csv

## Model
- Algorithm: Random Forest Classifier
- Type: Supervised Learning
- Labels:
  - 0 → Benign
  - 1 → Malicious

## Features
- Dataset loading and preprocessing
- Model training
- Accuracy calculation
- Confusion matrix visualization
- Live traffic simulation using feature inputs

## Operational Workflow
1. View dashboard overview
2. Train model using dataset
3. Evaluate model performance
4. Simulate live network traffic and predict output

## Technologies
- Python
- Streamlit
- Pandas
- NumPy
- Scikit-learn
- Matplotlib
- Seaborn

## Run Instructions
```bash
pip install -r requirements.txt
streamlit run nids_main.py

## Dataset Information

The dataset is not included in this repository due to GitHub file size limitations.
It can be downloaded from the official CIC-IDS-2017 dataset website.

Dataset Source:
https://www.unb.ca/cic/datasets/ids-2017.html