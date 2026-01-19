import streamlit as st
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix
from sklearn.preprocessing import StandardScaler

# ---------------- PAGE CONFIG ----------------
st.set_page_config(page_title="AI-Based NIDS", layout="wide")
st.title("AI-Based Network Intrusion Detection System")

# ---------------- LOAD DATA ----------------
@st.cache_data(show_spinner=True)
def load_data():
    df = pd.read_csv("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")

    # Clean column names
    df.columns = df.columns.str.strip()

    # Replace infinite values
    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    # Convert label
    df["Label"] = df["Label"].apply(lambda x: 1 if x != "BENIGN" else 0)

    # Drop non-numeric columns except Label
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    df = df[numeric_cols]

    # Fill NaN safely
    df = df.fillna(0)

    # Remove rows with extremely large values
    df = df[(df < 1e10).all(axis=1)]

    return df

df = load_data()

st.success("Dataset loaded successfully")
st.write("Dataset shape:", df.shape)

# ---------------- TRAIN TEST SPLIT ----------------
X = df.drop("Label", axis=1)
y = df["Label"]

# Scale features (IMPORTANT)
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

X_train, X_test, y_train, y_test = train_test_split(
    X_scaled, y, test_size=0.25, random_state=42
)

# ---------------- TRAIN MODEL ----------------
st.subheader("Model Training")

if st.button("Train Model"):
    with st.spinner("Training model..."):
        model = RandomForestClassifier(
            n_estimators=100,
            random_state=42,
            n_jobs=-1
        )
        model.fit(X_train, y_train)

        st.session_state.model = model
        st.success("Model trained successfully")

# ---------------- EVALUATION ----------------
if "model" in st.session_state:
    model = st.session_state.model

    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)

    st.subheader("Model Evaluation")
    st.metric("Accuracy", f"{acc*100:.2f}%")

    cm = confusion_matrix(y_test, y_pred)

    fig, ax = plt.subplots()
    sns.heatmap(cm, annot=True, fmt="d", cmap="Reds", ax=ax)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    st.pyplot(fig)

# ---------------- REAL-TIME PREDICTION ----------------
st.subheader("Analyze Custom Traffic")

col1, col2, col3, col4 = st.columns(4)

flow_dur = col1.number_input("Flow Duration", 0.0, 1e7, 1000.0)
packets = col2.number_input("Total Fwd Packets", 0.0, 1e5, 10.0)
pkt_len = col3.number_input("Packet Length Mean", 0.0, 5000.0, 500.0)
active = col4.number_input("Active Mean", 0.0, 1e6, 1000.0)

if st.button("Analyze Traffic"):
    if "model" not in st.session_state:
        st.warning("Please train the model first.")
    else:
        input_data = np.zeros(X.shape[1], dtype=np.float32)
        input_data[0] = flow_dur
        input_data[1] = packets
        input_data[2] = pkt_len
        input_data[3] = active

        input_data = scaler.transform([input_data])

        result = st.session_state.model.predict(input_data)

        if result[0] == 1:
            st.error("🚨 Malicious Traffic Detected")
        else:
            st.success("✅ Benign Traffic")