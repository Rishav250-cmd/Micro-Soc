import csv
import os
import pickle
import shutil
from collections import defaultdict, deque
import numpy as np
import tensorflow as tf

from ml.features import extract_features, parse_timestamp

ARTIFACTS_DIR = "ml/artifacts"
FEEDBACK_FILE = "ml/feedback_logs.csv"
MODEL_PATH = f"{ARTIFACTS_DIR}/microsoc_lstm.keras"
BACKUP_PATH = f"{ARTIFACTS_DIR}/microsoc_lstm_backup.keras"


def load_feedback_sequences(scaler, classes, steps, n_features):
    if not os.path.isfile(FEEDBACK_FILE):
        raise FileNotFoundError(f"No feedback file found at {FEEDBACK_FILE}")

    class_to_idx = {str(c): i for i, c in enumerate(classes)}
    ip_last_time = {}
    ip_windows = defaultdict(lambda: deque(maxlen=steps))

    X, y = [], []
    with open(FEEDBACK_FILE, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            label = row["true_label"].strip()
            # Feedback uses the public API label; existing CSV rows may still
            # contain the model artifact's older internal class name.
            if label == "sql_injection":
                label = "sqli"
            if label not in class_to_idx:
                continue

            log = {
                "time": row["time"],
                "ip": row["ip"],
                "method": row["method"],
                "url": row["url"],
                "status": int(row["status"]),
                "payload": row["payload"],
            }
            ts = parse_timestamp(log["time"])
            vec, _ = extract_features(log, ts, ip_last_time)
            scaled = scaler.transform(vec)[0]
            ip_windows[log["ip"]].append(scaled)

            win = list(ip_windows[log["ip"]])
            pad_len = steps - len(win)
            if pad_len > 0:
                win = [np.zeros(n_features, dtype=np.float32)] * pad_len + win

            X.append(win)
            y.append(class_to_idx[label])

    return np.array(X, dtype=np.float32), np.array(y, dtype=np.int32)


def retrain(epochs=3, lr=1e-4):
    with open(f"{ARTIFACTS_DIR}/scaler.pkl", "rb") as f:
        scaler = pickle.load(f)
    with open(f"{ARTIFACTS_DIR}/label_classes.pkl", "rb") as f:
        classes = pickle.load(f)
    with open(f"{ARTIFACTS_DIR}/model_config.pkl", "rb") as f:
        cfg = pickle.load(f)

    X, y = load_feedback_sequences(scaler, classes, cfg["time_steps"], len(cfg["feature_cols"]))
    if len(X) == 0:
        print("No valid feedback rows to train on.")
        return

    if not os.path.isfile(BACKUP_PATH):
        shutil.copy2(MODEL_PATH, BACKUP_PATH)
        print(f"Saved original model backup to {BACKUP_PATH}")

    model = tf.keras.models.load_model(MODEL_PATH)
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=lr),
        loss="sparse_categorical_crossentropy",
        metrics=["accuracy"],
    )

    print(f"Fine-tuning on {len(X)} feedback samples (epochs={epochs}, lr={lr})...")
    model.fit(X, y, epochs=epochs, batch_size=min(16, len(X)), verbose=1)
    model.save(MODEL_PATH)
    print(f"Updated model saved to {MODEL_PATH}")


if __name__ == "__main__":
    retrain()
