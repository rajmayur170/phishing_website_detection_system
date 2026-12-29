"""Train the phishing model with scikit-learn Random Forest. Run once: python train_model.py"""
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from ucimlrepo import fetch_ucirepo

from feature_extractor import extract_features


def main():
    print("Downloading dataset (PhiUSIIL, UCI id 967)...")
    data = fetch_ucirepo(id=967).data

    df = pd.DataFrame([extract_features(u) for u in data.features["URL"]])
    # Dataset labels: 0 = phishing. Model labels: 1 = phishing.
    df["is_phishing"] = data.targets.iloc[:, 0].eq(0).astype(int).to_numpy()
    df = df.drop_duplicates().reset_index(drop=True)

    X, y = df.drop(columns="is_phishing"), df["is_phishing"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.15, random_state=42, stratify=y)

    model = RandomForestClassifier(
        n_estimators=200, min_samples_leaf=2, class_weight="balanced_subsample",
        random_state=42, n_jobs=-1)
    model.fit(X_train, y_train)

    print(classification_report(y_test, model.predict(X_test),
                                target_names=["Legitimate", "Phishing"]))
    joblib.dump({"model": model, "model_name": "Random Forest",
                 "feature_columns": list(X.columns)}, "phishing_model.joblib", compress=3)
    print("Saved phishing_model.joblib")


if __name__ == "__main__":
    main()
