
import pandas as pd
import numpy as np
from feature_extractor import FeatureExtractor
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, classification_report
import pickle
from tqdm import tqdm

# Enable tqdm for pandas
tqdm.pandas()

# ==============================================================
# IMPORTANT: This script re-extracts features from every URL in
# the dataset using FeatureExtractor(use_online_features=False).
# This guarantees the model trains on the SAME feature values
# it will see at inference time — eliminating distribution mismatch.
# ==============================================================

def process_url(url):
    """Extract features for a single URL using the same pipeline as inference."""
    try:
        extractor = FeatureExtractor(url, use_online_features=False)
        return extractor.get_features_dict()
    except Exception as e:
        print(f"Error processing {url}: {e}")
        return None


def main():
    print("=" * 60)
    print("PhishGuard Model Training Pipeline")
    print("=" * 60)

    # --- 1. Load Dataset ---
    print("\n[1/6] Loading dataset...")
    try:
        df = pd.read_csv('dataset_phishing.csv')
        print(f"  Dataset loaded: {len(df)} rows")
    except FileNotFoundError:
        print("  ERROR: dataset_phishing.csv not found!")
        return

    if 'url' not in df.columns or 'status' not in df.columns:
        print("  ERROR: Required 'url'/'status' columns not found.")
        return

    # --- 2. Extract features using FeatureExtractor (offline mode) ---
    print("\n[2/6] Extracting features from URLs (offline mode, no HTTP)...")
    print("  This uses the SAME FeatureExtractor used at inference time.")
    
    features_list = []
    labels = []
    errors = 0
    
    for idx, row in tqdm(df.iterrows(), total=len(df), desc="  Extracting"):
        features = process_url(row['url'])
        if features:
            features_list.append(features)
            labels.append(row['status'])
        else:
            errors += 1

    print(f"  Extracted: {len(features_list)} successful, {errors} errors")

    # --- 3. Prepare features ---
    print("\n[3/6] Preparing feature matrix...")
    X = pd.DataFrame(features_list)
    y = pd.Series(labels)
    
    # Drop non-predictive features
    drop_cols = ['website_launch_date']
    X = X.drop(columns=[c for c in drop_cols if c in X.columns], errors='ignore')
    X = X.fillna(0)
    
    feature_columns = list(X.columns)
    print(f"  Features: {len(feature_columns)}")
    print(f"  Target distribution: {y.value_counts().to_dict()}")

    # --- 4. Split & Scale ---
    print("\n[4/6] Splitting and scaling...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"  Train: {len(X_train)}, Test: {len(X_test)}")

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # --- 5. Train Model ---
    print("\n[5/6] Training Random Forest (tuned + calibrated)...")
    
    base_rf = RandomForestClassifier(
        n_estimators=300,
        max_depth=25,
        min_samples_split=5,
        min_samples_leaf=2,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1
    )
    
    # Calibrate for sharper confidence scores
    model = CalibratedClassifierCV(base_rf, cv=5, method='isotonic')
    model.fit(X_train_scaled, y_train)
    print("  Training complete.")

    # --- 6. Evaluate ---
    print("\n[6/6] Evaluating...")
    y_pred = model.predict(X_test_scaled)
    acc = accuracy_score(y_test, y_pred)
    print(f"  Accuracy: {acc:.4f}")
    print(f"\n  Classification Report:\n")
    print(classification_report(y_test, y_pred))

    # Confidence distribution
    probas = model.predict_proba(X_test_scaled)
    max_probas = np.max(probas, axis=1) * 100
    print(f"  Confidence Distribution:")
    print(f"    Mean:   {max_probas.mean():.1f}%")
    print(f"    Median: {np.median(max_probas):.1f}%")
    print(f"    Min:    {max_probas.min():.1f}%")
    print(f"    Max:    {max_probas.max():.1f}%")
    print(f"    >=85%:  {(max_probas >= 85).sum()}/{len(max_probas)} ({(max_probas >= 85).mean()*100:.1f}%)")
    print(f"    >=90%:  {(max_probas >= 90).sum()}/{len(max_probas)} ({(max_probas >= 90).mean()*100:.1f}%)")

    # --- Save ---
    print("\nSaving model artifacts...")
    pickle.dump(model, open('final_phishing_model.pkl', 'wb'))
    pickle.dump(scaler, open('scaler.pkl', 'wb'))
    pickle.dump(feature_columns, open('feature_columns.pkl', 'wb'))
    print("  Saved: final_phishing_model.pkl, scaler.pkl, feature_columns.pkl")
    print("\n" + "=" * 60)
    print("DONE - Model ready for production use.")
    print("=" * 60)


if __name__ == "__main__":
    main()
