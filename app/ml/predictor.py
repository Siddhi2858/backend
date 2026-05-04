import joblib
import os
import pandas as pd
from app.ml.features import extract_features, extract_semgrep_features

def get_model():
    model_path = os.path.join(os.path.dirname(__file__), 'model.pkl')
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model file not found at {model_path}. Please train the model first.")
    
    data = joblib.load(model_path)
    return data['model'], data.get('feature_names'), data.get('scaler')

def predict_severity(code: str) -> str:
    """
    Predicts the severity of a given code snippet using the trained model.
    Steps:
    1. Extract features
    2. Scale features using the saved scaler (CRITICAL for accuracy)
    3. Apply custom probability thresholds (not default predict)
    4. Apply Semgrep hybrid override for runtime HIGH detection
    5. Return HIGH / MEDIUM / LOW
    """
    if not code:
        return "LOW"

    try:
        model, feature_names, scaler = get_model()
    except Exception as e:
        print(f"Warning: {e}")
        return "LOW"

    # 1. Extract features
    features_dict = extract_features(code)

    # 2. Build DataFrame and align columns
    features_df = pd.DataFrame([features_dict])
    if feature_names:
        for col in feature_names:
            if col not in features_df.columns:
                features_df[col] = 0
        features_df = features_df[feature_names]

    # 3. Apply scaler (must match training transform)
    if scaler is not None:
        scaled = scaler.transform(features_df)
        features_df = pd.DataFrame(scaled, columns=features_df.columns)

    # 4. Custom threshold prediction (must match train_model.py exactly)
    if hasattr(model, "predict_proba"):
        probs = model.predict_proba(features_df)[0]

        # Pull medium_risk_score so the uncertain-low trap is MEDIUM-aware
        med_risk = features_dict.get("medium_risk_score", 0)

        # HIGH gate: 0.35 (loosened from 0.40 to offset redistributed weights)
        if probs[2] > 0.35:
            predicted_label = "HIGH"

        # Uncertain-low trap: only force LOW when medium features are also absent
        elif max(probs) < 0.45 and med_risk < 2:
            predicted_label = "LOW"

        # MEDIUM gate: 0.38 (lowered from 0.52 — key change for MEDIUM recall)
        elif probs[1] > 0.38 and probs[1] > probs[0]:
            predicted_label = "MEDIUM"

        elif probs[0] > 0.68:
            predicted_label = "LOW"

        else:
            predicted_label = "LOW"

    else:
        prediction = int(model.predict(features_df)[0])
        severity_map = {0: 'LOW', 1: 'MEDIUM', 2: 'HIGH'}
        predicted_label = severity_map.get(prediction, 'LOW')

    # 5. Hybrid final check: Semgrep hard-override for real-world HIGH
    #    Applied after proba path so it always wins regardless of threshold branch
    semgrep_results = extract_semgrep_features(code)
    if semgrep_results.get("num_high_issues", 0) > 0:
        predicted_label = "HIGH"

    return predicted_label

def calculate_security_score(results) -> int:
    """
    Calculates overall security score based on prediction results.
    results: List of severity strings (e.g., ['HIGH', 'LOW', 'MEDIUM']) or list of dicts returning severity.
    Formula: Score = 100 - (High*10 + Medium*5 + Low*2)
    Min score = 0, Max score = 100
    """
    high_count = 0
    medium_count = 0
    low_count = 0

    for item in results:
        sev = ""
        if isinstance(item, str):
            sev = item.upper()
        elif isinstance(item, dict):
            sev = str(item.get('severity', '')).upper()
            
        if sev == 'HIGH':
            high_count += 1
        elif sev == 'MEDIUM':
            medium_count += 1
        elif sev == 'LOW':
            low_count += 1

    score = 100 - (high_count * 10 + medium_count * 5 + low_count * 2)
    return max(0, min(100, score))
