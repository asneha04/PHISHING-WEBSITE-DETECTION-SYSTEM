
import pandas as pd
from feature_extractor import FeatureExtractor
import pickle
import time

def test_urls():
    urls = [
        # Legitimate High Profile
        "https://www.facebook.com/",
        "https://www.netflix.com/", 
        "https://www.paypal.com/",
        "https://www.microsoft.com/",
        "https://www.instagram.com/",
        "https://twitter.com/",
        "https://www.linkedin.com/",
        
        # Legitimate Tech/Complex
        "https://github.com/",
        "https://stackoverflow.com/",
        "https://www.python.org/",
        
        # Phishing-like (Test patterns)
        # "http://secure-login-apple-id.com", # Example
    ]

    print(f"Testing {len(urls)} legitimate URLs to ensure no false positives...")
    print("-" * 60)
    print(f"{'URL':<40} | {'Pred':<10} | {'Conf':<6} | {'Status'}")
    print("-" * 60)

    # Load resources once
    try:
        model = pickle.load(open('final_phishing_model.pkl', 'rb'))
        scaler = pickle.load(open('scaler.pkl', 'rb'))
        try:
            feature_columns = pickle.load(open('feature_columns.pkl', 'rb'))
        except Exception:
            feature_columns = None
    except Exception as e:
        print(f"Error loading model: {e}")
        return

    failures = 0
    
    for url in urls:
        try:
            # Extract
            extractor = FeatureExtractor(url, use_online_features=False)
            features_df = extractor.get_features_df()
            
            # Align columns using saved feature columns
            if feature_columns:
                expected_cols = feature_columns
            elif hasattr(model, 'feature_names_in_'):
                expected_cols = list(model.feature_names_in_)
            else:
                expected_cols = [c for c in features_df.columns if c != 'website_launch_date']

            # Fill missing / reorder
            for col in expected_cols:
                if col not in features_df.columns:
                    features_df[col] = 0
            features_df = features_df[expected_cols]

            # Predict
            scaled = scaler.transform(features_df)
            pred = model.predict(scaled)[0]
            proba = model.predict_proba(scaled)[0]
            confidence = max(proba) * 100
            
            # Check result
            status = "[PASS]" if pred == "legitimate" else "[FAIL]"
            if pred == "phishing": failures += 1
            if confidence < 80 and pred == "legitimate":
                status = "[LOW CONF]"
            
            print(f"{url[:40]:<40} | {pred:<10} | {confidence:.1f}% | {status}")
            
        except Exception as e:
            print(f"{url[:40]:<40} | ERROR      | 0.0%  | {e}")
            failures += 1

    print("-" * 60)
    print(f"Total Failures: {failures}/{len(urls)}")

if __name__ == "__main__":
    test_urls()
