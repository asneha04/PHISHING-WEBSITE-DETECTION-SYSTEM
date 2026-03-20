
# 🛡️ PhishGuard - Advanced Phishing Detection System

## Overview
**PhishGuard** is an enterprise-grade, real-time phishing detection system powered by machine learning. It analyzes URLs using a **Random Forest Classifier** trained on over **11,000 legitimate and phishing websites**.

Unlike traditional blacklists, PhishGuard extracts **live features** from the target URL, including:
- **Domain Age & Registration Data** (WHOIS)
- **Content Age** (Wayback Machine First Seen)
- **HTML & JavaScript Analysis** (Obfuscation detection)
- **DNS Records & SSL Validity**

## 🚀 Key Features
- **Smart Age verification**: Distinguishes between "Domain Registration Date" (e.g., 2000) and "Content Launch Date" (e.g., 2015) to detect repurposed domains.
- **Fail-Safe Data Extraction**: Multi-layered fallback system (Library -> Socket -> Copyright Heuristic) ensures critical data is always retrieved.
- **Real-Time Analysis**: Fetches live content to detect zero-day phishing sites.
- **Interactive Dashboard**: Modern, dark-themed UI built with Streamlit.

## 🛠️ Tech Stack
- **Language**: Python 3.8+
- **Frontend**: Streamlit
- **ML Model**: Scikit-Learn (Random Forest)
- **Data Gathering**: `python-whois`, `requests` (Wayback Machine API), `BeautifulSoup`, `tldextract`

## 📦 Installation (Local)

1.  **Clone the Repository**
    ```bash
    git clone https://github.com/yourusername/phishguard.git
    cd phishguard
    ```

2.  **Install Dependencies**
    ```bash
    pip install -r requirements.txt
    ```

3.  **Run the Application**
    ```
    python -m streamlit run app.py
    ```

## ☁️ Running on Google Colab
To run this project in Google Colab (Cloud), use the provided `Phishing_Detection_Colab.ipynb` notebook.
1.  Upload the project files (`app.py`, `feature_extractor.py`, `final_phishing_model.pkl`, `scaler.pkl`) to Colab.
2.  Run the notebook cells to install dependencies.
3.  The notebook uses `localtunnel` to give you a public URL for the Streamlit app.

## 📂 Project Structure
- `app.py`: Main Streamlit dashboard application.
- `feature_extractor.py`: Core logic for extracting URL and content features.
- `final_phishing_model.pkl`: Pre-trained Random Forest model.
- `scaler.pkl`: Feature scaler for normalization.
- `requirements.txt`: List of dependencies.

## 📝 Usage
1.  Enter a URL (e.g., `http://example.com`) in the input field.
2.  Click **"Analyze URL"**.
3.  View the **Safety Score**, **Domain Age**, **Content Age**, and detailed feature breakdown.
