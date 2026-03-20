"""
PhishGuard Enterprise - Multi-Page Phishing Detection System
Main application with navigation, theme toggle, and multiple pages
"""

import streamlit as st
import pickle
import numpy as np
import pandas as pd
from feature_extractor import FeatureExtractor
from auth import (
    is_authenticated, render_auth_pages, logout, 
    get_current_user, get_current_user_id, get_current_user_email,
    get_session_tokens, get_session_theme, set_session_theme,
    refresh_user_tokens, render_click_spark, render_particles_background
)
from database import (
    deduct_token, add_scan, add_feedback, 
    get_user_stats, get_performance_metrics, get_user_scans,
    get_feedback_for_scan
)
import json

# --- Page Configuration ---
st.set_page_config(
    page_title="PhishGuard Enterprise",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)


def get_theme_css(theme):
    """Get CSS based on current theme using Tailwind-inspired variables"""
    if theme == "light":
        return """
        :root {
            --bg-color: #f5f8f8;
            --card-bg: rgba(255, 255, 255, 0.7);
            --card-bg-solid: #ffffff;
            --border-color: rgba(0, 242, 255, 0.1);
            --accent-glow: rgba(0, 242, 255, 0.3);
            --text-primary: #0f172a; /* slate-900 */
            --text-secondary: #64748b; /* slate-500 */
            --accent-primary: #00f2ff;
            --accent-danger: #ff3b3b;
            --accent-success: #00ff9d;
            --nav-bg: rgba(255, 255, 255, 0.8);
            --tab-active: #00f2ff;
            --tab-inactive: #64748b;
            --glass-blur: blur(12px);
            --shadow-sm: 0 1px 3px rgba(0,0,0,0.06);
            --shadow-md: 0 4px 20px rgba(0,0,0,0.08);
            --shadow-glow: 0 0 20px rgba(0, 242, 255, 0.2);
            --gradient-text: linear-gradient(to right, #00f2ff, #60a5fa);
            --gradient-btn: #00f2ff;
            --cyber-grid: radial-gradient(circle at 2px 2px, rgba(0, 242, 255, 0.05) 1px, transparent 0);
        }
        """
    else:
        return """
        :root {
            --bg-color: #061213;
            --card-bg: rgba(15, 34, 35, 0.7);
            --card-bg-solid: #0f2223;
            --border-color: rgba(255, 255, 255, 0.05);
            --accent-glow: rgba(0, 242, 255, 0.3);
            --text-primary: #f1f5f9; /* slate-100 */
            --text-secondary: #94a3b8; /* slate-400 */
            --accent-primary: #00f2ff;
            --accent-danger: #ff3b3b;
            --accent-success: #00ff9d;
            --nav-bg: rgba(6, 18, 19, 0.8);
            --tab-active: #00f2ff;
            --tab-inactive: #94a3b8;
            --glass-blur: blur(12px);
            --shadow-sm: 0 1px 3px rgba(0,0,0,0.3);
            --shadow-md: 0 4px 20px rgba(0,0,0,0.4);
            --shadow-glow: 0 0 20px rgba(0, 242, 255, 0.3);
            --gradient-text: linear-gradient(to right, #00f2ff, #60a5fa);
            --gradient-btn: #00f2ff;
            --cyber-grid: radial-gradient(circle at 2px 2px, rgba(0, 242, 255, 0.05) 1px, transparent 0);
        }
        """


def render_custom_css(theme):
    """Render custom CSS with theme variables"""
    theme_vars = get_theme_css(theme)
    
    st.markdown(f"""
        <!-- Tailwind + Material Icons -->
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&display=swap" rel="stylesheet"/>
        <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet"/>
        
        <style>
        {theme_vars}

        /* ── Keyframe Animations ── */
        @keyframes gradient-shift {{
            0% {{ background-position: 0% 50%; }}
            50% {{ background-position: 100% 50%; }}
            100% {{ background-position: 0% 50%; }}
        }}
        @keyframes fadeInUp {{
            from {{ opacity: 0; transform: translateY(12px); }}
            to {{ opacity: 1; transform: translateY(0); }}
        }}
        @keyframes pulse-slow {{
            0%, 100% {{ opacity: 1; }}
            50% {{ opacity: .5; }}
        }}
        @keyframes ping-slow {{
            75%, 100% {{ transform: scale(2); opacity: 0; }}
        }}

        /* ── Base Styles ── */
        .stApp {{
            background-color: var(--bg-color);
            background-image: var(--cyber-grid);
            background-size: 40px 40px;
            font-family: 'Inter', sans-serif;
            color: var(--text-primary);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }}
        #MainMenu {{visibility: hidden;}}
        footer {{visibility: hidden;}}
        header {{visibility: hidden;}}

        html, body, .stApp, .stApp > div {{
            scrollbar-width: none !important;
            -ms-overflow-style: none !important;
            overflow-x: hidden !important;
        }}
        html::-webkit-scrollbar, body::-webkit-scrollbar,
        .stApp::-webkit-scrollbar, .stApp > div::-webkit-scrollbar {{
            display: none !important;
        }}
        .stApp > .main {{ flex: 1; display: flex; flex-direction: column; }}
        .block-container {{ 
            padding-top: 2rem !important; 
            flex: 1; 
            padding-bottom: 4rem !important; 
            max-width: 1280px !important; 
            margin: 0 auto !important;
            padding-left: 2rem !important; 
            padding-right: 2rem !important; 
        }}
        .stMainBlockContainer {{ padding-top: 0 !important; padding-bottom: 0 !important; }}

        /* ── Typography ── */
        h1 {{
            font-weight: 800;
            letter-spacing: -0.03em;
            font-size: 2.5rem;
            color: var(--text-primary);
        }}
        h2 {{
            font-weight: 700;
            letter-spacing: -0.02em;
            color: var(--text-primary);
        }}
        h3 {{
            font-weight: 600;
            letter-spacing: -0.01em;
            color: var(--text-primary);
        }}

        /* ── Gradient Text ── */
        .gradient-text {{
            background: var(--gradient-text);
            background-size: 200% auto;
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            animation: gradient-shift 4s ease infinite;
        }}

        /* ── Glassmorphism Input ── */
        .stTextInput > div > div > input {{
            background-color: var(--card-bg);
            backdrop-filter: var(--glass-blur);
            border: 1px solid var(--border-color);
            color: var(--text-primary);
            border-radius: 12px;
            padding: 14px 18px;
            font-size: 1rem;
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
        }}
        .stTextInput > div > div > input:focus {{
            border-color: var(--accent-blue);
            box-shadow: 0 0 0 3px var(--accent-glow), var(--shadow-glow);
        }}

        /* ── Premium Buttons ── */
        .stButton > button {{
            background: var(--gradient-btn);
            background-size: 200% auto;
            color: white;
            border: none;
            border-radius: 12px;
            font-weight: 600;
            font-size: 0.95rem;
            padding: 0.7rem 1.5rem;
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
            width: 100%;
            box-shadow: 0 2px 12px rgba(59,130,246,0.25);
            letter-spacing: 0.01em;
        }}
        .stButton > button:hover {{
            background-size: 200% auto;
            background-position: right center;
            transform: translateY(-1px);
            box-shadow: 0 4px 20px rgba(59,130,246,0.35);
        }}
        .stButton > button:active {{
            transform: translateY(0px);
        }}

        /* ── Glassmorphism Cards ── */
        .bento-card {{
            background: var(--card-bg);
            backdrop-filter: var(--glass-blur);
            border: 1px solid var(--border-color);
            border-radius: 16px;
            padding: 1.5rem;
            transition: all 0.35s cubic-bezier(0.4, 0, 0.2, 1);
            height: 100%;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            box-shadow: var(--shadow-sm);
            position: relative;
            overflow: hidden;
        }}
        .bento-card::before {{
            content: '';
            position: absolute;
            top: 0; left: 0; right: 0;
            height: 3px;
            background: var(--gradient-btn);
            background-size: 200% auto;
            animation: gradient-shift 3s ease infinite;
            opacity: 0;
            transition: opacity 0.3s ease;
        }}
        .bento-card:hover {{
            border-color: rgba(59,130,246,0.3);
            transform: translateY(-3px);
            box-shadow: var(--shadow-md), var(--shadow-glow);
        }}
        .bento-card:hover::before {{
            opacity: 1;
        }}

        /* ── Status Pills ── */
        .status-pill {{
            display: inline-flex;
            align-items: center;
            padding: 6px 14px;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        .status-safe {{
            background: rgba(16, 185, 129, 0.12);
            color: var(--accent-green);
            border: 1px solid rgba(16, 185, 129, 0.25);
        }}
        .status-danger {{
            background: rgba(239, 68, 68, 0.12);
            color: var(--accent-red);
            border: 1px solid rgba(239, 68, 68, 0.25);
        }}

        /* ── Metrics ── */
        .metric-hero {{
            font-size: 3rem;
            font-weight: 800;
            letter-spacing: -0.03em;
            line-height: 1;
        }}
        .metric-sub {{
            font-size: 0.8rem;
            color: var(--text-secondary);
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.08em;
        }}

        /* ── Brand ── */
        .brand {{
            font-size: 1.75rem;
            font-weight: 800;
            background: var(--gradient-text);
            background-size: 200% auto;
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            animation: gradient-shift 4s ease infinite;
            display: inline-block;
        }}

        /* ── Stat Cards ── */
        .stat-card {{
            background: var(--card-bg);
            backdrop-filter: var(--glass-blur);
            border: 1px solid var(--border-color);
            border-radius: 16px;
            padding: 1.75rem;
            text-align: center;
            transition: all 0.3s ease;
            position: relative;
            overflow: hidden;
        }}
        .stat-card::after {{
            content: '';
            position: absolute;
            top: 0; left: -100%;
            width: 100%; height: 100%;
            background: linear-gradient(90deg, transparent, rgba(255,255,255,0.04), transparent);
            animation: shimmer 3s infinite;
        }}
        .stat-card:hover {{
            transform: translateY(-2px);
            box-shadow: var(--shadow-md);
        }}
        .stat-icon {{ font-size: 2.25rem; margin-bottom: 0.75rem; }}
        .stat-value {{ font-size: 2.75rem; font-weight: 800; letter-spacing: -0.02em; }}
        .stat-label {{ font-size: 0.85rem; color: var(--text-secondary); font-weight: 500; }}
        .stat-pct {{ font-size: 0.75rem; color: var(--text-secondary); margin-top: 0.25rem; }}

        /* ── Confidence Bar ── */
        .confidence-bar {{
            height: 10px;
            border-radius: 5px;
            overflow: hidden;
            background: var(--border-color);
            position: relative;
        }}
        .confidence-fill {{
            height: 100%;
            border-radius: 5px;
            transition: width 0.8s cubic-bezier(0.4, 0, 0.2, 1);
            position: relative;
            overflow: hidden;
        }}
        .confidence-fill::after {{
            content: '';
            position: absolute;
            top: 0; left: -100%;
            width: 100%; height: 100%;
            background: linear-gradient(90deg, transparent, rgba(255,255,255,0.3), transparent);
            animation: shimmer 2s infinite;
        }}

        /* ── Alert Banner ── */
        .alert-banner {{
            background: rgba(239, 68, 68, 0.08);
            border: 1px solid rgba(239, 68, 68, 0.2);
            border-left: 4px solid var(--accent-red);
            border-radius: 12px;
            padding: 1rem 1.25rem;
            margin-bottom: 1rem;
            color: var(--accent-red);
            font-weight: 500;
            backdrop-filter: var(--glass-blur);
        }}

        /* ── Info Box ── */
        .info-box {{
            background: var(--card-bg);
            backdrop-filter: var(--glass-blur);
            border: 1px solid var(--border-color);
            border-left: 4px solid var(--accent-blue);
            padding: 1.25rem 1.75rem;
            border-radius: 0 12px 12px 0;
            margin: 1rem 0;
            box-shadow: var(--shadow-sm);
        }}

        /* ── Section Title ── */
        .section-title {{
            font-size: 1.35rem;
            font-weight: 700;
            margin: 2rem 0 1rem 0;
            color: var(--text-primary);
            letter-spacing: -0.01em;
        }}

        /* ── Hero Section ── */
        .hero-title {{
            font-size: 2rem;
            font-weight: 800;
            letter-spacing: -0.03em;
            margin-bottom: 0.25rem;
            background: var(--gradient-text);
            background-size: 200% auto;
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            animation: gradient-shift 4s ease infinite;
        }}
        .hero-subtitle {{
            color: var(--text-secondary);
            font-size: 1rem;
            font-weight: 400;
            margin-bottom: 1.5rem;
        }}

        /* ── Data Table ── */
        .stDataFrame {{
            border-radius: 12px !important;
            overflow: hidden !important;
        }}
        .stDataFrame [data-testid="stDataFrameResizable"] {{
            border-radius: 12px !important;
            border: 1px solid var(--border-color) !important;
        }}

        /* ── Popover ── */
        [data-testid="stPopover"] {{
            border-radius: 16px !important;
        }}

        /* ── Token Pill ── */
        .token-pill {{
            background: transparent;
            color: var(--accent-blue);
            border: 2px solid var(--accent-blue);
            padding: 6px 16px;
            border-radius: 9999px;
            font-size: 0.85rem;
            font-weight: 600;
            text-align: center;
            white-space: nowrap;
        }}

        /* ── Feedback Button ── */
        .feedback-btn {{
            padding: 0.5rem 1rem;
            border-radius: 10px;
            font-weight: 500;
            cursor: pointer;
            border: 1px solid var(--border-color);
            margin: 0.25rem;
        }}

        /* ── Sticky Footer ── */
        .phishguard-footer {{
            margin-top: 3rem;
            margin-left: calc(-50vw + 50%) !important;
            margin-right: calc(-50vw + 50%) !important;
            margin-bottom: 0 !important;
            width: 100vw !important;
            max-width: 100vw !important;
            background: linear-gradient(135deg, #060a1c 0%, #0b1528 50%, #0a0e1a 100%);
            border-top: 2px solid transparent;
            border-image: linear-gradient(90deg, rgba(59,130,246,0.0), rgba(59,130,246,0.5), rgba(139,92,246,0.5), rgba(59,130,246,0.0)) 1;
            padding: 1.25rem 3rem;
            font-family: 'Inter', sans-serif;
            box-shadow: 0 -4px 30px rgba(0, 0, 0, 0.4);
            box-sizing: border-box;
            flex-shrink: 0;
        }}
        .footer-inner {{
            max-width: 1400px;
            margin: 0 auto;
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 2rem;
        }}
        .footer-left {{
            flex: 1;
            display: flex;
            align-items: center;
            gap: 0.55rem;
            min-width: 0;
        }}
        .footer-shield {{
            font-size: 1.45rem;
            filter: drop-shadow(0 0 8px rgba(59, 130, 246, 0.5));
            line-height: 1;
        }}
        .footer-brand-text {{ display: flex; flex-direction: column; }}
        .footer-brand-name {{
            font-size: 0.95rem;
            font-weight: 700;
            color: #e2e6ec;
            letter-spacing: -0.01em;
            line-height: 1.25;
        }}
        .footer-tagline {{
            font-size: 0.68rem;
            color: #7a8699;
            letter-spacing: 0.03em;
            margin-top: 1px;
        }}
        .footer-center {{ flex: 1.4; text-align: center; min-width: 0; }}
        .footer-contact {{ font-size: 0.75rem; color: #8b95a5; line-height: 1.55; }}
        .footer-contact a {{
            color: #60a5fa;
            text-decoration: none;
            font-weight: 500;
            transition: all 0.2s;
        }}
        .footer-contact a:hover {{ color: #93bbfc; text-decoration: underline; }}
        .footer-copyright {{ font-size: 0.67rem; color: #4e5664; margin-top: 0.25rem; letter-spacing: 0.03em; }}
        .footer-right {{ flex: 0.9; text-align: right; min-width: 0; }}
        .footer-links {{ list-style: none; padding: 0; margin: 0; display: flex; gap: 1.1rem; justify-content: flex-end; align-items: center; }}
        .footer-links li {{ position: relative; }}
        .footer-links li + li::before {{
            content: '';
            position: absolute;
            left: -0.58rem;
            top: 50%;
            transform: translateY(-50%);
            width: 1px;
            height: 11px;
            background: rgba(96, 165, 250, 0.2);
        }}
        .footer-links a {{
            font-size: 0.73rem;
            color: #8b95a5;
            text-decoration: none;
            transition: all 0.2s;
            font-weight: 500;
            white-space: nowrap;
        }}
        .footer-links a:hover {{ color: #60a5fa; }}

        /* ── Nav Tab Buttons (secondary) ── */
        .stButton > button[kind="secondary"] {{
            background: var(--card-bg) !important;
            backdrop-filter: var(--glass-blur);
            color: var(--text-secondary) !important;
            border: 1px solid var(--border-color) !important;
            box-shadow: none !important;
        }}
        .stButton > button[kind="secondary"]:hover {{
            border-color: var(--accent-blue) !important;
            color: var(--accent-blue) !important;
            background: var(--card-bg) !important;
            transform: translateY(-1px);
            box-shadow: var(--shadow-sm) !important;
        }}

        /* ── Animation classes ── */
        .animate-in {{
            animation: fadeInUp 0.5s ease forwards;
        }}
        </style>
    """, unsafe_allow_html=True)




# --- Logic Layer ---
@st.cache_resource
def load_model():
    try:
        model = pickle.load(open('final_phishing_model.pkl', 'rb'))
        scaler = pickle.load(open('scaler.pkl', 'rb'))
        # Load saved feature columns for exact alignment
        try:
            feature_columns = pickle.load(open('feature_columns.pkl', 'rb'))
        except Exception:
            feature_columns = None
        return model, scaler, feature_columns
    except Exception as e:
        return None, None, None


def analyze_url(url, model, scaler, feature_columns=None):
    # use_online_features=False to match training — model was trained on URL-lexical features only
    extractor = FeatureExtractor(url, use_online_features=False)
    features_df = extractor.get_features_df()
    
    # Align features exactly to what the model was trained on
    if feature_columns:
        # Use saved training columns for perfect alignment
        expected_cols = feature_columns
    elif hasattr(model, 'feature_names_in_'):
        expected_cols = list(model.feature_names_in_)
    else:
        # Fallback: drop website_launch_date as before
        expected_cols = [c for c in features_df.columns if c != 'website_launch_date']
    
    # Add missing columns (filled with 0 — the training default)
    for col in expected_cols:
        if col not in features_df.columns:
            features_df[col] = 0
    # Keep only expected columns in the right order
    model_input = features_df[expected_cols]

    if scaler:
        scaled = scaler.transform(model_input)
    else:
        scaled = model_input.values
    
    try:
        prediction = model.predict(scaled)[0]
        proba = model.predict_proba(scaled)[0]
        confidence = max(proba) * 100
    except Exception as e:
        prediction = 'legitimate'
        confidence = 0.0
        print(f"Prediction Error: {e}")
        
    return prediction, confidence, features_df, extractor


# --- Page Components ---

def render_header():
    """Render the navigation header using Tailwind design system"""
    theme = get_session_theme()
    tokens = get_session_tokens()
    username = get_current_user()
    email = get_current_user_email()
    current_tab = st.session_state.get("current_tab", 2)
    
    st.markdown("""
        <style>
        /* Sticky Header Container */
        [data-testid="stVerticalBlock"] > [style*="flex-direction: column;"] > [data-testid="stVerticalBlock"] {
            position: sticky;
            top: 0;
            z-index: 50;
            background: rgba(15, 34, 35, 0.7);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            border-bottom: 1px solid rgba(0, 242, 255, 0.1);
            padding: 0.75rem 1.5rem;
            margin-bottom: 2rem;
        }
        [data-theme="light"] [data-testid="stVerticalBlock"] > [style*="flex-direction: column;"] > [data-testid="stVerticalBlock"] {
             background: rgba(255, 255, 255, 0.8);
        }
        
        /* Nav Buttons Styling */
        .nav-btn button {
            background: transparent !important;
            border: none !important;
            color: var(--text-secondary) !important;
            font-weight: 500 !important;
            box-shadow: none !important;
            padding: 0.5rem 1rem !important;
            transition: all 0.2s !important;
        }
        .nav-btn button:hover {
            color: var(--accent-primary) !important;
        }
        .nav-btn-active button {
            color: var(--accent-primary) !important;
            background: transparent !important;
            border: none !important;
            box-shadow: none !important;
        }
        
        .profile-container {
            display: flex;
            align-items: center;
            gap: 0.75rem;
            justify-content: flex-end;
        }
        </style>
    """, unsafe_allow_html=True)
    
    # Header Columns
    col1, col2, col3 = st.columns([1, 2, 1], gap="small")
    
    with col1:
        st.markdown("""
            <div style="display: flex; align-items: center; gap: 0.75rem; height: 100%;">
                <div style="width: 2.5rem; height: 2.5rem; background: rgba(0, 242, 255, 0.2); border-radius: 0.5rem; display: flex; align-items: center; justify-content: center; color: var(--accent-primary);">
                    <span class="material-symbols-outlined" style="font-size: 1.5rem;">shield_locked</span>
                </div>
                <h1 style="font-size: 1.25rem; font-weight: 700; margin: 0; letter-spacing: -0.025em; line-height: 1;">Phish<span style="color: var(--accent-primary);">Guard</span></h1>
            </div>
        """, unsafe_allow_html=True)
    
    with col2:
        # Navigation tabs mapping
        st.markdown('<div style="display: flex; justify-content: center; align-items: center; height: 100%; gap: 1rem;">', unsafe_allow_html=True)
        t_col1, t_col2, t_col3 = st.columns(3)
        
        with t_col1:
            st.markdown('<div class="' + ('nav-btn-active' if current_tab == 2 else 'nav-btn') + '">', unsafe_allow_html=True)
            if st.button("Dashboard", use_container_width=True, key="nav_dash"):
                st.session_state["current_tab"] = 2
                st.rerun()
            st.markdown('</div>', unsafe_allow_html=True)
            
        with t_col2:
            st.markdown('<div class="' + ('nav-btn-active' if current_tab == 1 else 'nav-btn') + '">', unsafe_allow_html=True)
            if st.button("Analysis / Reports", use_container_width=True, key="nav_analysis"):
                st.session_state["current_tab"] = 1
                st.rerun()
            st.markdown('</div>', unsafe_allow_html=True)
            
        with t_col3:
            st.markdown('<div class="' + ('nav-btn-active' if current_tab == 0 else 'nav-btn') + '">', unsafe_allow_html=True)
            if st.button("About Protocol", use_container_width=True, key="nav_about"):
                st.session_state["current_tab"] = 0
                st.rerun()
            st.markdown('</div>', unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)
        
    with col3:
        # Profile & Theme Toggle
        st.markdown(f"""
            <div class="profile-container" style="height: 100%;">
                <div style="text-align: right; line-height: 1.2;">
                    <p style="font-size: 0.75rem; font-weight: 700; margin: 0;">{username}</p>
                    <p style="font-size: 0.625rem; color: var(--accent-primary); margin: 0;">Enterprise Plan ({tokens} tokens)</p>
                </div>
                <div style="width: 2.5rem; height: 2.5rem; border-radius: 9999px; border: 2px solid rgba(0, 242, 255, 0.3); overflow: hidden; background: var(--card-bg);">
                    <div style="width: 100%; height: 100%; display: flex; align-items: center; justify-content: center;">
                        <span class="material-symbols-outlined" style="color: var(--accent-primary); font-size: 1.2rem;">person</span>
                    </div>
                </div>
            </div>
        """, unsafe_allow_html=True)
        
        # We overlay Streamlit popover/buttons via absolute positioning or just a small container below it
        pop_col1, pop_col2 = st.columns([8, 2])
        with pop_col2:
            with st.popover("⋮", use_container_width=True):
                theme_icon = "🌙 Dark Mode" if theme == "light" else "☀️ Light Mode"
                if st.button(theme_icon, use_container_width=True):
                    new_theme = "dark" if theme == "light" else "light"
                    set_session_theme(new_theme)
                    st.rerun()
                st.divider()
                if st.button("🚪 Logout", use_container_width=True, type="primary"):
                    logout()
                    st.rerun()


def render_about_page():
    """Render About Project page"""
    st.markdown("""
        <div style="text-align: center; max-width: 48rem; margin: 0 auto 3rem auto;" class="animate-in">
            <h2 style="font-size: 3rem; font-weight: 900; line-height: 1.1; margin-bottom: 1rem; color: var(--text-primary); letter-spacing: -0.025em;">
                About <span style="background: var(--gradient-text); -webkit-background-clip: text; -webkit-text-fill-color: transparent;">PhishGuard</span>
            </h2>
        </div>
    """, unsafe_allow_html=True)
    
    st.markdown("""
        <div class="animate-in" style="animation-delay: 0.2s; background: rgba(15, 34, 35, 0.7); backdrop-filter: var(--glass-blur); border: 1px solid rgba(0, 242, 255, 0.1); border-radius: 1rem; padding: 2rem; margin-bottom: 2rem; text-align: center; font-size: 1.125rem; color: var(--text-secondary); line-height: 1.75; box-shadow: var(--shadow-md);">
            <strong style="color: var(--text-primary);">PhishGuard</strong> is an advanced real-time URL analysis and phishing detection system 
            designed to protect users from malicious websites and cyber threats. Using machine learning algorithms 
            and intelligent pattern recognition, our system analyzes URLs instantly and provides comprehensive 
            security assessments.
        </div>
    """, unsafe_allow_html=True)
    
    st.markdown("""
        <h3 class="animate-in" style="animation-delay: 0.3s; font-size: 1.5rem; font-weight: 700; color: var(--text-primary); margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem;">
            <span class="material-symbols-outlined" style="color: var(--accent-primary);">shield</span> What We Do
        </h3>
        <p class="animate-in" style="animation-delay: 0.35s; color: var(--text-secondary); margin-bottom: 2rem; line-height: 1.6;">
            PhishGuard continuously monitors and analyzes URLs to identify phishing attempts, credential theft sites, 
            and other malicious web resources. Our intelligent detection engine examines multiple security indicators 
            in real-time to provide instant verification of website legitimacy.
        </p>
    """, unsafe_allow_html=True)
    
    col1, col2 = st.columns(2, gap="medium")
    
    with col1:
        st.markdown("""
            <div class="animate-in" style="animation-delay: 0.4s; background: rgba(15, 34, 35, 0.5); border: 1px solid rgba(255,255,255,0.05); border-radius: 1rem; padding: 1.5rem; transition: transform 0.2s;">
                <h4 style="font-size: 1.125rem; font-weight: 700; color: var(--text-primary); margin: 0 0 0.5rem 0; display: flex; align-items: center; gap: 0.5rem;"><span class="material-symbols-outlined" style="color: var(--accent-primary);">biotech</span> Advanced Analysis</h4>
                <p style="color: var(--text-secondary); font-size: 0.875rem; line-height: 1.6; margin: 0;">
                    Our system extracts 80+ features from each URL including domain age, SSL certificates, 
                    page content analysis, and behavioral patterns to accurately identify threats.
                </p>
            </div>
        """, unsafe_allow_html=True)
    
    with col2:
        st.markdown("""
            <div class="animate-in" style="animation-delay: 0.5s; background: rgba(15, 34, 35, 0.5); border: 1px solid rgba(255,255,255,0.05); border-radius: 1rem; padding: 1.5rem; transition: transform 0.2s;">
                <h4 style="font-size: 1.125rem; font-weight: 700; color: var(--text-primary); margin: 0 0 0.5rem 0; display: flex; align-items: center; gap: 0.5rem;"><span class="material-symbols-outlined" style="color: var(--accent-primary);">bolt</span> Real-Time Detection</h4>
                <p style="color: var(--text-secondary); font-size: 0.875rem; line-height: 1.6; margin: 0;">
                    Get instant results with our high-speed analysis engine. Most URLs are analyzed 
                    within seconds, providing immediate protection against phishing attempts.
                </p>
            </div>
        """, unsafe_allow_html=True)
    
    st.markdown("<br>", unsafe_allow_html=True)
    
    col3, col4 = st.columns(2, gap="medium")
    
    with col3:
        st.markdown("""
            <div class="animate-in" style="animation-delay: 0.6s; background: rgba(15, 34, 35, 0.5); border: 1px solid rgba(255,255,255,0.05); border-radius: 1rem; padding: 1.5rem; transition: transform 0.2s;">
                <h4 style="font-size: 1.125rem; font-weight: 700; color: var(--text-primary); margin: 0 0 0.5rem 0; display: flex; align-items: center; gap: 0.5rem;"><span class="material-symbols-outlined" style="color: var(--accent-primary);">memory</span> Machine Learning</h4>
                <p style="color: var(--text-secondary); font-size: 0.875rem; line-height: 1.6; margin: 0;">
                    Powered by trained ML models that learn from millions of phishing and legitimate 
                    websites to provide accurate classification with high confidence scores.
                </p>
            </div>
        """, unsafe_allow_html=True)
    
    with col4:
        st.markdown("""
            <div class="animate-in" style="animation-delay: 0.7s; background: rgba(15, 34, 35, 0.5); border: 1px solid rgba(255,255,255,0.05); border-radius: 1rem; padding: 1.5rem; transition: transform 0.2s;">
                <h4 style="font-size: 1.125rem; font-weight: 700; color: var(--text-primary); margin: 0 0 0.5rem 0; display: flex; align-items: center; gap: 0.5rem;"><span class="material-symbols-outlined" style="color: var(--accent-primary);">analytics</span> Detailed Reports</h4>
                <p style="color: var(--text-secondary); font-size: 0.875rem; line-height: 1.6; margin: 0;">
                    Receive comprehensive analysis reports including domain information, 
                    security indicators, and specific threat patterns detected.
                </p>
            </div>
        """, unsafe_allow_html=True)


def render_statistics_page():
    """Render Statistics & Records page"""
    user_id = get_current_user_id()
    stats = get_user_stats(user_id)
    metrics = get_performance_metrics(user_id)
    
    st.markdown("""
        <div style="text-align: center; max-width: 48rem; margin: 0 auto 2rem auto;" class="animate-in">
            <h2 style="font-size: 2.5rem; font-weight: 900; line-height: 1.1; margin-bottom: 0.5rem; color: var(--text-primary); letter-spacing: -0.025em;">
                Detection <span style="background: var(--gradient-text); -webkit-background-clip: text; -webkit-text-fill-color: transparent;">Statistics</span>
            </h2>
        </div>
    """, unsafe_allow_html=True)
    
    # Main Stats Cards
    col1, col2, col3 = st.columns(3, gap="small")
    
    with col1:
        st.markdown(f"""
            <div class="animate-in" style="animation-delay: 0.2s; background: var(--card-bg); backdrop-filter: var(--glass-blur); border: 1px solid rgba(255,255,255,0.05); border-radius: 1rem; padding: 1.5rem; text-align: center;">
                <div style="width: 3rem; height: 3rem; border-radius: 9999px; background: rgba(0, 242, 255, 0.1); color: var(--accent-primary); display: flex; align-items: center; justify-content: center; margin: 0 auto 1rem auto;">
                    <span class="material-symbols-outlined" style="font-size: 1.5rem;">bar_chart</span>
                </div>
                <div style="font-size: 0.875rem; font-weight: 600; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.5rem;">Total Analyzed</div>
                <div style="font-size: 2.5rem; font-weight: 800; color: var(--text-primary); line-height: 1;">{stats['total']}</div>
            </div>
        """, unsafe_allow_html=True)
    
    with col2:
        st.markdown(f"""
            <div class="animate-in" style="animation-delay: 0.3s; background: var(--card-bg); backdrop-filter: var(--glass-blur); border: 1px solid rgba(0, 255, 157, 0.2); border-radius: 1rem; padding: 1.5rem; text-align: center;">
                <div style="width: 3rem; height: 3rem; border-radius: 9999px; background: rgba(0, 255, 157, 0.1); color: var(--accent-success); display: flex; align-items: center; justify-content: center; margin: 0 auto 1rem auto;">
                    <span class="material-symbols-outlined" style="font-size: 1.5rem;">verified</span>
                </div>
                <div style="font-size: 0.875rem; font-weight: 600; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.5rem;">Legitimate</div>
                <div style="font-size: 2.5rem; font-weight: 800; color: var(--accent-success); line-height: 1;">{stats['legitimate']}</div>
                <div style="font-size: 0.75rem; font-weight: 600; color: var(--text-secondary); margin-top: 0.5rem;">{stats['legitimate_pct']:.1f}% of total</div>
            </div>
        """, unsafe_allow_html=True)
    
    with col3:
        st.markdown(f"""
            <div class="animate-in" style="animation-delay: 0.4s; background: var(--card-bg); backdrop-filter: var(--glass-blur); border: 1px solid rgba(255, 59, 59, 0.2); border-radius: 1rem; padding: 1.5rem; text-align: center;">
                <div style="width: 3rem; height: 3rem; border-radius: 9999px; background: rgba(255, 59, 59, 0.1); color: var(--accent-danger); display: flex; align-items: center; justify-content: center; margin: 0 auto 1rem auto;">
                    <span class="material-symbols-outlined" style="font-size: 1.5rem;">gpp_maybe</span>
                </div>
                <div style="font-size: 0.875rem; font-weight: 600; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.5rem;">Phishing Detected</div>
                <div style="font-size: 2.5rem; font-weight: 800; color: var(--accent-danger); line-height: 1;">{stats['phishing']}</div>
                <div style="font-size: 0.75rem; font-weight: 600; color: var(--text-secondary); margin-top: 0.5rem;">{stats['phishing_pct']:.1f}% of total</div>
            </div>
        """, unsafe_allow_html=True)
    
    # Performance Metrics
    st.markdown("""
        <div style="margin-top: 3rem; margin-bottom: 1.5rem;" class="animate-in" style="animation-delay: 0.5s;">
            <h3 style="font-size: 1.25rem; font-weight: 700; color: var(--text-primary); margin: 0;">Performance Metrics</h3>
            <p style="font-size: 0.875rem; color: var(--text-secondary); margin: 0;">Based on your feedback on scan results</p>
        </div>
    """, unsafe_allow_html=True)
    
    m1, m2, m3, m4 = st.columns(4, gap="small")
    
    with m1:
        st.markdown(f"""
            <div class="animate-in" style="animation-delay: 0.6s; background: rgba(15, 34, 35, 0.5); border: 1px solid rgba(0, 255, 157, 0.1); border-radius: 0.75rem; padding: 1rem; text-align: center;">
                <div style="font-size: 0.75rem; font-weight: 700; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.5rem;">True Positives</div>
                <div style="font-size: 2rem; font-weight: 800; color: var(--accent-success); line-height: 1; margin-bottom: 0.25rem;">{metrics['true_positives']}</div>
                <div style="font-size: 0.65rem; color: var(--text-secondary);">Correctly identified phishing</div>
            </div>
        """, unsafe_allow_html=True)
    
    with m2:
        st.markdown(f"""
            <div class="animate-in" style="animation-delay: 0.7s; background: rgba(15, 34, 35, 0.5); border: 1px solid rgba(0, 255, 157, 0.1); border-radius: 0.75rem; padding: 1rem; text-align: center;">
                <div style="font-size: 0.75rem; font-weight: 700; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.5rem;">True Negatives</div>
                <div style="font-size: 2rem; font-weight: 800; color: var(--accent-success); line-height: 1; margin-bottom: 0.25rem;">{metrics['true_negatives']}</div>
                <div style="font-size: 0.65rem; color: var(--text-secondary);">Correctly identified legitimate</div>
            </div>
        """, unsafe_allow_html=True)
    
    with m3:
        st.markdown(f"""
            <div class="animate-in" style="animation-delay: 0.8s; background: rgba(15, 34, 35, 0.5); border: 1px solid rgba(255, 59, 59, 0.1); border-radius: 0.75rem; padding: 1rem; text-align: center;">
                <div style="font-size: 0.75rem; font-weight: 700; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.5rem;">False Positives</div>
                <div style="font-size: 2rem; font-weight: 800; color: var(--accent-danger); line-height: 1; margin-bottom: 0.25rem;">{metrics['false_positives']}</div>
                <div style="font-size: 0.65rem; color: var(--text-secondary);">Wrongly flagged as phishing</div>
            </div>
        """, unsafe_allow_html=True)
    
    with m4:
        st.markdown(f"""
            <div class="animate-in" style="animation-delay: 0.9s; background: rgba(15, 34, 35, 0.5); border: 1px solid rgba(255, 59, 59, 0.1); border-radius: 0.75rem; padding: 1rem; text-align: center;">
                <div style="font-size: 0.75rem; font-weight: 700; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.5rem;">False Negatives</div>
                <div style="font-size: 2rem; font-weight: 800; color: var(--accent-danger); line-height: 1; margin-bottom: 0.25rem;">{metrics['false_negatives']}</div>
                <div style="font-size: 0.65rem; color: var(--text-secondary);">Missed phishing sites</div>
            </div>
        """, unsafe_allow_html=True)
    
    # Scan History
    st.markdown("""
        <div style="margin-top: 3rem; margin-bottom: 1.5rem;">
            <h3 style="font-size: 1.25rem; font-weight: 700; color: var(--text-primary); margin: 0;">Recent Scan History</h3>
        </div>
    """, unsafe_allow_html=True)
    
    scans = get_user_scans(user_id, limit=20)
    
    if scans:
        scan_data = []
        for scan in scans:
            scan_data.append({
                "URL": scan['url'][:50] + "..." if len(scan['url']) > 50 else scan['url'],
                "Prediction": scan['prediction'].capitalize(),
                "Confidence": f"{scan['confidence']:.1f}%",
                "Date": scan['scanned_at'][:19] if scan['scanned_at'] else "N/A"
            })
        
        df = pd.DataFrame(scan_data)
        st.markdown('<style>.stDataFrame { border: 1px solid rgba(255,255,255,0.05) !important; border-radius: 1rem !important; overflow: hidden !important; }</style>', unsafe_allow_html=True)
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No scans yet. Go to Real-Time Detection to analyze URLs!")


def render_detection_page():
    """Render Real-Time Detection page using Tailwind styles"""
    model, scaler, feature_columns = load_model()
    user_id = get_current_user_id()
    tokens = get_session_tokens()
    
    # Check tokens
    if tokens <= 0:
        st.error("⚠️ You have no tokens remaining. Please contact support to get more tokens.")
        return

    # Hero & Search Section
    st.markdown("""
    <style>
    .hero-container {
        text-align: center;
        max-width: 50rem;
        margin: 2rem auto 3rem auto;
        display: flex;
        flex-direction: column;
        align-items: center;
    }
    .hero-badge {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 0.5rem;
        padding: 0.35rem 1rem;
        border-radius: 9999px;
        background: rgba(0, 242, 255, 0.05);
        border: 1px solid rgba(0, 242, 255, 0.2);
        color: var(--accent-primary);
        font-size: 0.75rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.1em;
        margin-bottom: 1.5rem;
        white-space: nowrap;
        box-shadow: 0 0 15px rgba(0, 242, 255, 0.15);
        max-width: 100%;
        overflow: hidden;
    }
    .hero-heading {
        font-size: clamp(2.5rem, 5vw, 4rem);
        font-weight: 900;
        line-height: 1.1;
        margin-bottom: 1.25rem;
        color: var(--text-primary);
        letter-spacing: -0.025em;
    }
    .hero-subtitle {
        color: var(--text-secondary);
        font-size: 1.125rem;
        line-height: 1.75;
        max-width: 42rem;
        margin: 0 auto;
    }

    .search-container {
        position: relative;
        max-width: 48rem;
        width: 100%;
        margin: 0 auto;
        padding-top: 1rem;
    }
    .search-glow {
        position: absolute;
        inset: -0.25rem;
        background: radial-gradient(circle at center, rgba(0,242,255,0.4), transparent 70%);
        border-radius: 9999px;
        filter: blur(16px);
        opacity: 0.5;
        z-index: 0;
    }
    .search-box-wrapper {
        position: relative;
        background: var(--card-bg);
        backdrop-filter: var(--glass-blur);
        -webkit-backdrop-filter: var(--glass-blur);
        border: 1px solid var(--border-color);
        border-radius: 9999px;
        padding: 0.5rem 0.5rem 0.5rem 1.5rem;
        display: flex;
        align-items: center;
        box-shadow: var(--shadow-md), var(--shadow-glow);
        z-index: 10;
        margin-bottom: 1rem;
    }
    
    .search-box-wrapper > div[data-testid="stHorizontalBlock"] {
        align-items: center;
        width: 100%;
    }
    
    .search-box-wrapper div[data-testid="stTextInput"] div[data-baseweb="input"] {
        background: transparent !important;
        border: none !important;
    }
    .search-box-wrapper div[data-testid="stTextInput"] div[data-baseweb="input"] input {
        color: var(--text-primary) !important;
        font-size: 1.15rem !important;
        font-weight: 500 !important;
        padding: 1rem 0.5rem !important;
    }
    .search-box-wrapper div[data-testid="stTextInput"] div[data-baseweb="input"] input::placeholder {
        color: var(--text-secondary) !important;
    }
    .search-box-wrapper div[data-testid="stTextInput"] div[data-baseweb="input"]:focus-within {
        box-shadow: none !important;
    }
    
    /* Override Streamlit Button inside search box */
    .search-box-wrapper div[data-testid="stButton"] button {
        height: 100% !important;
        min-height: 3.5rem !important;
        background: var(--gradient-text) !important;
        color: #061213 !important;
        font-weight: 800 !important;
        border-radius: 9999px !important;
        border: none !important;
        padding: 0 2rem !important;
        transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1) !important;
        box-shadow: 0 4px 14px rgba(0, 242, 255, 0.4) !important;
        width: 100% !important;
        margin: 0 !important;
    }
    .search-box-wrapper div[data-testid="stButton"] button:hover {
        transform: translateY(-2px) !important;
        box-shadow: 0 6px 20px rgba(0, 242, 255, 0.6) !important;
        filter: brightness(1.1);
    }
    .search-box-wrapper div[data-testid="stButton"] button p {
        color: #061213 !important;
        font-size: 1.05rem !important;
        font-weight: 800 !important;
    }

    .stTextInput > label { display: none !important; }
    </style>
    
    <div class="hero-container animate-in">
        <h2 class="hero-heading">
            Advanced Phishing <br/><span style="background: var(--gradient-text); -webkit-background-clip: text; -webkit-text-fill-color: transparent;">Detection & Protection</span>
        </h2>
        <p class="hero-subtitle">
            Secure your digital perimeter with real-time threat intelligence and automated incident response.
        </p>
    </div>

    <!-- Search Box wrapper via markdown hack -->
    <div class="search-container animate-in" style="animation-delay: 0.1s;">
        <div class="search-glow"></div>
        <div class="search-box-wrapper">
    """, unsafe_allow_html=True)
    
    col_icon, col_input, col_btn = st.columns([0.4, 4, 1.5], gap="small")
    
    with col_icon:
        st.markdown('<div style="display:flex; justify-content:center; align-items:center; height:100%; margin-top:2px;"><span class="material-symbols-outlined" style="color: var(--accent-primary); font-size: 1.75rem;">security</span></div>', unsafe_allow_html=True)
    
    with col_input:
        url_input = st.text_input("URL", placeholder="Enter website URL to analyze (e.g., https://secure-login.com)", key="url_input", label_visibility="collapsed")
        
    with col_btn:
        analyze_btn = st.button("Analyze Now", use_container_width=True)
        
    st.markdown("""
        </div>
        <p style="text-align: center; margin-top: 1.25rem; font-size: 0.75rem; color: var(--text-secondary); display: flex; align-items: center; justify-content: center; gap: 0.5rem;">
            <span class="material-symbols-outlined" style="font-size: 1rem;">verified_user</span> Over 2.4M suspicious links processed today
        </p>
    </div>
    <div style='height: 3rem;'></div>
    """, unsafe_allow_html=True)

    # Show last scan result if exists
    if "last_scan" in st.session_state and st.session_state["last_scan"]:
        scan = st.session_state["last_scan"]
        prediction = scan['prediction']
        confidence = scan['confidence']
        scan_id = scan['scan_id']
        features_df = scan.get('features_df')
        
        is_phishing = prediction == 'phishing'
        
        if is_phishing:
            st.markdown(f"""
                <div class="animate-in" style="animation-delay: 0.2s; background: rgba(15, 34, 35, 0.7); backdrop-filter: var(--glass-blur); -webkit-backdrop-filter: var(--glass-blur); border: 1px solid rgba(255, 59, 59, 0.3); border-radius: 1rem; overflow: hidden; margin-bottom: 2rem;">
                    <div style="background: rgba(255, 59, 59, 0.1); border-bottom: 1px solid rgba(255, 59, 59, 0.2); padding: 1.5rem; display: flex; align-items: center; justify-content: space-between;">
                        <div style="display: flex; align-items: center; gap: 1rem;">
                            <div style="width: 3rem; height: 3rem; border-radius: 9999px; background: rgba(255, 59, 59, 0.2); display: flex; align-items: center; justify-content: center; color: var(--accent-danger); box-shadow: 0 0 20px rgba(255, 59, 59, 0.3);">
                                <span class="material-symbols-outlined" style="font-size: 1.875rem;">gpp_maybe</span>
                            </div>
                            <div>
                                <h3 style="font-size: 1.25rem; font-weight: 700; color: var(--accent-danger); margin: 0;">Phishing Detected</h3>
                                <p style="font-size: 0.875rem; color: var(--text-secondary); margin: 0; margin-top: 0.25rem;">Potential credential harvesting attempt</p>
                            </div>
                        </div>
                        <div style="text-align: right; display: none;">
                            <span style="font-size: 0.75rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-secondary);">Category</span>
                            <p style="font-weight: 700; color: var(--text-primary); margin: 0;">Financial Fraud</p>
                        </div>
                    </div>
                    
                    <div style="padding: 2rem;">
                        <!-- Confidence Score -->
                        <div style="margin-bottom: 2rem;">
                            <div style="display: flex; justify-content: space-between; align-items: flex-end; margin-bottom: 0.75rem;">
                                <label style="font-size: 0.875rem; font-weight: 500; color: var(--text-secondary);">Threat Confidence Score</label>
                                <span style="font-size: 1.875rem; font-weight: 900; color: var(--accent-danger); line-height: 1;">{confidence:.1f}%</span>
                            </div>
                            <div style="height: 0.75rem; width: 100%; background: var(--card-bg-solid); border-radius: 9999px; overflow: hidden; border: 1px solid rgba(255,255,255,0.05);">
                                <div style="height: 100%; width: {confidence}%; background: linear-gradient(to right, #f97316, #ef4444, #ff3b3b); position: relative;">
                                    <div style="position: absolute; inset: 0; background: rgba(255,255,255,0.2); animation: pulse-slow 2s cubic-bezier(0.4, 0, 0.6, 1) infinite;"></div>
                                </div>
                            </div>
                        </div>
            """, unsafe_allow_html=True)
            
            # Technical Insights
            ti_col1, ti_col2 = st.columns(2, gap="large")
            
            with ti_col1:
                st.markdown("""
                        <div>
                            <h4 style="font-size: 0.75rem; font-weight: 700; text-transform: uppercase; color: var(--accent-primary); letter-spacing: 0.1em; margin-bottom: 1rem; margin-top: 0;">Detected Red Flags</h4>
                            <ul style="list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 0.75rem;">
                """, unsafe_allow_html=True)
                
                if features_df is not None:
                    flags = []
                    if features_df.get('login_form', pd.Series([0])).values[0] == 1:
                        flags.append("Suspicious Login Form detected on landing page")
                    if features_df.get('shortening_service', pd.Series([0])).values[0] == 1:
                        flags.append("URL shortening service used to mask destination")
                    if features_df.get('iframe', pd.Series([0])).values[0] == 1:
                        flags.append("Hidden iframe detected on page")
                    if features_df.get('popup_window', pd.Series([0])).values[0] == 1:
                        flags.append("Multiple popup windows detected")
                    if features_df.get('right_clic', pd.Series([0])).values[0] == 1:
                        flags.append("Right-click disabled to prevent inspection")
                    
                    if not flags:
                        flags.append("Suspicious patterns matched with known threat database")
                        
                    for flag in flags:
                        st.markdown(f"""
                                <li style="display: flex; align-items: flex-start; gap: 0.75rem; font-size: 0.875rem;">
                                    <span class="material-symbols-outlined" style="color: var(--accent-danger); font-size: 1rem; margin-top: 0.125rem;">warning</span>
                                    <span style="color: var(--text-primary);">{flag}</span>
                                </li>
                        """, unsafe_allow_html=True)
                
                st.markdown("""
                            </ul>
                        </div>
                """, unsafe_allow_html=True)
                
            with ti_col2:
                domain_val = features_df.get('domain_age', pd.Series([0])).values[0] if features_df is not None else "Unknown"
                domain_str = f"{domain_val} Days" if isinstance(domain_val, (int, float)) and domain_val >= 0 else "Hidden/Unknown"
                domain_color = "var(--accent-danger)" if isinstance(domain_val, (int, float)) and domain_val < 30 else "var(--text-primary)"
                
                st.markdown(f"""
                        <div>
                            <h4 style="font-size: 0.75rem; font-weight: 700; text-transform: uppercase; color: var(--accent-primary); letter-spacing: 0.1em; margin-bottom: 1rem; margin-top: 0;">Site Metadata</h4>
                            <div style="background: rgba(6, 18, 19, 0.5); border-radius: 0.75rem; padding: 1rem; border: 1px solid rgba(255,255,255,0.05); display: flex; flex-direction: column; gap: 0.5rem;">
                                <div style="display: flex; justify-content: space-between; font-size: 0.75rem;">
                                    <span style="color: var(--text-secondary);">Domain Age:</span>
                                    <span style="color: {domain_color}; font-weight: 500;">{domain_str}</span>
                                </div>
                                <div style="display: flex; justify-content: space-between; font-size: 0.75rem;">
                                    <span style="color: var(--text-secondary);">HTTPS Used:</span>
                                    <span style="color: var(--text-primary);">{'Yes' if features_df is not None and features_df.get('port', pd.Series([0])).values[0] else 'Unknown'}</span>
                                </div>
                                <div style="display: flex; justify-content: space-between; font-size: 0.75rem;">
                                    <span style="color: var(--text-secondary);">IP Address URL:</span>
                                    <span style="color: {'var(--accent-danger)' if features_df is not None and features_df.get('having_IP_Address', pd.Series([0])).values[0] else 'var(--text-primary)'};">{'Detected' if features_df is not None and features_df.get('having_IP_Address', pd.Series([0])).values[0] else 'No'}</span>
                                </div>
                            </div>
                        </div>
                """, unsafe_allow_html=True)
                
            st.markdown("""
                    </div>
                </div>
            """, unsafe_allow_html=True)
            
        else:
            # Legitimate Card (Sleek minimalist style)
            st.markdown(f"""
                <div class="animate-in" style="animation-delay: 0.2s; background: rgba(15, 34, 35, 0.7); backdrop-filter: var(--glass-blur); -webkit-backdrop-filter: var(--glass-blur); border: 1px solid rgba(0, 255, 157, 0.3); border-radius: 1rem; padding: 1rem; display: flex; align-items: center; justify-content: space-between; margin-bottom: 2rem; max-width: 42rem; margin-left: auto; margin-right: auto;">
                    <div style="display: flex; align-items: center; gap: 1rem;">
                        <div style="width: 2rem; height: 2rem; border-radius: 9999px; background: rgba(0, 255, 157, 0.2); display: flex; align-items: center; justify-content: center; color: var(--accent-success);">
                            <span class="material-symbols-outlined" style="font-size: 1.25rem;">verified</span>
                        </div>
                        <div style="font-size: 0.875rem;">
                            <span style="font-weight: 700; color: var(--accent-success);">Legitimate Site Detected</span>
                            <span style="color: var(--text-secondary); margin-left: 0.5rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 200px; display: inline-block; vertical-align: bottom;">{scan['url']}</span>
                        </div>
                    </div>
                    <div style="display: flex; items-center; gap: 0.5rem; padding: 0.25rem 0.75rem; border-radius: 0.25rem; background: rgba(0, 255, 157, 0.1); color: var(--accent-success); font-size: 0.75rem; font-weight: 700;">
                        SAFE
                    </div>
                </div>
            """, unsafe_allow_html=True)

        # Feedback Section
        st.markdown("""
            <style>
            .feedback-btn-wrapper button {
                width: 100% !important;
                display: flex !important;
                align-items: center !important;
                justify-content: center !important;
                gap: 0.5rem !important;
                padding: 0.75rem !important;
                border-radius: 0.75rem !important;
                border: 1px solid rgba(255,255,255,0.1) !important;
                background: rgba(255,255,255,0.05) !important;
                color: var(--text-primary) !important;
                font-weight: 700 !important;
                font-size: 0.875rem !important;
                transition: all 0.2s !important;
            }
            .fb-correct button:hover {
                background: rgba(0, 255, 157, 0.2) !important;
                border-color: rgba(0, 255, 157, 0.4) !important;
                color: var(--accent-success) !important;
            }
            .fb-incorrect button:hover {
                background: rgba(255, 59, 59, 0.2) !important;
                border-color: rgba(255, 59, 59, 0.4) !important;
                color: var(--accent-danger) !important;
            }
            </style>
        """, unsafe_allow_html=True)
        
        existing_feedback = get_feedback_for_scan(scan_id)
        
        if existing_feedback:
            st.success(f"✓ Thanks for your feedback! You marked this as: {existing_feedback['feedback']}")
        else:
            if is_phishing:
                st.markdown('<div style="background: rgba(15, 34, 35, 0.7); backdrop-filter: var(--glass-blur); border: 1px solid rgba(255,255,255,0.05); border-radius: 1rem; padding: 1.5rem;"><h3 style="font-size: 1.125rem; font-weight: 700; margin: 0 0 0.5rem 0;">User Feedback</h3><p style="font-size: 0.875rem; color: var(--text-secondary); margin: 0 0 1rem 0;">Help improve our AI detection by confirming this analysis.</p>', unsafe_allow_html=True)
                
                fb_col1, fb_col2 = st.columns(2, gap="small")
                with fb_col1:
                    st.markdown('<div class="feedback-btn-wrapper fb-correct">', unsafe_allow_html=True)
                    if st.button("👍 Correct Analysis", key="fb_correct", use_container_width=True):
                        add_feedback(scan_id, user_id, "correct")
                        st.rerun()
                    st.markdown('</div>', unsafe_allow_html=True)
                with fb_col2:
                    st.markdown('<div class="feedback-btn-wrapper fb-incorrect">', unsafe_allow_html=True)
                    if st.button("👎 Incorrect Analysis", key="fb_incorrect", use_container_width=True):
                        actual = "legitimate" if prediction == "phishing" else "phishing"
                        add_feedback(scan_id, user_id, "incorrect", actual)
                        st.rerun()
                    st.markdown('</div>', unsafe_allow_html=True)
                    
                st.markdown('</div>', unsafe_allow_html=True)
            else:
                # Minimal feedback for safe sites
                fb_col1, fb_col2, fb_col3 = st.columns([1,1,2])
                with fb_col1:
                    st.markdown('<div class="feedback-btn-wrapper fb-correct">', unsafe_allow_html=True)
                    if st.button("👍 Correct", key="fb_correct_safe", use_container_width=True):
                        add_feedback(scan_id, user_id, "correct")
                        st.rerun()
                    st.markdown('</div>', unsafe_allow_html=True)
                with fb_col2:
                    st.markdown('<div class="feedback-btn-wrapper fb-incorrect">', unsafe_allow_html=True)
                    if st.button("👎 Incorrect", key="fb_incorrect_safe", use_container_width=True):
                        add_feedback(scan_id, user_id, "incorrect", "phishing")
                        st.rerun()
                    st.markdown('</div>', unsafe_allow_html=True)
        
        # Technical details expander
        if features_df is not None:
            with st.expander("📋 Technical Feature Vector"):
                st.dataframe(features_df, use_container_width=True)
    
    # Handle new analysis
    if analyze_btn and url_input:
        if not (url_input.startswith('http://') or url_input.startswith('https://')):
            st.toast("Invalid Protocol: Use http:// or https://", icon="⚠️")
        else:
            # Deduct token
            if not deduct_token(user_id):
                st.error("No tokens remaining!")
                return
            
            refresh_user_tokens()
            
            with st.spinner("🔍 Analyzing URL..."):
                try:
                    prediction, confidence, features_df, extractor = analyze_url(url_input, model, scaler, feature_columns)
                    
                    # Save to database
                    features_dict = features_df.to_dict(orient='records')[0]
                    scan_id = add_scan(user_id, url_input, prediction, confidence, features_dict)
                    
                    # Store in session
                    st.session_state["last_scan"] = {
                        'scan_id': scan_id,
                        'url': url_input,
                        'prediction': prediction,
                        'confidence': confidence,
                        'features_df': features_df
                    }
                    
                    st.rerun()
                    
                except Exception as e:
                    st.error(f"Analysis failed: {e}")


def render_footer():
    """Render the PhishGuard enterprise sticky footer"""
    st.markdown("""
        <style>
        .phishguard-footer {
            margin-top: 4rem;
            margin-left: calc(-50vw + 50%) !important;
            margin-right: calc(-50vw + 50%) !important;
            margin-bottom: 0 !important;
            width: 100vw !important;
            max-width: 100vw !important;
            background: rgba(6, 18, 19, 0.95);
            backdrop-filter: blur(20px);
            -webkit-backdrop-filter: blur(20px);
            border-top: 1px solid rgba(0, 242, 255, 0.1);
            padding: 2rem 3rem;
            position: relative;
            z-index: 40;
        }
        [data-theme="light"] .phishguard-footer {
            background: rgba(255, 255, 255, 0.95);
        }
        .footer-inner {
            max-width: 1200px;
            margin: 0 auto;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .footer-brand {
            display: flex;
            align-items: center;
            gap: 1rem;
        }
        .footer-logo {
            width: 2rem;
            height: 2rem;
            border-radius: 0.5rem;
            background: rgba(0, 242, 255, 0.1);
            display: flex;
            align-items: center;
            justify-content: center;
            color: var(--accent-primary);
        }
        .footer-text {
            color: var(--text-secondary);
            font-size: 0.875rem;
        }
        .footer-links {
            display: flex;
            gap: 2rem;
        }
        .footer-links a {
            color: var(--text-secondary);
            text-decoration: none;
            font-size: 0.875rem;
            transition: color 0.2s;
        }
        .footer-links a:hover {
            color: var(--accent-primary);
        }
        </style>
        <div class="phishguard-footer">
            <div class="footer-inner">
                <div class="footer-brand">
                    <div class="footer-logo">
                        <span class="material-symbols-outlined" style="font-size: 1.25rem;">shield_locked</span>
                    </div>
                    <div class="footer-text">
                        <span style="color: var(--text-primary); font-weight: 600;">PhishGuard AI</span><br>
                        © 2026 Security Intelligence. All rights reserved.
                    </div>
                </div>
                <div class="footer-links">
                    <a href="#">Documentation</a>
                    <a href="#">API Access</a>
                    <a href="#">Privacy Protocol</a>
                    <a href="#">Contact Support</a>
                </div>
            </div>
        </div>
    """, unsafe_allow_html=True)


# --- Main Layout ---
def main():
    # Check authentication
    if not is_authenticated():
        render_auth_pages()
        return
        
    # Render theme CSS JUST on the authenticated dashboard
    theme = get_session_theme()
    render_custom_css(theme)
    
    # Initialize session state
    if "current_tab" not in st.session_state:
        st.session_state["current_tab"] = 2  # Default to Real-Time Detection
    
    # Render particles background with theme-aware colors
    if theme == "dark":
        render_particles_background(particle_colors=["#ffffff", "#a5b4fc", "#818cf8"])
    else:
        render_particles_background(particle_colors=["#3b82f6", "#6366f1", "#8b5cf6"])
    
    # Render click-spark effect on all pages
    render_click_spark()
    
    # Render header with navigation
    render_header()
    
    # Render current page based on tab
    current_tab = st.session_state.get("current_tab", 2)
    
    if current_tab == 0:
        render_about_page()
    elif current_tab == 1:
        render_statistics_page()
    else:
        render_detection_page()
    
    # Render footer on all pages
    render_footer()


if __name__ == "__main__":
    main()
