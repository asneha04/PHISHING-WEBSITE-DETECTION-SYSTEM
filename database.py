"""
Database Module for PhishGuard
Handles SQLite database operations for users, scan history, and feedback
"""

import sqlite3
import json
import os
from datetime import datetime
from contextlib import contextmanager

DATABASE_FILE = "phishguard.db"
USERS_JSON_FILE = "users.json"

@contextmanager
def get_db_connection():
    """Context manager for database connections"""
    conn = sqlite3.connect(DATABASE_FILE)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db():
    """Initialize the database with required tables"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        # Create users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                tokens INTEGER DEFAULT 100,
                theme_preference TEXT DEFAULT 'dark',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Create scan_history table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                prediction TEXT NOT NULL,
                confidence REAL NOT NULL,
                features_json TEXT,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
        
        # Create user_feedback table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS user_feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                feedback TEXT NOT NULL,
                actual_label TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (scan_id) REFERENCES scan_history (id),
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
        
        conn.commit()
        
        # Migrate existing users from JSON
        migrate_users_from_json()


def migrate_users_from_json():
    """Migrate existing users from users.json to SQLite database"""
    if not os.path.exists(USERS_JSON_FILE):
        return
    
    try:
        with open(USERS_JSON_FILE, 'r') as f:
            users_data = json.load(f)
    except (json.JSONDecodeError, IOError):
        return
    
    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        for username, data in users_data.items():
            # Check if user already exists
            cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
            if cursor.fetchone():
                continue
            
            # Insert user with default 100 tokens
            cursor.execute('''
                INSERT INTO users (username, email, password_hash, tokens, created_at)
                VALUES (?, ?, ?, ?, ?)
            ''', (
                username,
                data.get('email', ''),
                data.get('password', ''),
                100,  # Default tokens for migrated users
                data.get('created_at', datetime.now().isoformat())
            ))
        
        conn.commit()


# ============== USER OPERATIONS ==============

def get_user_by_email(email):
    """Get user by email"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT id, username, email, password_hash, tokens, theme_preference, created_at
            FROM users WHERE LOWER(email) = LOWER(?)
        ''', (email,))
        return cursor.fetchone()


def get_user_by_username(username):
    """Get user by username"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT id, username, email, password_hash, tokens, theme_preference, created_at
            FROM users WHERE LOWER(username) = LOWER(?)
        ''', (username,))
        return cursor.fetchone()


def create_user(username, email, password_hash):
    """Create a new user with 100 default tokens"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        try:
            cursor.execute('''
                INSERT INTO users (username, email, password_hash, tokens)
                VALUES (?, ?, ?, 100)
            ''', (username, email.lower(), password_hash))
            conn.commit()
            return True, "Registration successful! Please login."
        except sqlite3.IntegrityError as e:
            if 'email' in str(e).lower():
                return False, "Email is already registered"
            elif 'username' in str(e).lower():
                return False, "Username is already taken"
            return False, "Registration failed"


def is_email_taken(email):
    """Check if email is already registered"""
    return get_user_by_email(email) is not None


def is_username_taken(username):
    """Check if username is already taken"""
    return get_user_by_username(username) is not None


def get_user_tokens(user_id):
    """Get remaining tokens for a user"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT tokens FROM users WHERE id = ?', (user_id,))
        result = cursor.fetchone()
        return result['tokens'] if result else 0


def deduct_token(user_id):
    """Deduct 1 token from user. Returns True if successful, False if no tokens left."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT tokens FROM users WHERE id = ?', (user_id,))
        result = cursor.fetchone()
        
        if not result or result['tokens'] <= 0:
            return False
        
        cursor.execute('UPDATE users SET tokens = tokens - 1 WHERE id = ?', (user_id,))
        conn.commit()
        return True


def update_user_theme(user_id, theme):
    """Update user's theme preference (dark/light)"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('UPDATE users SET theme_preference = ? WHERE id = ?', (theme, user_id))
        conn.commit()


def get_user_theme(user_id):
    """Get user's theme preference"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT theme_preference FROM users WHERE id = ?', (user_id,))
        result = cursor.fetchone()
        return result['theme_preference'] if result else 'dark'


# ============== SCAN HISTORY OPERATIONS ==============

def add_scan(user_id, url, prediction, confidence, features_dict=None):
    """Add a scan record to history"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        features_json = json.dumps(features_dict) if features_dict else None
        cursor.execute('''
            INSERT INTO scan_history (user_id, url, prediction, confidence, features_json)
            VALUES (?, ?, ?, ?, ?)
        ''', (user_id, url, prediction, confidence, features_json))
        conn.commit()
        return cursor.lastrowid


def get_user_scans(user_id, limit=50):
    """Get scan history for a user"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT id, url, prediction, confidence, scanned_at
            FROM scan_history
            WHERE user_id = ?
            ORDER BY scanned_at DESC
            LIMIT ?
        ''', (user_id, limit))
        return cursor.fetchall()


def get_scan_by_id(scan_id):
    """Get a specific scan by ID"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT id, user_id, url, prediction, confidence, features_json, scanned_at
            FROM scan_history WHERE id = ?
        ''', (scan_id,))
        return cursor.fetchone()


# ============== USER FEEDBACK OPERATIONS ==============

def add_feedback(scan_id, user_id, feedback, actual_label=None):
    """
    Add user feedback for a scan.
    feedback: 'correct' or 'incorrect'
    actual_label: 'legitimate' or 'phishing' (required if feedback is 'incorrect')
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        # Check if feedback already exists for this scan
        cursor.execute('SELECT id FROM user_feedback WHERE scan_id = ?', (scan_id,))
        if cursor.fetchone():
            # Update existing feedback
            cursor.execute('''
                UPDATE user_feedback
                SET feedback = ?, actual_label = ?, created_at = CURRENT_TIMESTAMP
                WHERE scan_id = ?
            ''', (feedback, actual_label, scan_id))
        else:
            # Insert new feedback
            cursor.execute('''
                INSERT INTO user_feedback (scan_id, user_id, feedback, actual_label)
                VALUES (?, ?, ?, ?)
            ''', (scan_id, user_id, feedback, actual_label))
        
        conn.commit()


def get_feedback_for_scan(scan_id):
    """Get feedback for a specific scan"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT id, feedback, actual_label, created_at
            FROM user_feedback WHERE scan_id = ?
        ''', (scan_id,))
        return cursor.fetchone()


# ============== STATISTICS OPERATIONS ==============

def get_user_stats(user_id):
    """Get statistics for a user"""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        # Total scans
        cursor.execute('SELECT COUNT(*) as total FROM scan_history WHERE user_id = ?', (user_id,))
        total = cursor.fetchone()['total']
        
        # Legitimate count
        cursor.execute('''
            SELECT COUNT(*) as count FROM scan_history 
            WHERE user_id = ? AND prediction = 'legitimate'
        ''', (user_id,))
        legitimate = cursor.fetchone()['count']
        
        # Phishing count
        cursor.execute('''
            SELECT COUNT(*) as count FROM scan_history 
            WHERE user_id = ? AND prediction = 'phishing'
        ''', (user_id,))
        phishing = cursor.fetchone()['count']
        
        return {
            'total': total,
            'legitimate': legitimate,
            'phishing': phishing,
            'legitimate_pct': (legitimate / total * 100) if total > 0 else 0,
            'phishing_pct': (phishing / total * 100) if total > 0 else 0
        }


def get_performance_metrics(user_id):
    """
    Calculate performance metrics based on user feedback.
    Returns TP, TN, FP, FN counts.
    
    Logic:
    - TP: Predicted phishing, feedback=correct (actual was phishing)
    - TN: Predicted legitimate, feedback=correct (actual was legitimate)
    - FP: Predicted phishing, feedback=incorrect (actual was legitimate)
    - FN: Predicted legitimate, feedback=incorrect (actual was phishing)
    """
    with get_db_connection() as conn:
        cursor = conn.cursor()
        
        # Get all scans with feedback for this user
        cursor.execute('''
            SELECT s.prediction, f.feedback, f.actual_label
            FROM scan_history s
            JOIN user_feedback f ON s.id = f.scan_id
            WHERE s.user_id = ?
        ''', (user_id,))
        
        rows = cursor.fetchall()
        
        tp, tn, fp, fn = 0, 0, 0, 0
        
        for row in rows:
            prediction = row['prediction']
            feedback = row['feedback']
            actual = row['actual_label']
            
            if feedback == 'correct':
                if prediction == 'phishing':
                    tp += 1  # Correctly identified phishing
                else:
                    tn += 1  # Correctly identified legitimate
            elif feedback == 'incorrect':
                if prediction == 'phishing':
                    fp += 1  # Wrongly said phishing (was legitimate)
                else:
                    fn += 1  # Wrongly said legitimate (was phishing)
        
        return {
            'true_positives': tp,
            'true_negatives': tn,
            'false_positives': fp,
            'false_negatives': fn,
            'total_feedback': tp + tn + fp + fn
        }


# Initialize database on module import
init_db()
