import json
import joblib
import pandas as pd
from urllib.parse import urlparse
import boto3
import os
import tempfile
import re

# --- Configuration ---
S3_BUCKET_NAME = os.environ.get('S3_BUCKET_NAME')
# Ensure this matches the file name you just uploaded to S3
MODEL_FILE_NAME = os.environ.get('MODEL_FILE_NAME', 'phishing_model_final.pkl') 

# Temp path for the model in Lambda's ephemeral storage
TEMP_MODEL_PATH = os.path.join(tempfile.gettempdir(), MODEL_FILE_NAME)

# --- 1. Model Loading Logic ---
def load_model():
    # If model is already downloaded in /tmp, load it (faster warm starts)
    if os.path.exists(TEMP_MODEL_PATH):
        return joblib.load(TEMP_MODEL_PATH)

    # Otherwise download from S3
    if S3_BUCKET_NAME:
        s3 = boto3.client('s3')
        s3.download_file(S3_BUCKET_NAME, MODEL_FILE_NAME, TEMP_MODEL_PATH)
        return joblib.load(TEMP_MODEL_PATH)
    return None

# Load model globally so it stays in memory for warm starts
model = load_model()

# --- 2. Feature Extraction Functions (MUST MATCH NOTEBOOK EXACTLY) ---
def get_url_length(url):
    return len(str(url))

def has_at_symbol(url):
    return 1 if '@' in str(url) else 0

def count_subdomains(url):
    try:
        hostname = urlparse(str(url)).hostname
        if hostname:
            parts = hostname.split('.')
            return len(parts) - 2 if len(parts) > 2 else 0
        return 0
    except: return 0

def count_hyphens(url):
    return str(url).count('-')

def count_digits(url):
    return sum(c.isdigit() for c in str(url))

def has_ip_address(url):
    try:
        hostname = urlparse(str(url)).hostname
        if hostname and re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname):
            return 1
        return 0
    except: return 0

# --- 3. The Handler ---
def handler(event, context):
    if model is None:
        return {'statusCode': 500, 'body': json.dumps({'error': 'Model load failed'})}

    try:
        # Parse input
        body = json.loads(event.get('body', '{}'))
        url_input = body.get('url')
        
        if not url_input:
            return {'statusCode': 400, 'body': json.dumps({'error': 'No URL provided'})}

        # Extract Features
        features_dict = {
            'url_length': get_url_length(url_input),
            'has_at_symbol': has_at_symbol(url_input),
            'subdomain_count': count_subdomains(url_input),
            'count_hyphens': count_hyphens(url_input),
            'count_digits': count_digits(url_input),
            'has_ip_address': has_ip_address(url_input)
        }
        
        # --- CRITICAL FIX: ENFORCE COLUMN ORDER ---
        # The model expects features in the EXACT order they were trained.
        # If we don't enforce this, Python might sort them alphabetically.
        feature_order = ['url_length', 'has_at_symbol', 'subdomain_count', 'count_hyphens', 'count_digits', 'has_ip_address']
        
        # Create DataFrame with explicit column ordering
        features_df = pd.DataFrame([features_dict])[feature_order]
        
        # Predict
        prediction = model.predict(features_df)
        result = prediction[0] # "phishing" or "legitimate"

        return {
            'statusCode': 200,
            'headers': {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*'
            },
            'body': json.dumps({'url': url_input, 'prediction': result})
        }

    except Exception as e:
        return {'statusCode': 500, 'body': json.dumps({'error': str(e)})}