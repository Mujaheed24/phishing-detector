"""Local demo: streamlit run streamlit_app.py  (needs model/phishing_model.joblib from scripts/train.py)"""
import json, joblib, numpy as np, streamlit as st
from phishing_detector.features import features_vector

st.title("Phishing URL detector (local demo)")
model = joblib.load("model/phishing_model.joblib")
thr = json.load(open("model/model_meta.json"))["threshold"]
url = st.text_input("URL", "https://example.com/")
if st.button("Check") and url:
    p = float(model.predict_proba(np.array([features_vector(url)]))[0, 1])
    st.metric("Phishing probability", f"{p:.1%}")
    st.error("PHISHING") if p >= thr else st.success("LEGITIMATE")
    st.caption(f"Decision threshold {thr:.2f}. URL-text features only; this is not a guarantee.")
