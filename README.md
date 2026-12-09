# Cloud-Based Phishing URL Detector

A machine-learning phishing URL checker. A scikit-learn model runs as a hardened serverless API on AWS, and a Chrome extension sends the current page's URL to it when you click **Scan URL**.

![Architecture diagram](docs/architecture-diagram.png)

**Demo video:** [demo.mp4](demo.mp4) (recorded before the security and extension changes described below)

> **Read this first.** The model sees URL text only. At the configured alert level it flags roughly **half** of phishing URLs (recall 54%) while wrongly flagging about 2% of legitimate ones. Treat "not flagged" as *no signal*, never as *safe*.

## Results

Dataset: `urldata.csv`, 450,176 labelled URLs (345,738 legitimate, 104,438 phishing). **Source and licence: TODO, add where this file came from.** An extra 60,000 popular-site homepages from the [Tranco list](https://tranco-list.eu) (ranks 1,001 to 61,000) were added as legitimate examples, because the dataset has almost no short, homepage-style URLs.

Evaluation design (all in [`scripts/train.py`](scripts/train.py), fixed seed 42):
- **Split by registrable domain** (`GroupShuffleSplit`), so no site appears in both train and test. A plain random split overstates accuracy.
- **Tranco ranks 1 to 1,000 are a held-out false-positive test**, never used for training.
- **The alert threshold (0.652) was chosen on a validation split**, targeting about 2% false positives, not tuned on the test set.

| Metric (test set, 83,348 URLs) | Value |
|---|---|
| Accuracy | 87.4% |
| Precision (phishing) | 90.2% |
| Recall (phishing) | 54.4% |
| F1 | 0.679 |
| ROC AUC | 0.927 |
| False-positive rate | 1.9% |
| 5-fold grouped cross-validation | accuracy 87.5% ± 0.1, recall 53.9% ± 0.7 |
| Held-out Tranco top 1,000: homepages, `/login`, search URLs | 0 of 1,000 flagged in each case |

Model comparison on the same split (default 0.5 threshold, before threshold tuning):

| Model | Accuracy | Precision | Recall | F1 | ROC AUC |
|---|---|---|---|---|---|
| **Random Forest** (chosen) | 88.7% | 82.2% | 68.7% | 0.749 | 0.927 |
| Gradient boosting | 88.3% | 81.8% | 67.2% | 0.738 | 0.925 |
| Logistic regression | 82.3% | 78.8% | 38.2% | 0.515 | 0.809 |

Plots: [confusion matrix](results/confusion_matrix.png), [ROC curve](results/roc_curve.png), [feature importance](results/feature_importance.png). Raw numbers: [`results/metrics.json`](results/metrics.json).

### Limitations (honest list)
- **URL-text features only.** No page content, certificates or domain age, so well-crafted phishing URLs can look ordinary.
- **Recall is 54%.** I chose a low false-positive rate over catching more phishing, because a browser tool that cries wolf gets ignored. The threshold is a trade-off, not a free lunch.
- **The held-out Tranco test is the easy case.** Training also contains Tranco homepages, so 0 of 1,000 is optimistic. The dataset's own legitimate URLs show a 2.2% false-positive rate, which is the number to remember.
- **No fresh out-of-dataset phishing test yet.** TODO: collect current URLs from a public feed (check its terms), run them through the model, and add the result here with the date.
- **Dataset provenance and age are unknown.** Phishing tactics change; the model would need retraining.
- **Domain grouping is a heuristic** (last two labels, with a small list of second-level suffixes), not the Public Suffix List.

### What I learned from a bad first version
The first model scored 91% accuracy on a random split, but nearly all legitimate URLs in the dataset start with `https://www.` while most phishing ones do not. The model learned that artefact. In an informal check against 84 hand-picked popular sites, it flagged about three quarters as phishing, and the live API flagged `https://github.com/`. Fixes: ignore the scheme and a leading `www.` in feature extraction, add Tranco homepages as legitimate examples, split by domain, and test on held-out popular sites.

## How it works

1. **Features** ([`phishing_detector/features.py`](phishing_detector/features.py)): 16 lexical features such as URL, host and path length, dots, hyphens, digits, digit ratio, subdomain count, `@`, IP-address host, host entropy, suspicious keywords and percent-encoding. One module is used by training, the Lambda handler and the tests, so training and inference cannot drift apart.
2. **Model:** a `RandomForestClassifier` (100 trees, `min_samples_leaf=20`, an 18.6 MB file). The alert threshold and the model's SHA-256 are written to `model/model_meta.json`.
3. **API:** Docker image (AWS Lambda Python 3.12 base) in Amazon ECR, built by AWS CodeBuild ([`buildspec.yml`](buildspec.yml)). The Lambda downloads the model from a private S3 bucket and **verifies its SHA-256 before unpickling it**. Amazon API Gateway exposes `POST /predict`.
4. **Extension:** Manifest V3, on demand. See [Privacy](#privacy).

## API protections

Verified on 2026-12-10 against my own deployment. Details and the threat model are in [SECURITY.md](SECURITY.md).

| Control | Status |
|---|---|
| HTTPS only | In place (API Gateway default) |
| API key + usage plan (5,000 requests/day) | Added. **The key ships inside the public extension, so it is an abuse limiter, not a secret.** |
| Throttling | Added: 10 requests/s steady, bursts to 20 |
| Lambda concurrency cap | Added: 5 |
| Request validation | Added: JSON schema at API Gateway (`url` string, 1 to 2,048 characters, no extra fields), repeated in the Lambda (http/https only, no whitespace or control characters, 8 KB body cap) |
| Clean errors | Generic messages only; no stack traces, no echoed input |
| URL never fetched | True: it is parsed as text, never visited or resolved |
| Least-privilege IAM | Added: the Lambda role can read one S3 object and write logs |
| Model integrity | Added: SHA-256 check before load; fails closed if the hash is missing or wrong |
| S3 bucket | Public access blocked, versioning on, default encryption on |
| Image scan | ECR basic scan on push: no findings on 2026-12-10 (covers OS packages, not Python libraries) |
| Alarms and budget | CloudWatch alarms (Lambda errors, throttles, API 4XX spike) and a monthly cost budget |
| WAF | **Not done** (extra cost); documented as a limitation |

## Privacy

The extension checks a page **only when you click Scan URL**, and shows exactly what it will send (`Will send: ...`). Before sending it:
- accepts only `http` and `https` pages, and never sends `localhost`, private or link-local IP ranges, `.local`/`.internal` names, or single-word intranet hosts;
- removes the `#fragment` and any `user:password@` part;
- removes the query string by default (`STRIP_QUERY` in `browser-extension/config.js`). Measured cost: recall 54.4% to 48.9%, false-positive rate unchanged.

The Lambda logs only a short hash of the host, never the URL. If the API is down or slow (8-second timeout), the popup says **NOT CHECKED** and never blocks the page (fail open).

## Repository structure

```
phishing-detector/
├── browser-extension/        Chrome extension (Manifest V3)
├── phishing_detector/        Shared feature extraction
├── scripts/train.py          Reproducible training and evaluation
├── app.py                    AWS Lambda handler
├── streamlit_app.py          Local demo UI
├── tests/                    pytest (features, handler) and Node (extension URL filter)
├── results/                  metrics.json and plots
├── model/model_meta.json     Threshold, feature order, model SHA-256 (model file is not committed)
├── docs/                     Architecture diagram (Mermaid source and PNG)
├── Dockerfile, buildspec.yml Container image and AWS CodeBuild
├── RandomForestClassifier.ipynb  Original exploration; superseded by scripts/train.py
├── urldata.csv, my_test_data.csv Data
└── SECURITY.md               Threat model and known limitations
```

## Run locally

```bash
git clone https://github.com/Mujaheed24/phishing-detector.git
cd phishing-detector
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements-dev.txt
python -m pytest -q               # unit tests
node tests/extension.test.js      # extension URL-filter tests

# Train (needs the Tranco top-1m CSV from https://tranco-list.eu):
python scripts/train.py --data urldata.csv --tranco top-1m.csv
streamlit run streamlit_app.py
```

Pinned versions in `requirements.txt` must match the ones used to save the model, because scikit-learn pickles are version-sensitive.

## Install the extension

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and select `browser-extension`.
3. To use your own backend, edit `API_URL` and `API_KEY` in `browser-extension/config.js` and the host permission in `manifest.json`.

## Future improvements

- A fresh out-of-dataset phishing test from a public feed, repeated regularly.
- Page-content and TLS-certificate features to lift recall.
- Retraining and drift monitoring on a schedule.
- A safer model format than pickle (for example `skops` or ONNX).
- Move the build source out of the model bucket, trigger CodeBuild from GitHub, and add an AWS WAF rate-based rule.
- Enhanced ECR scanning for Python dependencies.

## License

[MIT](LICENSE)
