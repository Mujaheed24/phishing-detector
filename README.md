# Cloud-Based Phishing URL Detector
 
An end-to-end machine learning application that detects phishing URLs in real time. A custom-trained model runs as a serverless cloud API on AWS, and a Chrome extension checks each page you visit and alerts you when a URL looks malicious.
 
![Architecture diagram](An%20Architecture%20Diagram.png)
 
**Demo video:** [demo.mp4](demo.mp4)
 
## Results
 
The model was trained and evaluated on [TODO: dataset name and source, e.g. "the Kaggle Phishing Website URL dataset"] ([TODO: number] URLs, [TODO: split, e.g. 80/20 train/test]).
 
| Metric    | Score |
|-----------|-------|
| Accuracy  | [TODO] |
| Precision | [TODO] |
| Recall    | [TODO] |
| F1-score  | [TODO] |
 
Take these numbers from `RandomForestClassifier.ipynb`. Add the confusion matrix too if you have it.
 
## How It Works
 
1. **Machine learning model.** A `RandomForestClassifier` scores each URL using extracted features (for example URL length, presence of `@`, and domain age). It was trained and validated locally in `RandomForestClassifier.ipynb` before deployment.
2. **Serverless cloud API.** The app and its dependencies are packaged with Docker. The image is stored in Amazon ECR and the trained `.pkl` model file is stored in an Amazon S3 bucket. An AWS Lambda function loads the model and returns a prediction, exposed through Amazon API Gateway as a REST `POST` endpoint.
3. **Browser extension.** A Chrome extension watches navigation in the background, sends each new URL to the API, and alerts the user if the URL is classified as phishing.
 
## Tech Stack
 
| Area | Tools |
|------|-------|
| Machine learning | Python, Pandas, scikit-learn, Jupyter Notebook |
| Local testing | Streamlit |
| Cloud (AWS) | S3, ECR, Lambda, API Gateway |
| Packaging | Docker |
| Frontend | HTML, JavaScript, Chrome Extensions API |
 
## Repository Structure
 
```
phishing-detector/
├── browser-extension/            Chrome extension (load unpacked)
├── app.py                        Streamlit app for local testing
├── RandomForestClassifier.ipynb  Model training and evaluation
├── urldata.csv                   Training dataset
├── my_test_data.csv              Test data
├── Dockerfile                    Container image for the API
├── buildspec.yml                 [TODO: one line on what this is used for]
├── requirements.txt              Python dependencies
├── An Architecture Diagram.png   System architecture
└── demo.mp4                      Demo recording
```
 
## Run Locally
 
Test the model and feature extraction without any cloud setup:
 
```bash
git clone https://github.com/Mujaheed24/phishing-detector.git
cd phishing-detector
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```
 
## Install the Browser Extension
 
1. Open Chrome and go to `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and select the `browser-extension` folder.
4. The extension icon appears in your toolbar and starts checking pages.
 
To use your own backend, change the API URL in [TODO: file name, e.g. `browser-extension/background.js`] to your API Gateway endpoint.
 
## Security and Privacy Considerations
 
- **Data sent to the cloud.** The extension sends the URL of each page you visit to the API. Do not use it on sensitive browsing without understanding this, and the endpoint should be treated as handling private data.
- **API protection.** [TODO: state what you actually have, e.g. API key, CORS restrictions, throttling and rate limits, input validation. If none of these are in place yet, say so and list them under Future Improvements.]
- **Model limits.** The model uses URL-based features only. It can produce false positives and false negatives and does not inspect page content, so it should supplement, not replace, other defences.
 
## Future Improvements
 
- Add authentication and rate limiting to the API.
- Add page-content and TLS-certificate features.
- Build a continuous retraining pipeline (MLOps), for example with AWS Step Functions or SageMaker Pipelines, so the model in S3 updates automatically when new phishing datasets are available.
 
## License
 
[TODO: add a LICENSE file (MIT is common) and name it here.]
 
