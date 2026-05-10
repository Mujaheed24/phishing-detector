# 🛡️ Cloud-Based Phishing URL Detector

An end-to-end machine learning application that detects malicious phishing links in real-time. This project features a custom-trained machine learning model deployed as a serverless cloud API, integrated directly with a browser extension to protect users as they navigate the web.

## 🏗️ System Architecture

This project was developed in four distinct phases, resulting in a highly scalable architecture:

1. [cite_start]**The Machine Learning Model**: The core engine is a `RandomForestClassifier` trained to evaluate URLs based on extracted features (such as URL length, presence of '@', and domain age)[cite: 18, 21]. [cite_start]The model was trained and validated locally before deployment[cite: 1, 4].
2. [cite_start]**Serverless Cloud API**: The backend operates completely independently of the frontend[cite: 44]. [cite_start]The application and its dependencies are containerized using Docker[cite: 45, 46]. [cite_start]The Docker image is hosted on Amazon ECR, while the trained `.pkl` model file is stored securely in an Amazon S3 bucket[cite: 54, 56]. [cite_start]An AWS Lambda function fetches the model and performs the prediction, exposed to the web via Amazon API Gateway as a RESTful `POST` endpoint[cite: 58, 66, 67].
3. [cite_start]**Browser Extension Frontend**: A custom Chrome extension monitors browser activity in the background[cite: 75, 80]. [cite_start]When a user navigates to a new webpage, the extension captures the URL and sends a request to the AWS API Gateway[cite: 82, 83]. [cite_start]If a phishing threat is detected, the extension alerts the user in real-time[cite: 84, 85].

## 🛠️ Tech Stack

* **Machine Learning**: Python, Pandas, Scikit-Learn, Jupyter Notebook
* **Local Testing**: Streamlit
* **Cloud Infrastructure (AWS)**: S3, ECR, Lambda, API Gateway
* **Deployment**: Docker
* **Frontend**: HTML, JavaScript, Chrome Extensions API

## 🚀 How to Run Locally

[cite_start]If you want to test the machine learning model and feature extraction without the cloud infrastructure, you can run the local Streamlit application[cite: 26, 27].

1. Clone the repository:
   ```bash
   git clone [https://github.com/Mujaheed24/phishing-detector.git](https://github.com/Mujaheed24/phishing-detector.git)
   cd phishing-detector
    
2. Create and activate a virtual environment
     ```bash
    python -m venv venv
    source venv/bin/activate  # On Windows use: venv\Scripts\activate

3. Install the required dependencies:
    ```bash
      pip install -r requirements.txt

4. Run the local testing interface:
   ```bash
   streamlit run app.py
   
## 🧩 Installing the Browser Extension
To test the frontend UI in your browser:  

Open Google Chrome and navigate to chrome://extensions.  

Toggle Developer mode on in the top right corner.  

Click Load unpacked and select the browser-extension folder located in this repository.  

The extension icon will now appear in your browser toolbar, ready to evaluate URLs!

🔮 Future Improvements (MLOps)
Future iterations of this project could include a continuous retraining pipeline. By utilizing AWS Step Functions or SageMaker Pipelines, the model could automatically retrain and update the S3 bucket whenever new phishing dataset batches become available
