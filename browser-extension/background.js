// background.js

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === "checkUrl") {
    const currentUrl = request.url;

    // REPLACE THIS with your actual API Gateway Invoke URL
    // It usually looks like: https://xyz123.execute-api.us-east-1.amazonaws.com/prod/predict
    const API_URL = "https://iaxv28b9zh.execute-api.us-east-1.amazonaws.com/prod/predict"; 

    fetch(API_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      // We send the URL as a JSON object with the key "url"
      // This matches the python code: body.get('url')
      body: JSON.stringify({ url: currentUrl }) 
    })
    .then(response => response.json())
    .then(data => {
      // The Lambda returns { "prediction": "phishing" } or "legitimate"
      console.log("Prediction:", data);
      sendResponse({ prediction: data.prediction });
    })
    .catch(error => {
      console.error("Error:", error);
      sendResponse({ error: "Check failed" });
    });

    return true; // Keep the message channel open for async sendResponse
  }
});