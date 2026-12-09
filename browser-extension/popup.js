console.log("popup.js script started");

document.addEventListener('DOMContentLoaded', function () {
  const checkButton = document.getElementById('check-btn');
  const resultText  = document.getElementById('result-text');
  const resultSub   = document.getElementById('result-sub');
  const resultPanel = document.getElementById('result');
  const urlDisplay  = document.getElementById('current-url');
  const invokeUrl   = 'https://iaxv28b9zh.execute-api.us-east-1.amazonaws.com/prod/predict';
  const API_KEY = 'fbqIdZFa0m6wes8NBdEB2BZ1vGyMAEBQatsuMLc0';
  let currentUrl    = '';

  if (!checkButton) { console.error("Button not found"); return; }

  chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
    if (tabs[0] && tabs[0].url) {
      currentUrl = tabs[0].url;
      urlDisplay.textContent = currentUrl.length > 48
        ? currentUrl.substring(0, 48) + '...'
        : currentUrl;
    } else {
      urlDisplay.textContent = 'Cannot access URL on this page.';
    }
  });

  checkButton.addEventListener('click', function () {
    if (currentUrl) checkUrl(currentUrl);
  });

  function setState(state, label, sub) {
    resultPanel.setAttribute('data-state', state);
    resultText.textContent = label;
    resultSub.textContent  = sub;
    if (state === 'scanning') {
      checkButton.classList.add('loading');
    } else {
      checkButton.classList.remove('loading');
    }
  }

  async function checkUrl(url) {
    setState('scanning', 'SCANNING...', 'Analyzing URL with ML model');
    try {
      const response = await fetch(invokeUrl, {
        method:  'POST',
        headers: { 'Content-Type': 'application/json', 'x-api-key': API_KEY },
        body:    JSON.stringify({ url })
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      if (data.prediction === 'phishing') {
        setState('danger', 'PHISHING', 'High-risk URL — do not proceed');
      } else {
        setState('safe', 'LEGITIMATE', 'No phishing indicators detected');
      }
    } catch (err) {
      console.error('Fetch error:', err);
      setState('error', 'SCAN FAILED', 'Could not reach the detection API');
    }
  }
});
