document.addEventListener('DOMContentLoaded', function () {
  const checkButton = document.getElementById('check-btn');
  const resultText  = document.getElementById('result-text');
  const resultSub   = document.getElementById('result-sub');
  const resultPanel = document.getElementById('result');
  const urlDisplay  = document.getElementById('current-url');
  const cache = new Map();                 // url -> { at, data }, lives only while the popup is open
  let toSend = null;                       // sanitized URL that will be sent, or null if not allowed

  function setState(state, label, sub) {
    resultPanel.setAttribute('data-state', state);
    resultText.textContent = label;
    resultSub.textContent  = sub;
    checkButton.classList.toggle('loading', state === 'scanning');
    checkButton.disabled = state === 'scanning';
  }

  chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
    const raw = tabs[0] && tabs[0].url;
    if (!raw) { urlDisplay.textContent = 'Cannot access this page.'; checkButton.disabled = true; return; }
    const s = Sanitize.sanitizeUrl(raw, { stripQuery: CONFIG.STRIP_QUERY });
    if (!s.ok) {
      urlDisplay.textContent = 'Not checked';
      checkButton.disabled = true;
      setState('idle', 'Not checked', s.reason);
      return;
    }
    toSend = s.url;
    // Show exactly what will leave the browser.
    urlDisplay.textContent = 'Will send: ' + (toSend.length > 60 ? toSend.slice(0, 60) + '...' : toSend);
  });

  checkButton.addEventListener('click', function () { if (toSend) checkUrl(toSend); });

  function show(data) {
    const pct = Math.round(data.probability * 100), thr = Math.round(data.threshold * 100);
    if (data.prediction === 'phishing') {
      setState('danger', 'FLAGGED AS PHISHING', 'Score ' + pct + '% (alert at ' + thr + '%). Do not enter passwords or payment details.');
    } else {
      setState('safe', 'NOT FLAGGED', 'Score ' + pct + '% (alert at ' + thr + '%). Not a guarantee: the model recalls roughly half of phishing URLs.');
    }
  }

  async function checkUrl(url) {
    const hit = cache.get(url);
    if (hit && Date.now() - hit.at < CONFIG.CACHE_TTL_MS) { show(hit.data); return; }
    setState('scanning', 'SCANNING...', 'Sending the URL shown above to your API');
    const ctrl = new AbortController();
    const timer = setTimeout(function () { ctrl.abort(); }, CONFIG.TIMEOUT_MS);
    try {
      const response = await fetch(CONFIG.API_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-api-key': CONFIG.API_KEY },
        body: JSON.stringify({ url }),
        signal: ctrl.signal,
        credentials: 'omit'
      });
      if (response.status === 429) throw new Error('rate');
      if (!response.ok) throw new Error('HTTP ' + response.status);
      const data = await response.json();
      if (typeof data.probability !== 'number' || typeof data.threshold !== 'number') throw new Error('bad response');
      cache.set(url, { at: Date.now(), data: data });
      show(data);
    } catch (err) {
      // Fail open: the page is never blocked, and the message says the check did not happen.
      const msg = err.name === 'AbortError' ? 'The check timed out.' :
                  err.message === 'rate' ? 'Rate limit reached; try again later.' : 'Could not reach the detection API.';
      setState('error', 'NOT CHECKED', msg + ' This page was not scanned, so use your own judgement.');
    } finally {
      clearTimeout(timer);
    }
  }
});
