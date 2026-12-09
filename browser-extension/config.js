// Extension configuration. Edit these two values to use your own backend.
// NOTE: the API key ships inside the extension, so anyone can read it. It is an
// abuse limiter (per-key quota, revocable), NOT a secret. See SECURITY.md.
const CONFIG = {
  API_URL: "https://iaxv28b9zh.execute-api.us-east-1.amazonaws.com/prod/predict",
  API_KEY: "fbqIdZFa0m6wes8NBdEB2BZ1vGyMAEBQatsuMLc0",
  // Privacy: remove the query string (?a=b) before sending. Measured cost: about 5 points of
  // recall on the test set (54.4% -> 48.9%), false-positive rate unchanged. Fragments (#...) are
  // always removed (no accuracy cost).
  STRIP_QUERY: true,
  TIMEOUT_MS: 8000,
  CACHE_TTL_MS: 5 * 60 * 1000
};
