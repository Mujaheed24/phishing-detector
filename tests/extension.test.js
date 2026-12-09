// Run: node tests/extension.test.js   (no dependencies)
const assert = require("assert");
const { sanitizeUrl } = require("../browser-extension/sanitize.js");
const ok = (u, o) => sanitizeUrl(u, o || { stripQuery: true });
const blocked = [
  "chrome://extensions", "file:///etc/passwd", "about:blank", "ftp://example.com/", "javascript:alert(1)",
  "http://localhost:3000/", "http://127.0.0.1/", "http://10.1.2.3/", "http://172.16.0.5/", "http://172.31.255.1/",
  "http://192.168.1.1/admin", "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://wiki/", "http://printer.local/",
  "http://[fd00::1]/", "http://100.64.0.1/", "not a url"
];
blocked.forEach(u => assert.strictEqual(ok(u).ok, false, "should block " + u));
const allowed = ["https://example.com/", "http://172.32.0.1/", "https://8.8.8.8/x", "https://a.b.example.co.uk/p"];
allowed.forEach(u => assert.strictEqual(ok(u).ok, true, "should allow " + u));
assert.strictEqual(ok("https://example.com/a?token=SECRET#frag").url, "https://example.com/a");
assert.strictEqual(ok("https://example.com/a?q=1#frag", { stripQuery: false }).url, "https://example.com/a?q=1");
assert.strictEqual(ok("https://user:pass@example.com/").url, "https://example.com/");
console.log("extension sanitize tests: all passed (" + (blocked.length + allowed.length + 3) + " checks)");
