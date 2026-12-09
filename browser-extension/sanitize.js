// Decides whether a tab URL may be sent to the cloud, and what exactly is sent.
// Pure function so it can be unit-tested with Node (see tests/extension.test.js).
(function (root) {
  function isPrivateHost(host) {
    host = host.toLowerCase();
    if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
        host.endsWith(".internal") || host.endsWith(".home.arpa") || host.endsWith(".lan")) return true;
    if (host.startsWith("[")) {            // IPv6 literal: loopback, unique-local (fc00::/7), link-local, mapped
      const h = host.slice(1, -1);
      return h === "::1" || h === "::" || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe[89ab][0-9a-f]:/.test(h) || h.startsWith("::ffff:");
    }
    const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (m) {
      const [a, b] = [Number(m[1]), Number(m[2])];
      return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
             (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
    }
    return !host.includes(".");            // single-label intranet names such as http://wiki/
  }

  // Returns { ok: true, url } or { ok: false, reason }.
  function sanitizeUrl(raw, opts) {
    opts = opts || {};
    let u;
    try { u = new URL(raw); } catch (e) { return { ok: false, reason: "Not a valid URL." }; }
    if (u.protocol !== "http:" && u.protocol !== "https:")
      return { ok: false, reason: "Only http and https pages are checked (this page is " + u.protocol + ")." };
    if (isPrivateHost(u.hostname))
      return { ok: false, reason: "Local and private addresses are never sent to the cloud." };
    u.hash = "";
    u.username = ""; u.password = "";      // never send credentials embedded in a URL
    if (opts.stripQuery) u.search = "";
    return { ok: true, url: u.toString() };
  }

  const api = { sanitizeUrl: sanitizeUrl, isPrivateHost: isPrivateHost };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.Sanitize = api;
})(typeof self !== "undefined" ? self : this);
