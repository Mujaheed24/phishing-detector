# Security

## Reporting a vulnerability
Please open a private security advisory on this repository (Security tab, "Report a vulnerability"), or a normal issue if it is not sensitive. This is a student project; I will respond when I can.

## Scope and assets
- **Model file** in S3 (integrity matters: it is unpickled inside Lambda).
- **API endpoint** (availability, cost).
- **URLs submitted by users** (privacy).
- **AWS account** (credentials, IAM roles, the container image).

## Threat model (STRIDE-style)

| # | Threat | Example in this project | Mitigation | Status |
|---|---|---|---|---|
| 1 | Spoofing / unauthorised use | Anyone calls the API from a script | API key + usage plan with daily quota; the key is public in the extension, so it only limits abuse and can be revoked and rotated | Added (limited by design) |
| 2 | Tampering: model file | Someone with write access to the bucket swaps in a malicious pickle that runs code in Lambda | SHA-256 verified against the `MODEL_SHA256` environment variable before unpickling, fail closed; S3 versioning; Lambda role is read-only on one object | Added |
| 3 | Tampering: build source | The CodeBuild source zip lives in the same bucket as the model, so a bucket writer could change the deployed code | Not fixed | **Known limitation**: plan to move the source to GitHub or a separate locked-down bucket |
| 4 | Denial of service and cost exhaustion | A flood of requests | Stage throttling (10 req/s, burst 20), 5,000/day quota, Lambda reserved concurrency 5, CloudWatch alarms, monthly budget alert. No WAF | Added (WAF not done) |
| 5 | Information disclosure: user privacy | The extension sends browsing URLs, which can hold tokens or personal data | On-demand only; shows what is sent; strips fragment, credentials and (by default) query; skips local and private addresses; Lambda logs only a host hash | Added |
| 6 | Information disclosure: error leakage | Stack traces or internal paths in responses | Generic error messages; input is never echoed | Added |
| 7 | Malicious input | Oversized or malformed JSON, non-http schemes, control characters | Schema validation at API Gateway; second validation in Lambda; 8 KB body cap | Added |
| 8 | SSRF / outbound calls | A submitted URL makes the Lambda fetch an attacker-controlled or internal address | The URL is only parsed as a string; the Lambda makes no request to it | Not applicable by design |
| 9 | Elevation of privilege: IAM | The Lambda role could read every bucket in the account (found during this audit: `s3:GetObject` on `arn:aws:s3:::*`) | Replaced with an inline policy for one object; wildcard policy detached | Fixed |
| 10 | Vulnerable dependencies and image | Known CVEs in the base image or Python packages | Pinned versions, Dependabot, ECR scan on push (basic scan: no findings on 2026-12-10; covers OS packages only) | Partial |
| 11 | Credential exposure | Keys committed to git or pasted into tools | gitleaks in CI; `.gitignore` for env files; access keys rotated and unused keys deactivated; history searched for AWS key patterns with no hits | Added |
| 12 | Evasion by the attacker | A phisher crafts a URL that looks ordinary (short, no keywords) | Not mitigated: the model is URL-text only, with 54% recall | **Known limitation** |
| 13 | Over-reliance | Users read "not flagged" as "safe" | The popup says "NOT FLAGGED" and warns that it is not a guarantee | Mitigated by wording |

## Known limitations (not done)
- No AWS WAF.
- Build source and model share one bucket (threat 3).
- The API key is not a secret (threat 1).
- Cross-region setup: API Gateway is in `us-east-1`, the Lambda in `ap-south-1`.
- Pickle is still the model format; the hash check reduces but does not remove that risk.
- The ECR basic scan does not cover Python library vulnerabilities.

## Evidence (tests run against my own deployment, 2026-12-10)
- No API key: `403`.
- Malformed JSON, missing `url` field, 5,000-character URL: `400` from API Gateway (`Invalid request body`).
- `ftp://` URL: `400` from Lambda (`'url' must be an http or https URL`).
- Valid request with key: `200` with `prediction`, `probability`, `threshold`.
- Local tests: handler tests include a tampered model (refused, `503`) and a missing hash (refused, `503`).

## Lessons learned
On 2026-12-10 the CI secrets scan (gitleaks) caught an API Gateway key committed in `browser-extension/config.js`. I rotated the key (new key created, old key deleted, verified old key returns 403), replaced the committed value with a placeholder, and now keep the real key in an untracked local edit. The key is an abuse limiter that ships inside the public extension by design, but it should not be in git history either.