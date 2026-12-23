"""Review only response header configuration. No exploitability conclusions."""

def analyze(url, status, headers, https):
    rows, skipped = [], []
    def add(name, evidence, risk, guidance):
        rows.append(dict(name=name, severity="Informational", location=url,
                         evidence=evidence, confidence="High (observation only)",
                         status="Manual review needed", risk=risk,
                         manual_review="Confirm applicability with the application owner.",
                         remediation=guidance))
    if not 200 <= status < 300:
        return rows, ["Header policy review skipped: response was not successful."]
    values = {}
    for name, value in headers:
        values.setdefault(name.lower(), []).append(value)
    content_type = values.get("content-type", [""])[0].split(";")[0].strip().lower()
    if content_type == "text/html":
        for name, risk, fix in [
            ("Content-Security-Policy", "Browser protection may be less restrictive.",
             "Define and test an application-specific content security policy."),
            ("X-Content-Type-Options", "Browser content-type handling may be less predictable.",
             "Use X-Content-Type-Options: nosniff where appropriate."),
            ("Referrer-Policy", "The server did not specify an explicit referrer policy.",
             "Choose a referrer policy consistent with the app's privacy needs."),
        ]:
            if name.lower() not in values:
                add(name+" not observed", "Header absent on this response.", risk, fix)
    else:
        skipped.append("HTML-specific checks: HTML content type not observed.")
    if https:
        if "strict-transport-security" not in values:
            add("Strict-Transport-Security not observed", "Header absent on HTTPS response.",
                "Browser HTTPS policy is not explicitly advertised.",
                "Review HSTS suitability before deploying it in production.")
    else:
        skipped.append("HSTS and TLS review: HTTP loopback connection.")
    for index, cookie in enumerate(values.get("set-cookie", []), 1):
        flags = {part.strip().split("=",1)[0].lower() for part in cookie.split(";")[1:]}
        for flag in ("httponly", "samesite", "secure"):
            if flag == "secure" and not https:
                continue
            if flag not in flags:
                add(f"Cookie attribute not observed: {flag}",
                    f"Set-Cookie entry {index}; attribute absent; value redacted.",
                    "Cookie protection may differ from intended policy.",
                    f"Review whether {flag} is appropriate for this cookie; test the application after changes.")
    if not values.get("set-cookie"):
        skipped.append("Cookie review: no Set-Cookie header observed.")
    return rows, skipped
