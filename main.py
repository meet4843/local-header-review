"""One read-only HEAD request to an approved loopback address."""
import argparse
import http.client
import ssl
import sys
import time
from scope import local_url
from review import analyze
from report import write_reports

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("url")
    p.add_argument("--approved-local-lab", action="store_true", required=True)
    p.add_argument("--timeout", type=float, choices=range(1, 11), default=5)
    p.add_argument("--output", default="reports")
    args = p.parse_args(argv)
    started = time.monotonic()
    try:
        scheme, host, port, path = local_url(args.url)
        conn = (http.client.HTTPSConnection(host, port, timeout=args.timeout,
                context=ssl.create_default_context()) if scheme == "https" else
                http.client.HTTPConnection(host, port, timeout=args.timeout))
        print("Reviewing one approved local response...")
        try:
            conn.request("HEAD", path)
            response = conn.getresponse()
            status, headers = response.status, response.getheaders()
        finally:
            conn.close()
    except (ValueError, OSError, http.client.HTTPException) as exc:
        print(f"Review could not complete ({type(exc).__name__}). Check URL, lab status and certificate trust.", file=sys.stderr)
        return 1
    rows, skipped = analyze(args.url, status, headers, scheme == "https")
    report = {"url": args.url, "http_status": status, "request_count": 1,
              "method": "HEAD", "findings": rows, "skipped_checks": skipped + [
                  "No redirects followed.", "No crawling, endpoint discovery or script analysis.",
                  "No credential checks, exploitation or vulnerability confirmation."],
              "execution_seconds": round(time.monotonic()-started, 3),
              "limitation": "Only this response was reviewed; absent observations do not prove security."}
    try:
        write_reports(report, args.output)
    except OSError:
        print("Cannot write output reports.", file=sys.stderr)
        return 1
    print(f"HTTP {status}. {len(rows)} configuration observations in {report['execution_seconds']} s.")
    for row in rows:
        print(f"- {row['name']} - {row['status']}")
    for reason in report["skipped_checks"]:
        print(f"Skipped: {reason}")
    print("HTML and JSON reports saved.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
