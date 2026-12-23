# Local Header Review

A small defensive HTTP configuration review utility for explicitly approved loopback-only practice labs. Python 3.10+; no external dependencies, AI or internet access required. A report concerns one response, not an entire app, and is not proof of vulnerabilities.

## Kali Linux quick start

```sh
./setup.sh
python3 main.py http://localhost:3000/ --approved-local-lab
```

Start your own approved local training app separately before running. The tool sends exactly one HEAD request, never follows redirects, never submits forms, and accepts no query strings or credentials. Only literal loopback addresses and localhost are accepted. TLS verification is not bypassed. If HEAD is not supported, stop and review the server configuration manually.

Reports are written to reports/report.json and reports/report.html (or choose a directory with --output). The terminal shows status, time, observations and skipped checks. Timeout: --timeout 1 through 10 seconds.

## Scope and limits

Missing header or cookie attributes are informational observations, not confirmed vulnerabilities. No automated crawling, route extraction, fingerprinting, exploit tests, or credential attacks. Cookie names and values are omitted. Local HTTP is common in practice labs, so HTTPS-only checks are skipped for HTTP. Review actual production configuration with the owner and select appropriate controls. No results claim comprehensive coverage.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Tests use synthetic and mocked responses, including checks for loopback restrictions, no redirects and report escaping. No live Juice Shop or DVWA verification is claimed.
