"""Validate a single explicitly approved loopback URL."""
from urllib.parse import urlsplit

def local_url(value):
    if any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ValueError("URL contains whitespace or control characters")
    p = urlsplit(value)
    if p.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// are supported")
    if p.hostname not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("Only an explicit loopback lab is allowed")
    if p.username is not None or p.password is not None or p.query or p.fragment:
        raise ValueError("Credentials, query strings and fragments are not accepted")
    if p.netloc.endswith(":") or p.port == 0:
        raise ValueError("Invalid port")
    # Connect directly to loopback, never use DNS or environment proxies.
    host = "127.0.0.1" if p.hostname == "localhost" else p.hostname
    return p.scheme, host, p.port or (443 if p.scheme == "https" else 80), p.path or "/"
