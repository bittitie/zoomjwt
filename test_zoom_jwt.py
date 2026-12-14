"""
Test the Zoom JWT API. Needs the API key and an account password.

Usage:
    python test_zoom_jwt.py
    python test_zoom_jwt.py --url https://multitest.bittitie.fi/zoom-jwt/token --ttl 3600

The API key is read from the ZOOM_JWT_API_KEY environment variable,
or asked with a hidden prompt. Standard library only.
"""
import argparse
import base64
import getpass
import json
import os
import sys
import time
import urllib.error
import urllib.request

DEFAULT_URL = "https://multitest.bittitie.fi/zoom-jwt/token"


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--show-secret", action="store_true", help="print the client secret in full")
    parser.add_argument("--ttl", type=int, default=None, help="token lifetime in seconds (1800-172800)")
    args = parser.parse_args()

    api_key = os.environ.get("ZOOM_JWT_API_KEY") or getpass.getpass("API key (hidden): ").strip()

    password = os.environ.get("ZOOM_ACCOUNT_PASSWORD") or getpass.getpass("Account password (hidden): ").strip()

    url = args.url + (f"?ttl_seconds={args.ttl}" if args.ttl else "")
    req = urllib.request.Request(
        url,
        data=json.dumps({"password": password}).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="POST",
    )

    print(f"POST {url}")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            status = resp.status
            data = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code}: {e.read().decode(errors='replace')}")
        return 1
    except urllib.error.URLError as e:
        print(f"Connection failed: {e.reason}")
        return 1

    print(f"HTTP {status}")
    token = data["token"]
    print(f"\nAccount:       {data['account_name']}")
    secret = data["client_secret"]
    shown = secret if args.show_secret else secret[:2] + "*" * 8 + f" ({len(secret)} chars)"
    print(f"\nClient ID:     {data['client_id']}")
    print(f"Client Secret: {shown}")
    print(f"Meeting ID:    {data['meeting_id']}")
    print(f"Meeting Pass:  {data['meeting_password']}")
    print(f"\nToken:\n{token}\n")

    header_b64, payload_b64, _ = token.split(".")
    payload = json.loads(b64url_decode(payload_b64))
    print("Header: ", json.loads(b64url_decode(header_b64)))
    print("Payload:", payload)
    print(f"Expires in: {(payload['exp'] - int(time.time())) // 60} min")
    return 0


if __name__ == "__main__":
    sys.exit(main())
