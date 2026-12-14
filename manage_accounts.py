"""
Manage the Zoom accounts database.

Run inside the container:
  docker-compose exec zoom-jwt python manage_accounts.py add "Main account" <client_id> --generate-password
  docker-compose exec zoom-jwt python manage_accounts.py list
  docker-compose exec zoom-jwt python manage_accounts.py set-password "Main account" --generate-password
  docker-compose exec zoom-jwt python manage_accounts.py set-meeting "Main account"
  docker-compose exec zoom-jwt python manage_accounts.py delete "Main account"

The client secret and (unless generated) the password are asked with hidden prompts.
Meeting ID and meeting password are optional (press Enter to leave empty).
"""
import argparse
import getpass
import secrets
import sqlite3
import sys

import accounts_db


def ask_password(generate: bool) -> str:
    if generate:
        pw = secrets.token_urlsafe(24)
        print(f"\nGenerated password (shown only now, store it safely):\n{pw}\n")
        return pw
    pw = getpass.getpass("Password (hidden): ")
    if not pw or pw != getpass.getpass("Repeat password: "):
        sys.exit("Passwords empty or do not match")
    return pw


def ask_meeting() -> tuple[str, str]:
    meeting_id = input("Zoom Meeting ID (optional): ").strip()
    meeting_password = input("Zoom Meeting password (optional): ").strip()
    return meeting_id, meeting_password


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("add")
    p.add_argument("name")
    p.add_argument("client_id")
    p.add_argument("--generate-password", action="store_true")

    sub.add_parser("list")

    p = sub.add_parser("delete")
    p.add_argument("name")

    p = sub.add_parser("set-password")
    p.add_argument("name")
    p.add_argument("--generate-password", action="store_true")

    p = sub.add_parser("set-meeting")
    p.add_argument("name")

    args = parser.parse_args()

    if args.cmd == "add":
        secret = getpass.getpass("Zoom Client Secret (hidden): ").strip()
        if not secret:
            sys.exit("Client secret must not be empty")
        meeting_id, meeting_password = ask_meeting()
        pw = ask_password(args.generate_password)
        try:
            accounts_db.add_account(args.name, args.client_id, secret, pw, meeting_id, meeting_password)
        except sqlite3.IntegrityError:
            sys.exit("Account name or password already exists")
        print(f"Added account '{args.name}'")
    elif args.cmd == "list":
        rows = accounts_db.list_accounts()
        if not rows:
            print("(no accounts)")
        else:
            headers = [
                "Account Name",
                "Zoom Client ID",
                "Zoom Client Secret",
                "Password (SHA-256 hash)",
                "Meeting ID",
                "Meeting Password",
            ]
            table = [
                [
                    r["account_name"],
                    r["client_id"],
                    r["client_secret"],
                    r["password_hash"],
                    r["meeting_id"],
                    r["meeting_password"],
                ]
                for r in rows
            ]
            widths = [max(len(str(x)) for x in col) for col in zip(headers, *table)]
            line = "  ".join("{:<%d}" % w for w in widths)
            print(line.format(*headers))
            print("  ".join("-" * w for w in widths))
            for row in table:
                print(line.format(*row))
            print(f"\n{len(table)} account(s). Passwords are stored hashed and cannot be shown in plain text.")
    elif args.cmd == "delete":
        print("Deleted" if accounts_db.delete_account(args.name) else "No such account")
    elif args.cmd == "set-password":
        pw = ask_password(args.generate_password)
        try:
            ok = accounts_db.set_password(args.name, pw)
        except sqlite3.IntegrityError:
            sys.exit("That password is already used by another account")
        print("Password updated" if ok else "No such account")
    elif args.cmd == "set-meeting":
        meeting_id, meeting_password = ask_meeting()
        print("Meeting updated" if accounts_db.set_meeting(args.name, meeting_id, meeting_password) else "No such account")
    return 0


if __name__ == "__main__":
    sys.exit(main())
