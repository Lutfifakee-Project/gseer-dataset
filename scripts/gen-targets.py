#!/usr/bin/env python3
"""Generate GSEER web-fingerprint target entries (TOML) from a domain list.

Usage:
  python3 gen-targets.py targets.txt \
      --authorization "own-infrastructure: internal lab fleet (owner)" \
      [--base-url https://{}.demo.example] [--scheme https] [--path /] \
      [--out -]

Input: one domain per line (# comments and blank lines are ignored).
Output: [[target]] TOML blocks appended to config/fingerprint-targets.toml
(or stdout with --out -). The same authorization note is stamped on every
generated entry — it MUST be a basis you can defend for the whole list
(own infrastructure, written permission). The script never invents an
authorization line.
"""
import argparse
import sys


def main() -> None:
    ap = argparse.ArgumentParser(description="generate GSEER fingerprint targets from a domain list")
    ap.add_argument("list", help="plain text file, one authorized domain per line")
    ap.add_argument("--authorization", required=True,
                    help="one-line authorization basis stamped on EVERY entry (owner decision)")
    ap.add_argument("--scheme", default="https", choices=["https", "http"])
    ap.add_argument("--path", default="/", help="probe path (default /)")
    ap.add_argument("--base-url", default="",
                    help="optional URL template, e.g. 'https://{}.demo.example' — overrides scheme/path")
    ap.add_argument("--out", default="-",
                    help="output file (default '-' = stdout; use >> to append or this flag)")
    args = ap.parse_args()

    if len(args.authorization.strip()) < 8:
        sys.exit("refusing: the authorization line is empty/too short (fail-closed)")

    domains = []
    with open(args.list) as f:
        for line in f:
            d = line.strip()
            if d and not d.startswith("#") and d not in domains:
                domains.append(d)
    if not domains:
        sys.exit("refusing: no domains in the list")

    blocks = []
    for d in domains:
        url = args.base_url.format(d) if args.base_url else f"{args.scheme}://{d}{args.path}"
        blocks.append(
            "\n[[target]]\n"
            f'host = "{d}"\n'
            f'url = "{url}"\n'
            f'authorization = "{args.authorization}"\n'
        )

    text = "".join(blocks)
    if args.out == "-":
        sys.stdout.write(text)
    else:
        with open(args.out, "a") as f:
            f.write(text)
        print(f"appended {len(domains)} target entries to {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
