#!/usr/bin/env python3
"""Publish a compact FastNodes subscription update to a Telegram channel.

Only links and aggregate counts are sent; proxy credentials/configurations are
never copied into Telegram messages. Uses Python's standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from html import escape

REPOSITORY = "rtwo2/FastNodes"
OUTPUT_BASE = f"https://raw.githubusercontent.com/{REPOSITORY}/outputs/sub"
FEEDS = (
    ("Top ranked (current-run Xray passes)", "top.txt"),
    ("Xray verified", "verified.txt"),
    ("Discovery (not necessarily verified)", "top_discovery.txt"),
    ("Everything", "everything.txt"),
)


def line_count(path: Path) -> int:
    if not path.is_file():
        return 0
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        return sum(1 for line in stream if line.strip())


def build_message(root: Path, now: datetime | None = None) -> str:
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    parts = [
        "<b>FastNodes · fresh proxy subscriptions</b>",
        f"<i>Collection published: {escape(stamp)}</i>",
        "",
    ]
    for label, filename in FEEDS:
        count = line_count(root / filename)
        url = f"{OUTPUT_BASE}/{urllib.parse.quote(filename)}"
        parts.append(f'• <a href="{url}">{escape(label)}</a> — <b>{count:,}</b> entries')
    parts.extend([
        "",
        "Import a subscription URL into a compatible V2Ray/Xray client.",
        "Top and verified feeds represent current-run Xray round-trip evidence; discovery/everything are broader candidate pools.",
        "",
        "<i>Public community configurations can be unreliable or untrusted. A successful connection is not a security guarantee. Review configurations before use.</i>",
        '<a href="https://github.com/rtwo2/FastNodes">FastNodes · source code and documentation</a>',
    ])
    message = "\n".join(parts)
    if len(message) > 3900:
        raise ValueError("Telegram message exceeds the safe message-length limit")
    return message


def send_message(token: str, chat_id: str, message: str) -> None:
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = urllib.parse.urlencode({
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": "true",
    }).encode("utf-8")
    request = urllib.request.Request(url, data=payload, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            result = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Telegram API request failed: {exc}") from exc
    if not result.get("ok"):
        description = str(result.get("description", "unknown Telegram API error"))
        raise RuntimeError(f"Telegram rejected the message: {description}")


def self_test() -> None:
    from tempfile import TemporaryDirectory
    fixed = datetime(2026, 12, 15, 0, 0, tzinfo=timezone.utc)
    with TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "top.txt").write_text("vless://one\n\nvless://two\n", encoding="utf-8")
        (root / "verified.txt").write_text("", encoding="utf-8")
        message = build_message(root, fixed)
        assert "Top ranked (current-run Xray passes)</a> — <b>2</b>" in message
        assert "Xray verified</a> — <b>0</b>" in message
        assert "top.txt" in message and "untrusted" in message
        assert "vless://one" not in message
    print("Telegram publisher self-tests passed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("sub"))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHANNEL_ID", "").strip()
    if not token or not chat_id:
        print("Telegram publishing skipped: TELEGRAM_BOT_TOKEN or TELEGRAM_CHANNEL_ID is not configured.")
        return 0

    message = build_message(args.root)
    send_message(token, chat_id, message)
    print("Telegram channel update published successfully.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Telegram publisher error: {exc}", file=sys.stderr)
        raise SystemExit(1)
