#!/usr/bin/env python3
"""convai-webhook-guard: verify ElevenLabs post-call webhooks before you trust them.

The post-call webhook is where ground truth about a voice agent's conversation
arrives: the transcript, the tool calls, the tool results. Before feeding that
into billing, grading, or a CRM, prove two things: the payload really came from
ElevenLabs, and it is fresh. That is exactly what this does, and nothing else.

Wire format (verified against the official SDK source, not guessed):
    header   elevenlabs-signature: t=<unix_seconds>,v0=<hex>
    signed   HMAC-SHA256(secret, "<timestamp>.<raw_body>")

Usage:
    export ELEVENLABS_WEBHOOK_SECRET=...

    python webhook_guard.py serve --port 8000     # verified events to stdout, JSONL
    python webhook_guard.py sign payload.json     # forge a valid header for local testing

    # or as a library:
    from webhook_guard import verify
    event = verify(raw_body, request.headers["elevenlabs-signature"], secret)

Stdlib only. No dependencies.
"""

import hashlib
import hmac
import json
import os
import sys
import time


class SignatureError(Exception):
    """Base for every rejection. Catch this, return 401, move on."""


class MissingSignature(SignatureError):
    pass


class StaleTimestamp(SignatureError):
    pass


class FutureTimestamp(SignatureError):
    pass


class BadSignature(SignatureError):
    pass


def sign(raw_body: str, secret: str, timestamp: int) -> str:
    """Produce the exact header value ElevenLabs would send for this body.

    Exists so you can test your own receiver end to end without waiting for a
    real call to finish: sign a fixture, curl your endpoint, watch it accept.
    """
    digest = hmac.new(secret.encode("utf-8"),
                      f"{timestamp}.{raw_body}".encode("utf-8"),
                      hashlib.sha256).hexdigest()
    return f"t={timestamp},v0={digest}"


def verify(raw_body, sig_header: str, secret: str,
           tolerance_secs: int = 30 * 60,
           future_skew_secs: int = 5 * 60,
           now: int = None) -> dict:
    """Verify the signature and freshness, then return the parsed event.

    raw_body must be the raw request body, byte for byte as received. A body
    that has been parsed and re-serialized will not verify, because JSON key
    order and whitespace are part of the signed message.

    Two deliberate departures from the official SDK's reference check:
    - Signatures are compared with hmac.compare_digest, not `!=`. A plain
      string comparison leaks how many leading bytes matched through timing.
    - Timestamps too far in the FUTURE are rejected too. The official check
      only rejects old ones, so a captured request with a forged far-future
      timestamp would stay replayable forever if the clock check is your only
      replay defense.
    """
    if isinstance(raw_body, bytes):
        raw_body = raw_body.decode("utf-8")
    if not sig_header:
        raise MissingSignature("Missing elevenlabs-signature header")
    if not secret:
        raise MissingSignature("Webhook secret is empty; refusing to verify against nothing")

    timestamp, received = None, None
    for part in sig_header.split(","):
        part = part.strip()
        if part.startswith("t="):
            timestamp = part[2:]
        elif part.startswith("v0="):
            received = part[3:]
    if not timestamp or not received:
        raise MissingSignature("Header has no t= and v0= components")
    try:
        ts = int(timestamp)
    except ValueError:
        raise MissingSignature(f"Timestamp is not an integer: {timestamp!r}")

    now = int(time.time()) if now is None else now
    if ts < now - tolerance_secs:
        raise StaleTimestamp(f"Timestamp {ts} is older than {tolerance_secs}s")
    if ts > now + future_skew_secs:
        raise FutureTimestamp(f"Timestamp {ts} is more than {future_skew_secs}s in the future")

    expected = hmac.new(secret.encode("utf-8"),
                        f"{timestamp}.{raw_body}".encode("utf-8"),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, received):
        raise BadSignature("Signature does not match payload")

    return json.loads(raw_body)


def summarize(event: dict) -> str:
    """One line per verified event, enough to see what arrived."""
    kind = event.get("type", "?")
    data = event.get("data") or {}
    if kind == "post_call_transcription":
        turns = data.get("transcript") or []
        tools = [r.get("tool_name", "?")
                 for t in turns for r in (t.get("tool_results") or [])]
        return (f"{kind} conversation={data.get('conversation_id', '?')} "
                f"turns={len(turns)} tools={','.join(tools) or 'none'}")
    return f"{kind} keys={sorted(data.keys())}"


# ---------------------------------------------------------------- reference server

def serve(port: int, secret: str) -> None:
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            try:
                event = verify(raw, self.headers.get("elevenlabs-signature", ""), secret)
            except SignatureError as e:
                self.send_response(401)
                self.end_headers()
                print(json.dumps({"rejected": type(e).__name__, "detail": str(e)}),
                      flush=True)
                return
            self.send_response(200)
            self.end_headers()
            print(json.dumps({"verified": summarize(event)}), flush=True)

        def log_message(self, *args):
            pass  # stdout is the JSONL event log; keep access noise off it

    print(f"listening on :{port}, verified events below as JSONL", file=sys.stderr)
    HTTPServer(("", port), Handler).serve_forever()


def main() -> None:
    args = sys.argv[1:]
    if not args or args[0] not in ("serve", "sign"):
        print(__doc__)
        sys.exit(2)
    secret = os.environ.get("ELEVENLABS_WEBHOOK_SECRET", "")
    if args[0] == "sign":
        if len(args) < 2:
            sys.exit("sign needs a payload file")
        if not secret:
            sys.exit("ELEVENLABS_WEBHOOK_SECRET is not set.")
        body = open(args[1]).read()
        print(sign(body, secret, int(time.time())))
        return
    port = 8000
    if "--port" in args:
        port = int(args[args.index("--port") + 1])
    if not secret:
        sys.exit("ELEVENLABS_WEBHOOK_SECRET is not set.")
    serve(port, secret)


if __name__ == "__main__":
    main()
