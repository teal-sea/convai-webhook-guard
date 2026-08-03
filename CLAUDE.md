# convai-webhook-guard — agent rules

Every AI agent working here reads this file. Claude Code loads `CLAUDE.md`; Codex loads
`AGENTS.md`, which **is a symlink to this file** — one file, two names, so the two cannot
drift. Edit this file; do not replace the symlink with a copy.

## This repo is PUBLIC

`teal-sea/convai-webhook-guard` is public.

- **Never commit a webhook secret, a real signature, or a real post-call payload.** Test
  vectors are generated, not captured.
- **Never name the client.** Thomas is still employed at LimoCity and this generalizes work
  done there. Describe the pattern, never the account.

## What it is

Verifies ElevenLabs post-call webhooks before anything downstream trusts them. The webhook
is where a voice agent's ground truth arrives — transcript, tool calls, tool results — so
billing, CRM writes and call grading all inherit their trust from this one endpoint.

```
elevenlabs-signature: t=<unix_seconds>,v0=<hex>
v0 = HMAC-SHA256(secret, "<timestamp>.<raw_body>")
```

## The two deliberate departures from the reference implementation — do not "fix" them

These look like bugs to anyone comparing against the official SDK. They are the point of
the repo:

1. **`hmac.compare_digest`, never `!=`.** A plain comparison leaks how many leading bytes
   matched through timing.
2. **Far-future timestamps are rejected too.** The reference check only rejects old ones, so
   a captured request with a forged far-future timestamp would stay replayable forever if
   the clock check is your only replay defense.

Both were verified against the official SDK source rather than guessed. If you change either,
you are changing the argument the repo exists to make — say so explicitly to Thomas first.

**Raw body, always.** The HMAC is over the exact bytes received. Never verify against a
re-serialized JSON object; key order and whitespace will differ and the check will pass or
fail for the wrong reason.

## Constraints

- **Stdlib only. No dependencies.**
- Tests are `test_webhook_guard.py`, stdlib `unittest`:

```bash
python -m unittest test_webhook_guard -v
```

Related: [`grounded-check`](https://github.com/teal-sea/grounded-check) runs on exactly the
data this endpoint receives.
