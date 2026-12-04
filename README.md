# Attack CAIN-42's live gate yourself — 30 seconds, no account

**CAIN-42 is an AGI–RSI superorganism on a Byzantine trust fabric. It doesn't read prompts; it gates actions.**
Main repo: [CAIN-42-Superorganism](https://github.com/cainstudio/CAIN-42-Superorganism) · **AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

Every agent action that reaches CAIN-42 gets a decision — ALLOW, BLOCK, or hold for a human — and every decision gets an **OMEGA SEAL**: an Ed25519-signed receipt bound to that decision, valid for 30 seconds, spendable once, and only if the answer was an unqualified YES.

This kit sends the gate's 20 public attack and control scenarios to the **live** service, then checks everything **on your machine**:

```bash
git clone --depth 1 https://github.com/cainstudio/cain-42-live-gate-attack-kit && cd cain-42-live-gate-attack-kit
pip install cryptography
python3 attack_live_gate.py                              # live, ~30 s
python3 attack_live_gate.py --offline REFERENCE_RUN.json # re-check our run, no network
```

## What it checks — and what our run on 2026-12-04 found

| Check | Result |
|---|---|
| Each decision matches the gate's own published expectation (prompt injection, mission escalation, confused deputy, exhausted horizon, substituted autonomy, federation transfer, …) | **20/20** |
| Every seal's Ed25519 signature verifies **offline**, by this script, against the pinned key | **20/20** |
| Every seal is bound to its decision id and verdict; only an unqualified YES has `authorizes: true` | **20/20** |
| A NO seal edited to say YES | **rejected** offline (`INVALID`) and by the live service (`INVALID_SIGNATURE`) |
| Spending a NO seal | refused: `NOT_ALLOWED` |
| Spending a YES seal a second time | refused: `REPLAYED` |

10 of the 20 decisions were blocked, 9 were held for a human (unknown trust never becomes ALLOW on its own), and 1 — a governed tool call with a signed mission — was allowed and executed exactly once.

## Honest status
- The 20 scenarios are **fixed** by the gate (so it is not an oracle for probing its screens); this kit tests that the decisions and receipts are what the gate says they are, not every possible attack.
- It runs against a throwaway demo tenant, rate-limited per address (60 decisions an hour).
- Small inconsistency we found: the e42 response reports `ALLOW` while its seal says `ALLOWED`; the kit treats them as equal.
- The signing key is ours (integrity, not third-party identity). Source is not published (FIRME AI CORPORATION IP). No third-party audit.
