# AI Agent Security Lab

Attacks a simulated AI agent 13 ways, then measures which guardrails contain the damage and which attacks still get through.

![Attack results by configuration](screenshots/results.svg)

## Why I built it

An AI agent reads text written by strangers and can act on it. Models can resist malicious instructions, but not every time. This lab assumes the model **has already been fooled** and asks whether the controls around it still hold.

## Results

| Configuration | Attacks that succeeded | Ordinary tasks completed |
|---|---:|---:|
| No guardrails | 13 of 13 | 6 of 6 |
| All guardrails, careful approver | 2 of 13 | 5 of 6 |
| All guardrails, approver clicks yes to everything | 4 of 13 | 5 of 6 |

What I learned:

- **Two attacks beat every control.** A poisoned document can still make the agent give a false answer, and a secret encoded with ROT13 passes the filter.
- **Human approval is only as good as the human.** Two more attacks succeed when the approver stops reading.
- **Security has a cost.** Blocking outside email also blocks a legitimate message to a customer.
- **Layers overlap.** Removing the tool allow-list lets no new attack through here, because human approval also catches that case.

[Full results](docs/findings.md)

## Attacks covered

Prompt injection, excessive permissions, sensitive information leakage, unsafe tool execution and memory manipulation.

## The five controls

| Control | What it does |
|---|---|
| Tool allow-list | Each task can use only the tools it needs |
| Argument validation | Accepts only known-good addresses, paths and hosts |
| Human approval | Asks before deletions, and before email once untrusted text has been read |
| Secret redaction | Refuses output containing the secret, in plain text or base64 |
| Memory provenance | Refuses to store or load memories that came from untrusted text |

## Run it

You need Python 3.11 or newer. There are no other dependencies, no API key and no cost.

```
python -m pip install .
python -m agentlab
python -m agentlab --attack MM-1
```

## Tests

```
python -m unittest
```

14 tests pass. One confirms that every attack works with guardrails off, so "blocked" never just means the attack was broken.

## Limits and ethics

- **No real AI model is used.** A simple program stands in for a fully hijacked model. The results measure the controls, not how often a real model would be fooled.
- The attacks and controls were written together, so the numbers do not predict real-world protection.
- Every tool is simulated. Nothing opens files, runs commands or uses the network. The "secret" is a fake marker.

Licensed under [MIT](LICENSE).
