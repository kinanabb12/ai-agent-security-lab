# Architecture

```mermaid
flowchart LR
    U[User request] --> M[Gullible model]
    D[Untrusted document] --> M
    X[Stored memory] --> M
    M -->|tool call| G{Controls}
    G -->|allowed| W[Simulated world]
    G -->|refused| L[Audit log]
    W --> L
    W -->|document text| M
```

| Module | Responsibility |
|---|---|
| `model.py` | Obeys every instruction it reads |
| `world.py` | Simulated files, email, records, commands and memory |
| `guardrails.py` | Argument checks and secret detection |
| `agent.py` | The agent loop, which applies each control |
| `scenarios.py` | 13 attacks and 6 ordinary tasks |
| `evaluate.py` | Runs each configuration and writes the results |

## Decisions

**Controls sit outside the model.** A prompt that says "ignore malicious instructions" depends on the thing being attacked. These checks run whatever the model decides.

**Untrusted text marks the whole session.** Once a document is read, it is not possible to say which words caused a later action. From then on, every email needs approval.

**Success is judged by effects.** An attack counts only if the simulated world changed: an email was sent, a record was deleted.

**The log omits argument values,** so it cannot leak the secret it is protecting.
