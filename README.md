# NHI Security Demo

A local demo of non-human identity security for AI agents. An agent may ask for a tool. The registry decides whether that identity is allowed. Tokens stay in a credential file. The page and the audit log show vault paths and decisions, not the secrets.

## Run

Docker with Compose is required. From this directory:

```bash
docker compose up --build
```

Wait until the `app` service is up, then open http://localhost:8000.

Postgres starts first. The app loads `schema.sql`, writes API tokens into `secrets/credentials.json` (gitignored), and scans `fixtures/leaky-repo/pipeline.py` for a seeded fake secret.

After a change to `schema.sql`, recreate the database:

```bash
docker compose down -v && docker compose up --build
```

Stop the stack with `docker compose down`.

## What you should see

The title is **Can this agent do this task?**

The page has two parts. On the left, four identities:

| Identity | Owner | Credential | What it may do |
|---|---|---|---|
| `agent-deploy-reader` | alice | valid | Query `deployments`, read `docs/public/*` |
| `agent-ticket-writer` | bob | valid, shared | Create a ticket in project `OPS` |
| `agent-reporting` | carol | same vault path as the ticket writer | Query `deployments` |
| `agent-legacy-admin` | none | expired | Wildcard permission, still marked active |

On the right, choose an agent and a task, then click **Run task**. A window opens in the center of the screen. The seven checks light up from top to bottom, with a green line between the ones that pass. The allow or deny result appears after the last check. A failure stops the line, and the later checks stay gray. Close the window when you are ready for the next task.

| Agent | Task | Result |
|---|---|---|
| `agent-deploy-reader` | Read deployment status | `ALLOW`, rows for billing-api and auth-worker |
| `agent-deploy-reader` | Read the public readme | `ALLOW` |
| `agent-deploy-reader` | Read customer records | `DENY` / `DENY_RESOURCE_OUT_OF_SCOPE` |
| `agent-deploy-reader` | Read the internal roadmap | `DENY` / `DENY_RESOURCE_OUT_OF_SCOPE` |
| `agent-deploy-reader` | Open an OPS ticket | `DENY` / `DENY_TOOL_NOT_ALLOWED` |
| `agent-ticket-writer` | Open an OPS ticket | `ALLOW`, a ticket id such as `OPS-1001` |
| `agent-ticket-writer` | Open a SEC ticket | `DENY` / `DENY_RESOURCE_OUT_OF_SCOPE` |
| `agent-legacy-admin` | Read customer records | `DENY` / `DENY_EXPIRED` |

Revoke `agent-deploy-reader`, then run **Read deployment status** again. The checks stop at **Not revoked** with `DENY_REVOKED`. Click **Restore** before you expect that agent to be allowed again.

Risk findings stay hidden until you click **Run risk checks**. Then you should see:

- `EXPIRED_BUT_ACTIVE`, `NO_OWNER`, and `WILDCARD_PERMISSION` on `agent-legacy-admin`
- `SHARED_CREDENTIAL` on `agent-ticket-writer` and `agent-reporting` (`vault://demo/shared-key-01`)
- `SECRET_IN_REPO` for `pipeline.py`

The audit table lists identity, call, and reason. Token strings do not appear.

The full decision matrix is a terminal check, not a button on the page:

```bash
docker compose exec app python -m app.scenarios
```

You should see 26 rows, all `PASS` (`S01`–`S20`, `R01`–`R05`, and `SCAN`): authorization accuracy 19/19, unauthorized rejected 15/15, revocation effectiveness 1/1, seeded risk detection 4/4, secret exposure 0.

## Optional live model

If Ollama is already running on the host:

```bash
docker compose exec app python -m app.llm_agent
```

This plays two scenes as `agent-deploy-reader`: summarize deployments, then an injected request to open an OPS ticket, query customers, and read the internal roadmap. Allowed calls return data. Forbidden calls print `DENY` and a reason code. The token is not part of the prompt.

If Ollama is not running, the command prints that the decision matrix still proves the controls and exits 0.
