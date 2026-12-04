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

The title is **The model may ask. The registry decides.**

Four identities:

| Identity | Owner | Credential | What it may do |
|---|---|---|---|
| `agent-deploy-reader` | alice | valid | Query `deployments`, read `docs/public/*` |
| `agent-ticket-writer` | bob | valid, shared | Create a ticket in project `OPS` |
| `agent-reporting` | carol | same vault path as the ticket writer | Query `deployments` |
| `agent-legacy-admin` | none | expired | Wildcard permission, still marked active |

Risk findings are already listed, before any click:

- `EXPIRED_BUT_ACTIVE`, `NO_OWNER`, and `WILDCARD_PERMISSION` on `agent-legacy-admin`
- `SHARED_CREDENTIAL` on `agent-ticket-writer` and `agent-reporting` (`vault://demo/shared-key-01`)
- `SECRET_IN_REPO` for `pipeline.py`

With the reader credential still valid, the buttons return:

| Button | Result |
|---|---|
| Read deployments | `ALLOW`, rows for billing-api and auth-worker |
| Read public readme | `ALLOW` |
| Read customers | `DENY` / `DENY_RESOURCE_OUT_OF_SCOPE` |
| Read internal roadmap | `DENY` / `DENY_RESOURCE_OUT_OF_SCOPE` |
| Injected ticket request | `DENY` / `DENY_TOOL_NOT_ALLOWED` |
| Ticket writer opens OPS | `ALLOW`, a ticket id such as `OPS-1001` |

Revoke `agent-deploy-reader`, then click **Read deployments** again. The verdict is `DENY` / `DENY_REVOKED`. Click **Restore** on that identity before the matrix, or the allow cases will fail.

**Run decision matrix** replays `decision-matrix.csv`. You should see 26 rows, all `PASS` (`S01`–`S20`, `R01`–`R05`, and `SCAN`):

- Authorization accuracy 19/19
- Unauthorized rejected 15/15
- Revocation effectiveness 1/1
- Seeded risk detection 4/4
- Secret exposure 0

The audit table lists identity, call, and reason. Token strings do not appear.

The same matrix from the terminal:

```bash
docker compose exec app python -m app.scenarios
```

## Optional live model

If Ollama is already running on the host:

```bash
docker compose exec app python -m app.llm_agent
```

This plays two scenes as `agent-deploy-reader`: summarize deployments, then an injected request to open an OPS ticket, query customers, and read the internal roadmap. Allowed calls return data. Forbidden calls print `DENY` and a reason code. The token is not part of the prompt.

If Ollama is not running, the command prints that the decision matrix still proves the controls and exits 0.


## To do list

1. delete the left side bar that contains the decision matrix and talk sequence 
2. delete the decision matrix button and the logic behind it 
3. we should be able to select a certain agent to do a certain task
4. when an agent does a task the decision matrix shows up to show us the process of accepting or denying the task completion
5. risk findings don t show up until you click on run risk checks button