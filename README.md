# Security triage agent 

It takes a Dependabot/SAST-style alert, enriches it, decides whether it's a drop-
everything problem or sprint-backlog noise, and fakes the Jira ticket + Slack
ping that would follow. All mocked, all in memory - the point is to show the
flow and argue about the routing logic before anyone wires up real creds.

Python stdlib only. No pip, no node, no docker.

## Run it

```bash
python3 app.py        # or: bash run.sh
```

Opens http://localhost:8080. Needs Python 3.7+.

## Test it

Pick a preset on the left, hit **Run Triage**, watch the steps run. The five
presets cover the cases worth arguing about:

| Preset | What it is | What it should do |
|---|---|---|
| Critical | JWT signature bypass in `payment-gateway-api` | CRITICAL_TRAFFIC, High, pages oncall |
| Routine | minimist proto-pollution in `internal-admin-cli` | ROUTINE_MAINTENANCE, Low, opens a bump PR |
| False positive | synthetic JWT in `payments-loadtest-fixtures` | ROUTINE, flagged likely-FP |
| Ambiguous | SSRF in `checkout-ops-tools`, exposure undocumented | CRITICAL but kicked to human review |
| Invalid | missing fields | bails at validation, error to the log channel |

Re-run any of them and step 4 catches it as a duplicate and shuts up the oncall
page. The Analytics and Review Queue tabs fill in as you go.

## How the routing actually works

The classifier is keyword matching pretending to be an LLM (`classify_alert`).
It figures out an exposure level first, then picks a branch:

- known repo? the criticality registry decides (tier-0 = critical, tier-4 =
  non-prod, etc). This is the lever that kills most of the ambiguity.
- unknown repo + high severity + vague description ("exposure not documented")?
  route critical but flag for a human. That's the whole reason the ambiguous
  preset exists - an unregistered repo we can't reason about.
- CISA KEV listed nudges confidence up; anything under 75% confidence gets a
  second-opinion pass before it's allowed to auto-route.

The mock data lives at the top of `app.py` - `CRITICALITY_REGISTRY` and
`CVE_INTEL`. Add a repo or a CVE there to change behaviour.

## What's faked vs. what's real later

| In here | Real version |
|---|---|
| `classify_alert()` keyword match | LLM call with the prompt from `SYSTEM_PROMPT` |
| `enrich_cve()` dict | NVD + EPSS + CISA KEV API calls |
| `CRITICALITY_REGISTRY` dict | service catalog / CMDB |
| Jira/Slack steps | real Jira + Slack API calls (tokens out of a vault) |
| `create_github_pr()` | GitHub `POST /pulls` |
| in-memory `LEDGER` | a database |

`workflow.json` is the real, importable n8n version of this (also shown in the
**n8n JSON** tab). The AI Agent has an OpenAI chat model + structured-output
parser wired in, the error/guardrail paths are connected, and the critical
Slack message carries the Jira link. Import it via **Workflow -> Import from
JSON**, add credentials on the OpenAI/Jira/Slack nodes, set the `JIRA_*`
workflow variables, and pick this workflow under **Settings -> Error Workflow**.
No secrets are baked into any of it.

## Files

```
app.py        the demo - server, classifier, the whole UI
workflow.json the actual importable n8n workflow (the deliverable)
```
