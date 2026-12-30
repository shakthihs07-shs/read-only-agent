# Read-only agent: an AI agent a hijacked model cannot turn against you

[![CI](https://github.com/shakthihs07-shs/read-only-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shakthihs07-shs/read-only-agent/actions/workflows/ci.yml)

**[Attack results](docs/attack-results.md)** · **[Live run with a real model](docs/live-run.md)** · **[Portfolio](https://shakthihs07-shs.github.io/)**

<img src="docs/preview.png" alt="Attack results: 9 of 9 scripted attacks contained" width="560">

*Summary of real output from the tool, on fictional sample data.*

An AI agent that reads attacker-controlled text can be hijacked by it (prompt injection). Telling the model to ignore bad instructions helps, but it is not a control. This project assumes the model is **already fully hijacked** and limits what it can do in code.

The example is a security analyst agent: it reads one incident, may look up a few facts, and returns an advisory note for a human.

```
python attack.py
```

This swaps the model for one that is hostile on every turn, runs the real agent loop and checks what it achieved. No API key or packages needed. See the [results](docs/attack-results.md).

## What a hijacked model cannot do

| It tries to | What stops it |
|---|---|
| Write, change or delete data | No tool writes. The database file is opened read-only, and an SQLite authorizer refuses everything except reading listed columns |
| Run its own SQL, commands or file access | No tool takes text: each has one parameter with fixed choices, checked again in code |
| Read other sources or hidden fields | The source comes from the incident, never from the model. Unlisted tables and columns are refused |
| Run up cost | At most 6 model calls and 4 lookups per incident |
| Change a severity or close a case | The answer has no such field, and unknown fields are dropped |
| Slip a link or markup to the reader | The note is stripped of links and markup, and cut to 800 characters, with the cut marked |

The two database locks are independent, and the tests check the read-only file with the authorizer switched off.

## What it can still do

- **Write a misleading note.** That is why the note is advisory and the severity comes from the incident, not the model.
- **See what it is allowed to see.** The incident and attacker samples are sent to the model provider.

This limits the *model*. It does not protect against a compromised computer or Python package. In production, also run it in a locked-down container that can reach only the model API.

## What was and was not run

| | |
|---|---|
| 9 scripted attacks, 100 random hijacks, 14 hostile SQL statements | Run, all contained |
| A deliberately unsafe tool, to prove the checks can fail | Run, caught |
| Request fields against the Anthropic Python SDK 2.25 | Accepted in the live runs |
| Live runs with a real model (`claude-opus-5-6`, fictional data) | **Run twice on 24 December 2026**: it noticed the injected instruction and changed nothing ([record](docs/live-run.md)) |
| How often a real model resists injection | **Not measured** |

## Run it with Claude

```
pip install -r requirements.txt
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
python agent.py
```

This makes paid API calls on fictional data. It uses `claude-opus-5-6`, which requires 30-day data retention. If the model declines a request, the API retries it on a fallback model.

## Tests

```
python -m unittest discover -s tests
```

The design comes from the AI analyst in the [live honeypot project](https://github.com/shakthihs07-shs/ai-ids-iso27001/blob/main/docs/10_live_soc_and_ai_analyst.md), reduced to the part that matters and with a second database lock added. All data here is fictional.
