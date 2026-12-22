# TriageGate

**By Rene Turcios.** A production-pattern GitHub issue triage agent
built on Composio: one Python file, no dependencies, live only, and
one hard rule: *an agent may draft the digest, but only a human may
send it.*

```
GitHub issues -> severity + area routing -> Gmail draft -> approval gate -> send
                                                                  |
                                                        (only if a human approves)
```

TriageGate is an independent open-source sample. It is not
affiliated with or endorsed by Microsoft, GitHub, or Composio. The
default target is microsoft/vscode because it is one of the largest
public repos on GitHub: 20,873 open items on GitHub's counter when
this was written (17,340 of them issues, checked 2026-12-22), with
new issues landing all day. A triage pattern that only works on a
quiet repo is not a pattern. This one is shaped for the firehose.

## What a run does

1. Opens a per-user Composio session scoped to GitHub and Gmail.
2. Discovers the tools it needs at runtime (100 GitHub tools and 23
   Gmail tools in the captured run below), instead of loading
   thousands of schemas up front or hard-coding slugs that rot.
3. Pulls the newest open issues from the target repo, filtering out
   pull requests, which the GitHub list endpoint mixes in.
4. Classifies each issue the way a triage desk would:
   - **Severity** from the issue's own signals. A regression, crash,
     data loss, or security signal in a label or the title is SEV1.
     The repo's `bug` label is SEV2. Everything else is SEV3.
   - **Route** from the repo's own area labels (`terminal`,
     `editor`, `debug`, and friends). No area label means the issue
     goes to `triage-desk` for a human first look.
   - First match wins, and every decision is explainable: the digest
     prints the reason next to each issue.
5. Writes the digest into a **Gmail draft**.
6. Stops at the approval gate. Sending is externally visible, so a
   human decides. Default is deny.
7. Writes a machine-readable run record to `runs/latest.json`:
   session id, the issues triaged with severity and route, the
   draft id, the tool counts, and the gate decision. That file is
   what a dashboard renders; there is no second, hand-kept log to
   drift out of sync.

## Run it live

You need a Composio account, one API key, and GitHub + Gmail
connected in your Composio project (Apps, then Connect for each;
Composio's hosted Connect Link flow owns the OAuth tokens, and this
program never sees them).

```bash
cp .env.example .env        # add COMPOSIO_API_KEY (Dashboard -> Settings -> API Keys)
python3 triagegate.py --live --deny --to you@example.com
python3 -m unittest discover -s tests -v   # 66 tests, no network
```

There is no demo mode. TriageGate is live only: with no key it
exits with instructions instead of printing plausible fake output.
That is deliberate. A sample about trustworthy automation should not
train anyone to accept simulated results wearing a live label.

Useful flags:

| Flag | What it does |
|---|---|
| `--owner` / `--repo` | Repo to triage (default `microsoft/vscode`) |
| `--limit N` | Max issues to triage (default 10) |
| `--to EMAIL` | Recipient for the draft and the gated send |
| `--approve` / `--deny` | Decide the gate without a prompt (scripted runs) |
| `--user-id ID` | Composio user id for the session |

With no gate flag, a terminal run prompts you; a piped or scripted
run defaults to deny. Deny is not an error state. The draft is the
deliverable, and it stays in Drafts for a human to read, edit, or
send by hand.

## A real captured run

`runs/latest.json` in this repo is a real run record, captured
2026-12-22 against microsoft/vscode: session `trs_tDrcU82FY7fZ`,
10 issues triaged (one SEV1, a vulnerability report the classifier
caught from its title), Gmail draft `r836333681311904047` created,
gate decision DENIED, nothing sent. The draft was read back in
Gmail Drafts to confirm it landed with the full digest. Newest
issues on a repo like vscode usually arrive unlabeled, so most of
that run routed to `triage-desk`, which is the honest answer for
unfiled intake.

## The approval gate: instructions are not permissions

The classifier can *propose* sending the digest. It cannot
*approve* it, and neither can a model driving this code. The gate
is plain program logic outside both: an explicit `--approve`, or a
human typing "yes" at the prompt. Anything else, including closed
stdin, is a deny. This mirrors how Composio itself is adding
governance (approvals, tool hints, firewall checks): autonomy is
fine, but the policy that bounds it should not live inside the
thing being bounded.

## Lessons baked in

This code carries scars from live testing, each one a failure that
looked like success until somebody checked the destination:

- **Tool discovery is exact-first.** A generic search for "list
  issues" once returned *issues assigned to me*, a plausible tool
  that answers a different question with empty, wrong data.
  TriageGate matches exact slugs first, keyword matches second, and
  refuses to guess.
- **`per_page` is always explicit.** The issue tool defaults to one
  result per page. Ask, every time.
- **Pagination defends itself.** Pages are de-duplicated by issue
  number, and if a full page repeats, the alternate `page_number`
  argument shape gets one try before paging stops. Duplicates never
  inflate the digest.
- **Envelopes are strict.** A response with no issue list where one
  is expected raises an error. It never becomes "0 issues."
- **A draft with no id is a failed run.** If the create call
  returns nothing verifiable, the run says so.
- **Retries know what is safe to repeat.** A 429 happened before
  the request was processed, so it retries with backoff. A
  transient 5xx retries only for reads. An argument-shape fallback
  fires only when the API rejected the arguments (400/422), never
  after an auth failure, so an approved send cannot be duplicated
  by a retry.

## Honest scope

- **One repo, one draft, one gated send per run.** No scheduling,
  no label write-back to GitHub, no multi-repo fan-out. Production
  pattern, sample size.
- **The classifier is rules, not a model.** Transparent and
  predictable beats clever here; swapping in an LLM classifier is
  a fine next step, it is just not the step this sample is about.
  The area-label set targets microsoft/vscode; point TriageGate at
  another repo and you would adjust that one set.
- **Dependencies: none.** Live runs use the Python standard library
  alone (urllib for the REST calls). Clone, add a key, run.

## Files

- `triagegate.py`: the whole program (flow, live backend,
  classifier, gate, run record)
- `tests/test_triagegate.py`: stdlib unittest, 66 tests, no
  network: classifier severity and routing, envelope extraction,
  pagination and de-duplication, slug discovery, HTTP and retry
  behavior, gate behavior (deny default, approve sends once,
  conflicting flags exit 2), and run-record writing
- `runs/latest.json`: a real captured run record (see above)
- `.env.example`: the one variable live mode needs
- `requirements.txt`: empty on purpose; there are no dependencies
