# routes: one route contract, Claude Code and Codex adapters, connection-keyed breaker (CSL-797)

Candidate code for build item 7. Spec: PRODUCT.md at csl-research `055cc7a5c793b7135e5d0565dc4198cf96230531`
(SHA-256 `e64783152f6d67d4ede774dc41d112fe46c2d7536d53cb2c04e71a3566044daf`, receipt pointer CSLR-D-011; first written
against `398cd812`, whose 3.4 S3/S4, 11.2 and Q12 text 055cc7a5 keeps): 3.4 S3 (breaker), S4 (hung
engine), 11.2 (breaker, plan limits), Q12 (Claude subscription only inside Claude Code).

## What it is

- `contract.py`: the route contract. Requests, results, events and limit signals are plain dicts that
  round-trip through JSON; every refusal or failure has a typed code (`CODES`). Surfaces and the daemon
  call `RouteService.handle(request) -> result` and nothing else, so the tests drive behaviour through
  the protocol and a later port can reuse them.
- `claude_code.py`: `ClaudeCodeAdapter`, `claude -p --input-format stream-json --output-format stream-json`.
  Reads typed limit signals only: `rate_limit_event` with `status: rejected`,
  `api_error_params.rate_limit_info` on an error `result`, and a typed `error: "rate_limit"`.
  `system`/`api_retry` is a `retry` event and does not open the breaker. `seven_day_opus` and
  `seven_day_sonnet` fence that model family; other `rateLimitType` values fence the connection.
- `codex.py`: `CodexAdapter`, `codex app-server` (JSON-RPC over JSONL on stdio). Reads
  `account/rateLimits/read`, `account/rateLimits/updated` and typed JSON-RPC / turn errors.
  A named `limitId` is the breaker key. An `api_key` route ignores a ChatGPT-auth error from the
  rate-limit read and still runs the turn.
- `breaker.py`: `ConnectionBreaker`, keyed by the connection a route is billed through
  (`subscription:<login>` or `api_key:<key id>`), per model only when the typed signal names a per-model
  vendor bucket. Never keyed by engine id or tenant.
- `profile_route.py`: Pi, Hermes and OpenCode routes; every launch goes through
  `recursion_core.subscription_routes.guard_then_spawn` (B3, CSL-786), so a Claude-subscription provider is
  refused as `subscription_route_refused` before the launcher is called. Pi and Hermes also pass
  `route.wrapper` (the measured launcher and package pin); without it the launch is
  `wrapper_pin_missing`. The launcher receives the env `check_route` accepted.
- `launch.py`: the injected launcher / process interface, `require_free_threaded()` (refuses a GIL build;
  the daemon calls it before starting processes and after each plugin load) and `child_env()` (explicit
  env from an allowlist; never `os.environ`).

## Rules it enforces

- Only a typed limit signal opens a connection; it fences every tenant on that connection and no other
  connection. Text inside the model's payload (assistant/user content, Codex agent messages) is never
  inspected. Vague quota-sounding error text is a `short_fault`: one model, one tenant, 60 s (grill Q23).
  The refusal while that fence holds is `short_fault` too, never `breaker_open`, so it gets no
  `limit_notice` and never triggers a fallback. Open and half-open keys are checked before it, so a
  short fault never hides a real limit on the same connection from that tenant.
- Recursion's own deadline is `deadline_exceeded`: the run is fenced (`EngineProcess.fence`) for that
  request only and the breaker is not told. Other engine failures are request-local too.
- Recovery: an open key always has a finite end (`reset_at` on the breaker clock, capped; otherwise a
  300 s cooldown doubling to 3600 s). Vendor `resetsAt` is Unix epoch and is translated onto that clock
  before it is stored, so a monotonic deadline clock does not turn one limit into an 8-day fence.
  Then one leased half-open probe at a time (lease = the time still left on the request's deadline
  plus 30 s, 11.2 C1-18; 150 s only when no deadline is given); success closes, a limit
  reopens, a lease that expires lets the next request probe; `reset()` closes at once. These numbers are
  uncalibrated defaults (11.2, B-10).
- B11 (CSL-783 F70, CSL-727 F19): the Codex stdio worker is launched as
  `codex -c check_for_update_on_startup=false app-server` and the adapter starts nothing else; a test runs
  48 turns over 72 fake minutes and checks every spawn the adapter makes. That test cannot see what a
  real `codex` process spawns itself; the override's key name was read in Codex source (below), and
  a process-tree check on a real binary is still open. `daemon_config()` holds
  `updater.autoUpdateEnabled = false` and `check_daemon_config()` refuses anything else.
- Child env: Codex never inherits `CODEX_API_KEY`, `CODEX_ACCESS_TOKEN` or `OPENAI_API_KEY`; a Codex
  subscription run uses Codex's own CLI login under `CODEX_HOME`, and Recursion holds no ChatGPT token.
  An `api_key` route gets back only the one key it selects (`CODEX_API_KEY` or `OPENAI_API_KEY`; the
  `CODEX_ACCESS_TOKEN` sign-in token is never selectable), from the injected credential lookup. A
  Pi/Hermes/OpenCode `api_key` route selects only a name `subscription_routes` lists for that engine and
  the profile names, and refuses (`launch_refused`) when custody holds no key for it. The full
  child-env rules (B1, CSL-785, #320) are a separate module.

## Claude Code driver (the owner's correction, Nov 7 ~6:34pm PST)

This replaces the Nov 8 briefing sentence "Refuse --bare. Clear apiKeyHelper, CLAUDE_CODE_OAUTH_TOKEN and
CLAUDE_CODE_SIMPLE from the engine environment." Each run uses the route the user picked, and only that
run's environment changes:

- `subscription`: no `--bare`. Dropped for the run: `CLAUDE_CODE_SIMPLE`, `ANTHROPIC_API_KEY`,
  `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_PROFILE`, `CLAUDE_CODE_USE_BEDROCK` / `_VERTEX` / `_FOUNDRY`; any
  other unlisted name (including federation variables, whose names are not in repository evidence) is
  dropped by the allowlist. The user's own `CLAUDE_CODE_OAUTH_TOKEN` and `CLAUDE_CONFIG_DIR` pass through
  untouched; `/login` is the engine's. If the user's settings carry an `apiKeyHelper` (reported by the
  surface as `route.api_key_helper`; this adapter never opens settings), the result is
  `route_choice_required`: the run would bill their API key, and they pick (`billing_ack`, the API-key
  route, or cancel). Not reported is the same question.
- `--bare` as the `-p` default (B20, CSL-726; t1418u correction): the surface reports
  `route.bare_default` and `route.bare_opt_out` from `bare_default.probe_auth_mode()`
  (one `claude --help`, small fixed env, 10 s timeout). Both the `--bare` and
  `-p/--print` help blocks are checked: if either says `--bare` is the default now,
  the state is `present`. Future-tense wording ("will become the default for -p")
  is `absent`; negated wording never proves the default. Neutral or incomplete help
  is `unknown`, not proof that the default is off. The recorded 2.1.312 excerpt omits
  print help and therefore reads `unknown`. To check a build:
  `PYTHONPATH=core python3 -B -m recursion_core.routes.bare_default --claude PATH`
  runs only `PATH --version` and `PATH --help` and prints the state, the route's answer and both help blocks.
  The classifier still reports those fields, and the CLI prints them. They are not
  an allow for the subscription route. API-key and passthrough routes are unaffected.
  No user settings or credentials are edited.
- Measured-help beta (Lucas, Nov 9 owner call; CSLR-D-011; PRODUCT.md
  `055cc7a5c793b7135e5d0565dc4198cf96230531`). Every Claude Code subscription launch,
  including a fallback, runs the measured-help check. Missing `claude_build` or
  `help_text` refuses. The route runs as beta only if that help text hashes to the
  one entry in `bare_default.MEASURED_HELP` and the build is at or above the 2.1.314
  floor. Builds 2.1.314 through 2.1.321 share that hash, so the table is not a
  per-version allow list. A match launches with neither `--bare` nor `--no-bare`,
  and the result detail is `beta`. `bare_default: absent` does not launch without
  that check and does not omit the beta label. Help that differs refuses, names the
  build, and says it needs re-measuring. A build below 2.1.314 refuses even if the
  hash matches. An unknown build or unknown help refuses. Classifier `unknown` stays
  `unknown` and is not itself an allow. A refusal never trips the login's breaker.
- `api_key`: the user's own key from custody (`ANTHROPIC_API_KEY`) or their own `apiKeyHelper`
  (`key_source: "api_key_helper"`, no key added); `--bare` is allowed (`route.bare`). The user's
  `CLAUDE_CODE_OAUTH_TOKEN` still passes through; the key outranks it by the engine's own precedence.
- `passthrough` (a cloud provider or gateway the user picks, `connection.method`: `bedrock`, `vertex`,
  `foundry` or `gateway`): that method's own variables (names from Claude Code's public docs) pass through
  unchanged for that run, with the base allowlist and the user's sign-in; nothing else from the daemon's
  environment does (no other engine's key, no stray `ANTHROPIC_API_KEY`). A method with no listed
  variables is `launch_refused`, and so is a method whose own switch or credential is unset
  (`CLAUDE_CODE_USE_BEDROCK` / `_VERTEX` / `_FOUNDRY`; for `gateway` both `ANTHROPIC_BASE_URL` and
  `ANTHROPIC_AUTH_TOKEN`): without it the run would fall back to the sign-in and bill the subscription.
  A `CLAUDE_CODE_USE_*` switch counts as set only for `1`, `true`, `yes` or `on`; `off`, `no`
  or anything else is refused. The child receives that spelling stripped and lowercased (Claude Code's
  bool parser accepts those four). These four methods are the whole passthrough contract; any other method
  is refused. Bedrock also passes the AWS SDK web-identity role variables (`AWS_ROLE_ARN`,
  `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_SESSION_NAME`). `--bare` is the user's choice there too. `--bare` is refused only on the
  subscription route. No route drops `CLAUDE_CODE_OAUTH_TOKEN`, and the parent env is never changed.
- Under the daemon, none of that runs for an `api_key` route with `key_source: "api_key_helper"`, for a
  `passthrough` route, or for a route whose `limits` would switch to one (`on_limit: "fallback"`): the
  daemon refuses the start (`start_failed` / `launch_refused`, `no credential custody`) before this
  adapter is called (`daemon/control_adapter.py` `route_unsupported`; `daemon/README.md`, "Not done").
- The adapter never edits settings or credential files, never sets `DISABLE_LOGIN_COMMAND`, and never
  sets, stores or reads `CLAUDE_CODE_OAUTH_TOKEN`. The binary is `claude` itself; its hash and version are
  the R2a launch check's (CSL-732). The Commercial Terms review of this env scrub is still open in
  csl-research.

## Limits (`limits.py`)

At a `plan_limit`, `breaker_open` or `probe_in_flight` result, the result carries a `limit_notice` (connection, engine,
model, scope, reset time, choices). When the vendor sent no reset, `wait` uses the breaker's cooldown
end. `route.limits` or the service default sets `on_limit`: `ask` (default:
nothing else runs), `wait` (nothing else runs; re-submit at `reset_at`) or `fallback` (the user's own
`fallback` routes in the user's order, each switch shown as a `fallback` event and `switched_to`).
Every attempt shares the request's one deadline. Nothing picks a route by itself; `fallback` with an empty list is refused.

Lesson: [CSL-608](https://linear.app/csl-laboratories/issue/CSL-608) (Done research) found master's breaker
keyed by engine, shared by every tenant and never reset. This module does not claim to have measured
anything; no real limit capture has gone through it.

## Usage (`usage.py`)

An engine's usage report becomes ONE route event of kind `usage` whose `data` holds the figures keyed by span,
`{"spans": {<span>: <event.v1 usage payload>}}`; each payload's own `span` is its key, and no count stands at
the top of `data`, so a `turn` figure and a `session_total` figure are never under one key. A `session_total`
replaces the one before it and is never summed. A figure not known is `unknown`, never 0; an event whose
figures are not read says why in `data["not_read"]` (`no_report`, `no_recorded_fixture`).

| engine | what is read | from | what stays `unknown` |
|---|---|---|---|
| Codex | each `thread/tokenUsage/updated`: `turn` from `tokenUsage.last`, `session_total` from `.total`; input, cached input, cache writes, reasoning (`known` when positive, a written 0 a `lower_bound`), output as a `lower_bound` | the recorded schema `engines/fixtures/codex/app-server-0.160.0.json` | the cost (none reported); a count that is not a whole number; cache writes when absent; a turn with no update |
| Claude Code | the `result` envelope, span `session_total`: `usage.input_tokens`, `.cache_read_input_tokens`, `.cache_creation_input_tokens`, `.output_tokens_details.thinking_tokens` (`known` when positive, a written 0 a `lower_bound`), `.output_tokens` as a `lower_bound`, and `total_cost_usd` (the engine's own estimate, `modelled`) | the recorded fixture `engines/fixtures/claude_code/captured-2.1.326-not-signed-in.jsonl` (a REFUSED run: not signed in; figures and identifiers stand-ins, shape exact) | a field that is absent or not a count; `modelUsage`; a run that ends before its result (`not_read` `no_report`); what a successful run's report holds beyond these names is not verified |
| OpenCode | each `step_finish`, span `call` (unchanged) | `engines/opencode.py` | as that module says |

Claude Code's not-signed-in run, as the same recorded fixture shows it (an `assistant` envelope with `error`
`authentication_failed` and `is_api_error_message` true, then an error `result` that the result alone files as
`engine_error`), is `auth_failed` on the subscription route, its detail `claude_code.NOT_SIGNED_IN`: the person
signs Claude Code in and starts the run again. On another route the same envelope leaves the result as it was.

Codex's stop and steer calls are the schema's own (`turn/interrupt`, `turn/steer`); their params are built by
`codex.interrupt_params` and `codex.steer_params` and sent on no road yet.

## Candidate and unwired

- The daemon calls `RouteService` for Claude Code and Codex with a real launcher
  (`recursion_core/daemon/launcher.py`, a transient user unit and a pidfd; see `daemon/README.md`,
  "Composition"). No real launcher is in this module, and Pi, Hermes and OpenCode are not wired.
- Vendor field and option names marked "unverified" in the code were not read from vendor source
  (Claude `rate_limit_info` inner fields, Codex method names beyond `account/rateLimits/*`,
  `codexErrorInfo` values). `check_for_update_on_startup` was read in openai/codex source at
  `8703d32bd0ea5cf26768859a3dd476df906ba053`; no real-binary process-tree check has been run.
- Pi/Hermes/OpenCode stdio drivers are injected, not built here.
- No live provider call, real `claude`/`codex` process or network is used anywhere; tests use fakes only.

## Tests

From the repository root:

```
PYTHONPATH=core python3 -B -m unittest discover -s core/recursion_core/routes/tests -t core -v
PYTHONPATH=core python3.14t -X gil=0 -B -m unittest discover -s core/recursion_core/routes/tests -t core -v
```
