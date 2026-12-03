# Recursion

**Recursion v3** is a provider-neutral agent platform: a harness with its own client,
execution kernel, context/compaction engine and multi-node fabric, plus adapters for
supported upstream harnesses. The v3 specifications, research and decision log that used to
live under `docs/` and `state/` moved to csl-research under CSL-536: see
[`contracts/recursion/history/`](https://github.com/CSL-Laboratories/csl-research/tree/f9d8526acbaf02abb227b38d88ed95e170a1f6d4/contracts/recursion/history). The next product contract
will be a `PRODUCT.md` in csl-research.

V1/v2 — the previous Hermes-based supervisor and control plane — are **retired**. They were
removed from the trunk on 2026-09-28 and remain recoverable from the
`pre-v3-clean-cut-20260928` tag.

Start here:

- [csl-research `contracts/recursion/history/`](https://github.com/CSL-Laboratories/csl-research/tree/f9d8526acbaf02abb227b38d88ed95e170a1f6d4/contracts/recursion/history) — the former `docs/` and `state/` records, byte for byte
- [CONTRIBUTING.md](CONTRIBUTING.md) — how to contribute
- [ANCHOR.md](ANCHOR.md) — why the work exists; [CONTROL_PLANE.md](CONTROL_PLANE.md) — who decides

## What Recursion connects to

Only what you configure. Recursion sends nothing to its makers: no usage counts, no crash
reports, no update check, and it makes no install or machine identifier. The daemon opens two
doors, both on your own machine: the control door, a Unix socket in your runtime folder, and the
browser view on the loopback address `127.0.0.1`. It starts the engine programs you configured. The
product puts no address of its own into an engine's environment: the one address it adds is a route's
base address that you configured (the daemon's own launcher adds none). A proxy you set in your own
environment, `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` (in capital or small letters, with `NO_PROXY`
for the hosts that skip it), is handed on to the engine as you set it when it names no user name or
password and is written as `[scheme://]host[:port]` with at most one `/` at its end (a proxy with one `/`
at its end, such as `http://proxy:3128/`, is handed on too), its scheme `http` or `https` in `HTTP_PROXY`
and `HTTPS_PROXY`, and `http`, `https`, `socks4`, `socks4a`, `socks5` or `socks5h` in `ALL_PROXY` (a `socks`
address is taken only in `ALL_PROXY`). Each of these forms makes the product refuse to start the engine,
and the refusal names the variable: a user name, with or without a password (`http://user:pw@proxy:3128`,
`http://user@proxy:3128`); a path longer than that one `/` (`http://proxy:3128/path`); a query
(`http://proxy:3128?x=1`); a space, also at the start or the end of the value; a scheme the variable does
not take (`ftp://proxy:21` in `ALL_PROXY`, a `socks` address in `HTTP_PROXY`); a port of 0 or above
65535; a host with a sign other than a letter, a digit, `.`, `_` or `-` (an address in brackets aside).
Other forms may be refused too, each with the variable named; so does a `NO_PROXY` entry it cannot read for sure or that
would send the engine around the proxy (to every host, to one of the engine's own hosts, or to a
route's base address that is not on this machine). Whether an engine sends its traffic through the proxy is that engine's own setting,
and no test here checks an engine; what an engine program reaches on its own is that program's
setting (Codex is started with its update check turned off). A plugin reaches a network
only under a grant you gave; that proof belongs to the plugin checks in
`core/recursion_core/plugin_security/`, not to this list. The shipped code may import only the
modules listed with their reasons in `tools/network_reach.toml`, and every place in it that the scan
finds could reach a network is written down there with who supplies its address and the exact text
of each call (the ways the scan does not find are listed below).

Run the proof on your own machine:

- `python3 tools/network_reach.py` reads every shipped file by its syntax tree. It prints PROVEN,
  or NOT PROVEN with each problem: a module that is not on the list, or a name of a listed module
  that its row does not hold; a private name of another module; running text as code, or reaching
  a module or a function by a name built at run time (a module or `getattr` handed on as a value
  included); `help`, `breakpoint`, a change of the places modules are loaded from, or a store into
  the process environment; a foreign-function, private socket or subprocess, zip-import or
  unpickling module; a log handler that sends over a network; an import of a test module or of
  anything outside the package; a call that could reach a network and has no row, or whose text is
  not the text its row holds; a use of a guarded place from a place its row does not name; a
  symbolic link under `core/`, or a compiled file the interpreter would run instead of its source;
  a file it cannot read; a coding declaration other than utf-8; a file the interpreter can import
  (source, compiled or extension) directly under `core/`, a file or folder named like a standard
  module anywhere under `core/` whatever its suffix, a compiled file with no source beside it, an
  extension module (machine code the scan cannot read), or a folder outside the package, named like
  a standard module or a listed module (the interpreter may import it in place of that module); a
  change of a file it cannot parse (its row holds the file's digest). What this scan is: one net,
  which catches the spellings of a call it lists and refuses them; it does not show that there is no
  other way, and its word PROVEN means only that none of the spellings it lists was found. Hostile
  reads have found ways past it, and each spelling found is now one of the cases its tests plant and it
  refuses: a module reached by `getattr` and handed on (from a module name, from a dotted name such as
  `getattr(os.path, 'os')`, or from an alias of a submodule), a function's globals reached inside a
  name of the package itself, a module handed on through an `and`/`or` expression, and the process
  environment stored into through `getattr` or through a dotted name that reaches it (`os.path.os.environ`).
  Its rule on modules: a module may stand only where an attribute is read from it in place, or as the
  whole test of an `if`, a `while`, a conditional expression or an `assert`, under `not`, or in an `is
  None` test; every attribute of a dotted name is checked. A rule written against spellings does not
  end a kind: a new spelling of the same kind can pass it. Until a check that does not read the source
  stands, take this scan as a tripwire for the spellings it knows, not as proof that nothing else
  exists: run it, and read `tools/network_gaps.toml` for the known ways it does not refuse.
- `python3 core/tests/test_no_call_home_runtime.py` (Linux, CPython 3.12 or later) starts a daemon
  of its own in a temporary folder, leaves it idle, asks its status and stops it, while the
  interpreter's audit hook watches that it reaches no address and looks up no name; then it starts
  a stand-in engine, through the product's `spawn` function and with the environment the product's
  environment builder makes for a route whose base address it configured, and checks that only that
  address is reached. The test does not start the engine as the daemon does: the daemon's own launch
  of an engine (a `systemd-run --user` unit) is not run by it. It prints PROVEN (run-time) or NOT
  PROVEN, and the list of what it does not cover. It prints PROVEN (run-time) only after a run of the whole file
  in which every test of the file ran and passed: the idle daemon, the stand-in engine, and the tests
  that check that the judge and the hook refuse what they should. A run narrowed in any way (test names
  or a `-k` pattern after the command) prints NOT PROVEN and says how many of the file's tests did not
  run; it ends with status 0 when every test it ran passed, and with status 1 when one failed or none
  ran. It runs nothing
  while the scan finds such a file or folder under `core/` (it prints NOT PROVEN and names it). The daemon itself
  runs only on free-threaded CPython 3.14t; on another interpreter the test stands in for that one
  check, and the rest of the daemon runs as shipped.

What is proven, and what is not:

- Proven today, by the second command: as shipped, the daemon reaches no address and looks up no
  name while it is idle with no engine configured. Separately, an engine started by the product's
  `spawn` function with the environment the product's environment builder makes for a route with a
  configured base address is handed that web address and no other address of the product's own (the
  test starts it from an environment that holds only `PATH`; another test starts a stand-in engine
  the same way from an environment that also holds each proxy name, and it receives each of them
  unchanged), the product opens no connection of its own while starting it, and a stand-in engine reaches exactly that address. That is not the way the daemon
  starts an engine: the daemon's own launch (a `systemd-run --user` unit,
  `core/recursion_core/daemon/launcher.py`) is not run by the test, and it hands an engine no base
  address (it refuses an environment that names one), so what an engine started by the daemon
  reaches is the engine's own traffic, named under Not proven.
- Proven before every merge: the tests of both proofs (`core/tests/test_network_reach.py`, which
  checks what the first command checks and plants each refused kind, and the file of the second
  command) run in the hosted gate (CPython 3.12 on Linux). So a later change of a kind those tests
  plant (each kind is listed in `core/tests/test_network_reach.py`) goes red there; a way the scan
  cannot see is not caught: the scan is a tripwire for the spellings of a call it knows, not a proof
  that there is no other. Other ways past the proofs exist: the known ones that are not built are
  the rows of `tools/network_gaps.toml`, each with its reason, and each is named in the list below.
  There may be more. Five independent hostile reads of this proof each found a few new ways past it;
  each was shut or named; more may exist; the list of known ways is in tools/network_gaps.toml.
- The whole-suite run: every test file the hosted gate runs (the list `TEST_GLOBS` of
  `tools/ci_gate.py` less its `TEST_EXCLUDE`, read from that file when the command runs, and each file
  run by the gate's own `run_test_file`) can also be run once with the hook handed to
  the Python processes it starts (through `PYTHONPATH`): `python3 tools/network_audit.py`. A command that ends with a status other than 0
  (a test of the list failed, or the command you gave could not run) makes the run NOT PROVEN, and the
  run names the status. On a clean checkout today it prints NOT
  PROVEN, and says why: the product's own tests start Python children with `-I` or with a cleared
  environment, which the hook cannot reach (in one run of this command, 338 of 805 Python starts did not load the hook on CPython 3.12 and 302
  of 751 on the free-threaded 3.14t). In that run 1 of the 180 test files on 3.12 and 18 on 3.14t also
  ended with a failure, and every one of them failed because a test library was not installed on the
  machine of that run (`referencing` on 3.12, `jsonschema` on 3.14t), not because of the product; the
  run lists such files by name, and until it has run with those libraries installed it is not proven
  on that count either. So the
  whole-suite run is not a proof today; it
  names what it could not watch. Like the second command, it runs nothing while the scan finds such a
  file or folder under `core/`. It names each program that is not Python whose start it sees (the command
  itself is judged as such a start) and refuses one that is not listed in `tools/network_audit.toml`. A program started through another program (`env`,
  `unshare`) is judged by the program it starts, its line read by an exact grammar of what the
  launcher accepts (a word holding `=` before the program, after a `--` included, is read only as an
  assignment of a plain name to `env`, and any other such word is refused; a split-string option of `env`, also inside a group
  such as `-iS`, is refused, and so is any option of a launcher that is not exactly one of the option
  words of its row in `tools/network_audit.toml`, an abbreviation such as `--split` included; a
  launcher's start with more arguments than the hook looks at, the setting
  `RECURSION_AUDIT_MAX_ARGS`, is refused), a program is taken for Python by its file whatever its name,
  looked at when it starts (looked for from the folder the start runs in and every folder a launcher it
  names changes to, a relative or empty `PATH` entry taken from that folder), and a program named like
  Python (`python3`, `python3.N`) whose file is not an interpreter is a program that is not Python (a
  program is taken for Python by its name only in an event made by hand that holds no look at its file),
  a Python process that does not load the hook (started with `-I`, `-S` or `-E`, or with a cleared
  environment) is refused when its start is seen, the command's own start included, and a hooked process still running when the command ends makes the run NOT PROVEN (a
  child forked without a new start is such a process, and so is one given the hook's events folder
  under another spelling), except in the run-time ways of the list
  below. The run matches each process to a load of the hook in that same process, never by a sum and
  never by its parent and its command line alone: for each start it sees, the starting process reads the
  number and start time of the process it made at once, before that process can be waited for (the
  hook's wrapper of `_posixsubprocess.fork_exec`, which `subprocess` and `multiprocessing` call, and its
  wrappers of `os.posix_spawn` and `os.posix_spawnp` record them; a forked child records its own), and a
  load of the hook is matched to a start only when the load's own number and start time (which an
  `os.exec` keeps; the start time is counted in hundredths of a second, so two processes share both
  only when a number is given again within one such tick, which takes a process that may set the
  number given next: root of its process-number space, in a space made for it or as root of this
  machine) are the recorded ones and, for a Python start, its command line is the start's. A number
  and a start time are read only where `/proc` shows the reading process's own process-number space
  (the link `/proc/self` names its own number) and from a file of that `/proc`, and each load writes
  what `/proc` shows it (the device of `/proc` and the links of its process-number space and its
  clock), which the audit compares with what `/proc` shows the audit: a load in a process-number space
  other than the one `/proc` shows, or in a space, a clock or a `/proc` other than the audit's,
  carries no start time and is named, and the run is NOT PROVEN; the audit runs nothing where `/proc`
  does not show its own process-number space. An option of `unshare` that makes a process-number
  space, a `/proc` or a clock of its own, or changes the root folder (`-p`, `--pid`,
  `--mount-proc`, `-T`, `--time`, `--monotonic`, `--boottime`, `-R`, `--root`), is refused by its
  option, named with its reason; a network space alone (`unshare -U -r -n`) is allowed. So the run matches the Python starts the hook saw (a
  start through `_posixsubprocess.fork_exec`, the way `multiprocessing` starts a child, included, and an
  `os.exec` into Python, whose new program loads the hook anew in the same process), the command (whose
  number and start time this audit reads when it starts it) when it is a Python program or its process
  loaded the hook, and a child forked from a hooked process, against the loads of the hook: a difference
  either way makes the run NOT PROVEN with status 1, and the output names each process it concerns (a
  start that no load matches: its process did not load the hook; a start whose process's number and
  start time could not be read when it started, such as a start by a copy of `_posixsubprocess` made
  anew on CPython 3.14: it is matched to no load; a process without the hook that is the parent of a
  hooked one; a load that no start accounts for: a process was started by a way the hook does not see,
  so one started that way without the hook would not be counted either). A sub-interpreter loads the hook again inside its
  own process: it is not a process and is not counted as one. The audit runs nothing when its own `PATH` holds a relative or empty
  entry: take that entry out, or write its folder as an absolute path. Its word PROVEN means: every
  address that a process which loaded the hook reached or looked up was a door on this machine, and each Python process whose start it saw was matched to a load of the hook in that same process; it does not mean that no Python process ran without the hook: what the whole-suite run
  cannot see is the last item of the list below (row G22 of `tools/network_gaps.toml`). That run is not part
  of the hosted gate.
- Known ways past the proofs, not built (the rows of `tools/network_gaps.toml`, with their reasons):
  - past the scan: builtins, a frame or a function's globals reached through an object's attributes
    (`len.__self__`); a spelling of attribute access the scan does not list (dynamic attribute access and its kin can always take a new one), and the process environment held in a container and taken out (`[os.environ][0]`); the process environment handed on as a value (an argument such as `f(os.environ)`, or a name bound to it through a conditional expression) and stored into there; a module of the package used as a path to what that module imports (`from
    recursion_core.daemon.gui import socket`); a network method taken as a value (`c = s.connect`);
    a guarded place reached through an object of its class, or a place that takes its program from
    its caller; a name a module row allows is allowed in every file; and a file beside the scan's
    own script in `tools/` named like a module it imports.
  - past both: a file the code writes that the interpreter runs at a later start (a `.pth` file, a
    `sitecustomize`); the name-service lookups of pwd and getpass; a file path that reaches a
    network by itself (an automount such as `/net` on macOS, or a Windows network path).
  - past the whole-suite run: a program row allows a name, not a file (a test's script named
    `sleep`); a process of the run (the command itself or a child) that switches the hook off or
    writes its own events file, a load of the hook written by hand for a process that did not load it
    among them; what a unit started by systemd-run runs; the program row claude
    allows the name of a real engine program; an interpreter started by a program that is neither
    Python nor a launcher (the system's program loader copied under an allowed name); a process that
    was running before the run began, or outside the run's processes, that the run asks to act; and
    what the whole-suite run cannot see, so that a Python process can run without the hook under a
    PROVEN line: (1) a start by a program that is not Python: what such a program starts is not seen
    (the command itself when it is not Python and you allow it by name, a shell, a static binary,
    the system's program loader, a program you allow by name), so a Python process it starts without
    the hook is neither seen nor counted; (2) a program judged by its name: a program you allow by
    name, and a launcher (`env`, `unshare`), is taken for what its name says and is not looked at by
    its file; (3) a process that ran without the hook and then put itself in the place of a hooked one:
    the run matches each process to its own load of the hook by its number and its start time, which the
    process that started it read when it started it, and by its command line, and an `os.exec` with the same command line keeps all three, so a Python process that
    runs code without the hook and then runs itself again with the hook by such an `os.exec` is matched
    as one hooked process; (4) code that runs before the hook loads, or code that hides from
    the hook: a `.pth` file of a site folder runs in a Python process before the hook loads, and
    code that switches the hook off or calls the operating system directly is not seen (the hook
    sees only what Python code reports to it); (5) a way of starting a process that reports nothing
    to the hook: a copy of the module `_posixsubprocess` made anew, a unit started by `systemd-run`;
    (6) a process outside the run that the run asks to act.
- Not proven: the engines' own traffic to the addresses you configured, and anything else an
  engine program reaches by itself; what a plugin does under a grant you gave (the plugin checks'
  proof); what the operating system does by itself (its own name lookups and services); what any
  program the daemon starts reaches by itself (the test runs only its own stand-ins); the daemon's own
  launch of an engine as a `systemd-run --user` unit (no test here runs it); the traffic
  of a socket made from a descriptor handed in from outside with its family named; a call into the
  operating system through a foreign-function module at run time (the shipped code may not import
  one, and the run-time test refuses any such call it sees); what the audit hook is not told: it
  sees only what Python code reports to it, so code that replaces a module's `sys` or calls into
  the operating system directly is not seen, the run-time proof of the daemon holds only together
  with the static proof, and the whole-suite run holds only for code that does not hide from it
  (the tests themselves are not scanned); each way of the list above. The test runs on Linux
  only; Windows and macOS are not covered.

> Governance note: `CONTROL_PLANE.md` and `ANCHOR.md` are the operative authority and scope
> records. They already describe Recursion v3 (D-017, 2026-09-28); the older claim that they
> "still describe the pre-v3 control plane" was stale. Neither file is edited in the
> 2026-10-24 spec amendment (`ANCHOR.md` is a protected path with no founder authoring
> session). GUI-timing supersession for ANCHOR's "terminal first, GUI later" is already
> D-038; additions beyond D-038 live in `docs/v3/AMENDMENT-2026-10-24.md` (now in csl-research
> history, see above). Status:
> amendment proposed (2026-10-24); acceptance is a human decision by the owner.

## Layout

| Path | What it is |
|---|---|
| `docs/` | only the operational files this repository's code, a gate or CI reads (`docs/ci-event-contract.md`, `docs/v3/x1/`). Every other doc goes to [csl-research](https://github.com/CSL-Laboratories/csl-research) (CSL-536). |
| `experiments/v3/` | runnable product checks only. Earlier runs are kept as evidence in csl-research [`contracts/recursion/evidence/experiments/v3/`](https://github.com/CSL-Laboratories/csl-research/tree/d29bb4a4bec86fb6637eaa7ec3afeaab083eb0e0/contracts/recursion/evidence/experiments/v3) (CSL-596). |
| `schemas/control-plane/v3/` | v3 contract schemas (planning, execution, integrity) |
| `scripts/v3/` | v3 planning replay and validation |
| `scripts/tests/v3/` | v3 M1 test programs and fixtures |
| `state/` | `INBOX.md` (optional escalation) and `PROPOSALS.md` (protected-change proposals). The frozen decision log moved to csl-research history. |
| `contract/PRODUCT.pin.json` | pin to the product contract in csl-research (repository, full commit, path, SHA-256); `tools/check_product_pin.py` checks it (CSL-585) |

## Retired

The v1/v2 custom harness — the Hermes executive, supervisor loop, decision queue, project
pilot and reconciler, `work.sh`/`publish.sh`, the MVP contract kernel, execution fabric,
remote adapters, and their configs and deployment units — was removed from the trunk on
2026-09-28 because it contributed no dependency to v3.
Nothing is lost: the complete prior tree is at tag `pre-v3-clean-cut-20260928` and in git
history.
