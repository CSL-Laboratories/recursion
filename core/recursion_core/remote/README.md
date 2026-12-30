# Remote control: the SSH relay, its client, and pairing-state models (lane REMOTE, first slice)

The product contract decides two remote paths, built in parallel: an SSH stdio relay onto the daemon's
owner-only Unix socket, with no network listener, and QR pairing that gives each phone its own token.
Pairing never grants the manage scope. This folder holds the first slice: the relay and its client, and
in-memory models of pairing. Nothing here is registered with the daemon, and nothing here opens a listener.

**What this slice proves, and what it does not.** The tests run the real relay against a real
`UnixControlServer` behind a fake ssh. They show that the relay is a faithful pipe onto today's socket:
frames, delivery answers, the busy and not-admitted frames, the reserved Stop slot, command ids, and the
relay's own lock (a key forwards only what its rights cover) and caps. They do not prove the socket's
own rights check, device tokens or anything the phone page will need: the socket checks no rights yet
(lane CONTROL's), and the device store and phone door are later slices.

## Files

| File | What it is |
|---|---|
| `codec.py` | The relay's wire: the socket's own frames on byte streams, and the relay's own frames |
| `relay.py` | The daemon machine's side, run by sshd as a forced command; `python -P -m recursion_core.remote relay` |
| `rights.py` | What a relay key may reach: rights in the core's vocabulary and the relay's table of method to right |
| `ssh_transport.py` | The other machine's side: `RelayAPI(target).call(method, params)`, the same answers as `control.client.SocketAPI` |
| `pairing.py` | One-time pairing offers (128-bit code, two-minute deadline, single use, five wrong codes lock it, rate limits) |
| `device_state.py` | A paired device's lifecycle (scopes without manage, expiry, revocation that names live connections) |

## The relay's wire

A frame is exactly the control socket's frame: a 4-byte big-endian length, then that many bytes of
UTF-8 JSON holding one object, at most 1 MiB. The relay forwards each frame unchanged, on a fresh
connection to the socket, and adds no field to it. It writes the socket's reply back unchanged, except
that a reply claiming the relay's own layer is rewritten (below). A frame that was readable but cannot
be framed again (a lone surrogate or NaN, which JSON readers accept) is refused `bad_frame`, unsent.
`RelayAPI` sends the socket client's own frame, `{"op": "control", "method", "params"}`, with no `id`.

The relay's own frames:

* `{"op": "relay_hello", "relay_version": 1}` is answered by the relay itself with its version and
  label: `{"ok": true, "op": "relay_hello", "relay": {"version": 1, "transport": "ssh" | "stdio",
  "key_label": ..., "client_address": ...}}`. Any op beginning `relay_` stays in the relay.
* `{"ok": false, "error": {"code": ..., "layer": "relay", "delivered": false | "unknown" | true,
  "detail": ...}}` when the relay could not deliver a request, does not know whether it was carried
  out, or carried it out and could not pass the answer back.
* The socket's busy and not-admitted frames are passed back byte for byte, so the far client reads
  them as the local client does.

A daemon reply that claims `layer: "relay"` is rewritten to `layer: "handler"`, `delivered: true`, as
the socket does for `layer: "transport"`. The label is evidence for the operator, never authority: any
same-uid process can claim anything in a frame, so the relay puts no label into a forwarded frame.

## What a surface sees

`RelayAPI.call` answers as `SocketAPI.call` does, with one more hop. `delivered` says whether the request
reached the daemon, never whether the daemon carried it out: `true`, it reached the daemon (a reply of the
daemon was read for it, an error reply included); `false`, no (nothing of it reached the daemon);
`"unknown"`, not known (it may have reached the daemon and no reply came back): sending it again may carry
it out a second time, so read the run's status first.

What the daemon did is in its reply, not in `delivered`. On the relay's stream (the frames
`SshRelayClient.request` returns) the daemon's own reply has `"ok": true` with a `result`, or `"ok": false`
with the daemon's `error.code`. `RelayAPI.call` passes back a result that names a `code` as it is, and that
code is the outcome (of the codes `run.stop` answers, only `stopped` says the run was stopped; `pending`
says not yet, and `run_unknown` or `request_invalid` say no Stop was made). A daemon error reply becomes
`delivered: true` with `detail: "daemon:<code>"`: the daemon read the request and refused it or failed it,
so nothing was carried out as asked.

| Answer | When |
|---|---|
| the daemon's answer, verbatim | the daemon read the request and answered; its own `code` is the outcome (`delivered` is not in it) |
| `code: "control_api_unavailable"`, `delivered: true`, `detail: "daemon:<code>"` | the daemon answered with an error (`"ok": false`, `error.code` `<code>`): it reached the daemon, which did not carry it out as asked |
| `code: "control_api_unavailable"`, `delivered: true`, `detail: "relay:<code>"` | the daemon answered and the relay could not pass the answer back whole (`relay:response_too_large`): it reached the daemon, and what the daemon did is not known here, so read the run's status |
| `delivered: false`, `detail: "connect:..."` | ssh could not start or log in (`connect:ssh_exit_255`), the host key is not the pinned one (`connect:HostKeyNotPinned`), or the relay did not answer its hello (`connect:stream:...`, `connect:relay_version`) |
| `delivered: false`, `detail: "relay:connect:..."` | the relay could not reach the daemon's socket (not running, wrong directory, foreign uid) |
| `delivered: false`, `detail: "busy"` or `"daemon:scope_refused"` | the socket's own refusals, as locally |
| `delivered: false`, `detail: "request:frame_too_large"` | the request does not fit a frame; nothing was written |
| `delivered: false`, `detail: "request:write_timeout"` or `"request:write:..."` | the write failed with bytes still unsent: the far side stopped reading until the deadline's kill ended the write, or ssh stopped reading; the relay acts only on whole frames |
| `delivered: "unknown"`, `detail: "request:write_unknown"` | the write did not show its outcome by the deadline: every byte may have gone out, so it is not reported as unsent |
| `delivered: false`, `detail: "relay:..."` | the relay refused the frame itself (`relay:frame_too_large`, `relay:frame_not_encodable:...`, `relay:frame_too_large_for_socket` when the relay's `--max-frame-bytes` is above the socket's frame) |
| a detail ending `;id_left_out` | the relay's answer did not fit a frame with the request's id copied, so the id was left out; the answer is that request's all the same |
| `delivered: "unknown"` | the request may have been written whole and no complete answer came back: read the run's status before retrying |

The request's deadline covers both writing it and waiting for the answer (each wait gets only what is
left of it). `SshRelayClient.close()` ends its session at once, also while a request is blocked in it or is
cleaning up after a failure: the ssh child is then killed (an idle one first gets `close_grace_s` to leave),
and its exit is collected behind the caller. That wait is bounded too: a child that cannot be killed is
left behind, and does not hold up the interpreter's exit.
`RelayAPI.close()` detaches and closes only the shared session of `persistent=True`, also at once: it
does not wait behind a persistent call in progress. A call begun before it keeps no new session: a start
still pending is cancelled, and that call answers `session_closed`. `close()` does not wait for a start
that is already past its last check before the spawn (or `connect`): that ssh may still start after
`close()` has returned, and is then torn down at once, unused, with the same `session_closed`.
The session of a call of its own ends when that call returns.

A Stop never waits behind another call: each call gets a fresh SSH session, as the socket client
makes one connection per call. With `persistent=True` ordinary calls share one session and `run.stop`
still gets its own. On the far side, one socket connection per frame means a Stop arriving while the
socket's ordinary slots are taken is served on the socket's reserved Stop slot, as a local Stop is.

## Setting it up (for the owner; nothing here has been run against a real host)

On the machine that runs the daemon, one line in the owner's `~/.ssh/authorized_keys` for the key the
other machine will use (all on one line; the key and paths are placeholders):

```
restrict,command="/usr/bin/env PYTHONPATH=/path/to/recursion/core /usr/bin/python3 -P -m recursion_core.remote relay --key-label laptop" ssh-ed25519 AAAA...the-other-machines-public-key... laptop
```

* `restrict` turns off port, agent and X11 forwarding, the PTY and `~/.ssh/rc` (OpenSSH 7.2 and later).
  Adding `from="<overlay address range>"` accepts the key only from the overlay's addresses.
* `command=` makes the key run the relay and nothing else. The relay also refuses to start when the
  client asked for anything but `recursiond relay` (sshd passes the client's command in
  `SSH_ORIGINAL_COMMAND`), so the key cannot be used for a shell or scp through it.
* `-P` keeps the login's working directory off Python's import path.
* `--key-label` is the owner's own name for this key; it shows up in the relay's hello and names the
  key's frame window and its lines in the record (below).
* This line holds watch and Stop only (`read` plus `run.stop`): it names no `--rights`. To give the key
  more, name the rights on the same line, for example `--rights read,run` or, for everything,
  `--rights read,run,approve,manage`.
* sshd's login session sets `XDG_RUNTIME_DIR` to `/run/user/<uid>`, where the daemon's socket is. The
  relay refuses a socket directory that is not a real directory owned by the owner with mode exactly 0700.
* A login shell that prints anything on stdout breaks the stream; the client reports it as
  `connect:stream:...` before any request is sent.
* Tailscale SSH does not run `authorized_keys` forced commands; use OpenSSH (over the overlay if you like).

### What a relay key reaches

The forced command decides what a key reaches; the client cannot change it. Every key holds watch and
Stop unless its line names more with `--rights <list>` (words joined by commas, in the core's
vocabulary). For a paired device, add `--device <device id>`; a device is held to what pairing allows:

| The key's rights | What the relay forwards to the daemon |
|---|---|
| no `--rights` (the default of every key, with or without `--device`: `read,run.stop`) | every method of the `read` row (`run.list`, `run.status`, `events.read`, `session.list`, ...), the socket's `ping` and `health`, and `run.stop`; nothing else |
| `read` | the `read` rows, `ping` and `health`; no Stop |
| a single method, such as `run.stop` or `run.list` | that method only |
| `run` (not for a device without a passkey) | the `run` rows: starting, steering and stopping runs and sessions |
| `approve` (not for a device without a passkey) | showing and answering approvals |
| `manage` (never for a device) | the `manage` rows (`workspace.publish`) |
| `--rights read,run,approve,manage` (never for a device) | everything, a method the table does not have included; only a line that names all four reaches it |

Every other frame is refused by the relay itself, not delivered: `{"code": "scope_refused", "layer":
"relay", "delivered": false, "detail": "needs_<right>", "method": ..., "needs": ...}`. A method the table
does not have (`config.set`, `daemon.shutdown`, any other op) needs all four rights (`needs: "all"`,
detail `method_not_in_table`). The relay's table is a copy of the published method table
(`schemas/control/v1/methods.table.v1.json`), pinned by a test. `relay_hello`'s answer shows the key's
`grant`: the device, its rights and the caps; `SshRelayClient.grant` and `RelayAPI.grant` keep it for
the caller.

Caps on the forwarded stream, each a setting on the same command line: `--max-frames N` frames in any
`--window-s S` seconds (first values 300 and 60), `--max-frame-bytes N` (first value 1 MiB, the socket's
own frame). `none` is no limit. A length over the frame cap is refused before its body is read, and the
relay never reads a frame longer than the socket's own frame, whatever the setting (the socket could not
carry it). No frame the relay writes is above its own `--max-frame-bytes`, at any value, but one: the
answer to `relay_hello` that carries no id is written whole even where it is longer than the setting, so
a small setting never refuses the handshake that every session starts with. An answer of its own that
does not fit is written without the request's id (`;id_left_out`), then without its named fields, then
with only its code, layer and delivered word, so that the delivered word always reaches the client.
The least value is `RELAY_LEAST_FRAME_BYTES`, the bytes of the relay's longest code written that way (a
figure of the frame's format); a smaller value is refused at the start, naming that figure.

Stop has a window of its own: `--max-stop-frames N` Stops (`run.stop`) in any `--window-s S` seconds
(first value 30, at least 1; `none` is no limit). A Stop is counted there and never in the `--max-frames`
window, and no other frame is counted against Stop. The daemon keeps a reserved slot at its socket so
that ordinary calls never keep a Stop out; this keeps the same promise in the relay's caps: a key whose
window is full of polling still reaches the daemon with a Stop, from the same session or a fresh one,
and a loop of Stops is refused `rate_limited` (detail `max_stop_frames:...`) at its own bound.

The frame window holds for the key, across every session it opens (`--cap-scope key`, the first value):
the client opens a fresh session per call, and more sessions let no more frames through. A key is named
by its `--device`, else by its `--key-label`, else it is the one unnamed key (keys with the same label
share one window). `--cap-scope session` gives each session a window of its own. The windows are kept
on the daemon's machine, owner-only, in `relay/` under the daemon's state folder
(`$XDG_STATE_HOME/recursion`, else `~/.local/state/recursion`), one file per key, under a lock.

Over a cap the frame is refused (`rate_limited`, or `bad_frame` for its size), not delivered. Every
refusal of the rights and the caps is written to the record on the daemon's machine,
`relay/refusals.jsonl` in the same folder: one JSON line each (what was refused and why, the key, its
device and label, the client address, the time), newest last, at most `--record-max N` lines of each key
kept (first value 1000; that key's older lines go first, and another key's lines are never trimmed by it;
`none` keeps every line; `0` keeps none). One line is also
written on stderr, which sshd hands to the client that was refused.

Not yet: the relay still connects to the socket as the owner's uid. Until the daemon checks a paired
device's rights at its own socket, the relay's table is the only lock between a device's key and the
daemon.

On the machine that drives it, a known_hosts file kept only for this host, holding exactly one line:
the far host's own public key, copied from the far host (for example from
`/etc/ssh/ssh_host_ed25519_key.pub`), with its fingerprint read there with `ssh-keygen -lf`. Do not
fill it by connecting and accepting what comes back. Then:

```python
from recursion_core.remote.ssh_transport import RelayAPI, SshTarget

api = RelayAPI(SshTarget(host="far.example", user="owner",
                         known_hosts="/home/owner/.config/recursion/remote/far.example.known_hosts",
                         host_key_fingerprint="SHA256:...",
                         identity_file="/home/owner/.ssh/recursion_relay_ed25519"))
api.call("run.list")
```

ssh always runs with `-F none` (no config file, so nothing can add a key source with `KnownHostsCommand`
or change the name looked up with `HostKeyAlias`; a named configuration is not supported in this slice),
`BatchMode=yes`, `StrictHostKeyChecking=yes` against that file only, no agent or X11 forwarding, no port
forwarding, no TTY, no connection sharing and no local commands. The client refuses to start ssh unless
that file trusts exactly the expected key for the host and no certificate authority for it.

## Pairing-state models

`pairing.OfferBook` and `device_state.DeviceBook` fix the rules the device store and the phone door
will keep, before either exists. They mint nothing: a redeemed offer is a `PairingGrant`, the request
to make of the one token authority (lane CONTROL's credentials). A device's rights are in the core's
one vocabulary (read, run, approve, manage) plus single methods of the method table, chosen by the
person per device; the default is watch and Stop, written `read` plus `run.stop`. There is no passkey
here, so run and approve (whole, or as a single method other than `run.stop`) are refused, and manage
is refused at every step. A device stays paired at most 30 days, and 7 days if unused. Nothing here
asks for a second factor, and there is no phone page in this package.

The token authority takes whole scopes only (`control.credentials.check_grant`), so a grant is split in
two (`pairing.split_grant`): `PairingGrant.token_scopes` is what a device token is asked for (`read` for
the default) and `PairingGrant.relay_methods` is what the device's relay key alone holds (`run.stop` for
the default; the relay's table forwards it for a key whose forced command names `--device`). Stop is never
widened to the whole `run` scope to fit a token. Until lane CONTROL's tokens carry single methods, a
paired device stops runs through its relay key only.

## Research this slice used

Records in the research vault, read before writing code; they are evidence, not instructions.

* `20261028-recursion-frontier-h2-hermes-agent-03` (V2, V3, V7): an owner-only AF_UNIX socket with a
  peer-uid check and remote surfaces relayed over `ssh -T` onto it, with no TCP listener at all; plain
  OpenSSH with `command=` in authorized_keys (Tailscale SSH lacks forced commands); `BatchMode=yes`; pin
  known_hosts with `StrictHostKeyChecking=yes` instead of trust on first use. Set aside: ControlMaster
  multiplexing (it leaves a control socket behind; `ControlMaster=no` here) and SendEnv (nothing is sent).
* `20261028-csl498-rp4-remote-control-outward-01`: a QR code is enrollment, not authorization; avoid a
  pairing route with no expiry and no consumed state (the open reports against one public project);
  separate observer and mutation authority; replayed observations and retried mutations need different
  rules (hence `delivered: "unknown"` instead of a resend).
* `20261028-csl498-deep-inward-brief-03`: consume only an unrevoked, unconsumed, unexpired offer; rate
  limit failed tries; pairing never grants manage; 32 observer waits blocked a control request with 503
  in a comparison, which is why a Stop gets its own session here and the socket's reserved slot there.
* `20261029-csl560-mobile-companion-01`: a one-time pairing secret of at least 128 bits, single use,
  short-lived; revocation that removes the pairing for real. Its signed-request device keys and SAS
  confirmation are a later design choice, set aside for this slice.
* `20261102-csl496-competitor-teardown-happy-01`: an unauthenticated loopback endpoint that starts
  sessions is the pattern to avoid; the relay opens no endpoint at all.
