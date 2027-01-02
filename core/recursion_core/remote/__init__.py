"""Remote control (lane REMOTE): the SSH stdio relay, its client, and pairing-state models.

What is here (first slice):

* ``codec``: the relay's wire. A frame is the control socket's own frame (4-byte length, one JSON
  object, at most 1 MiB), read from and written to byte streams (a pipe, stdin and stdout), plus the
  few frames the relay answers itself.
* ``relay``: the daemon machine's side, run by sshd as the owner's forced command. It reads frames on
  stdin, forwards each on a fresh connection to the daemon's owner-only Unix socket and writes the
  reply on stdout. It opens no socket but that one, and no listener at all.
* ``ssh_transport``: the other machine's side: ``RelayAPI.call(method, params)`` gives the same answers
  as the CLI's socket client (``control.client.SocketAPI``), over ``ssh <host> recursiond relay`` with
  the host key pinned to one known_hosts file.
* ``pairing`` and ``device_state``: in-memory models of a one-time pairing offer and of a paired
  device's lifecycle. They mint nothing and store nothing, and no daemon reads them.
* ``stepup_seam``: one fresh hardware assertion for one dangerous frame, and the rights a relay key holds
  for that frame. Its names load on first use, so that importing this package stays cheap.

What is not here: no network listener, no device store, no token, no phone page, nothing registered
with the daemon. A relay tested against today's socket proves the transport; it does not prove the
later scope and security claims (scopes are lane CONTROL's; the device store and the phone page come in
this lane's later slices). README.md has the authorized_keys line and the design notes.
"""

_STEPUP_NAMES = ("AttenuatedPrincipal", "StepUpAssertion", "StepUpReceipt", "StepUpVerifier",
                 "attenuate_relay_principal", "frame_digest")
__all__ = ["stepup_seam", *_STEPUP_NAMES]


def __getattr__(name: str):
    if name in __all__:
        # Not "from recursion_core.remote import stepup_seam": that asks this function for the name, without end.
        from importlib import import_module
        seam = import_module("recursion_core.remote.stepup_seam")
        return seam if name == "stepup_seam" else getattr(seam, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

def load_broker():
    """Import the capability broker and its snapshot frames on first use."""
    from . import broker
    return broker
