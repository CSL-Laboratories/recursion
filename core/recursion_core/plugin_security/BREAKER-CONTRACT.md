# ConnectionBreaker contract (frozen)

Spec: PRODUCT.md d84cdd26 (CSLR-D-012), section 4.2 ("Two breakers"). Source:
`plugin_security/breaker.py`, frozen as it stands at #328 head `4f99503d`. A downstream
operator plugin builds against this surface, so it does not change: no renames, no
reordered arguments, no removed refusal codes and no changed return values. Additions
are allowed: new methods, new refusal codes, and new parameters that are keyword-only or
have a default. `tests/test_breaker_contract.py` fails on any change to the frozen part.

## Install and import

No pyproject. Consumers put `core/` on `PYTHONPATH`. The breaker itself needs only the
standard library; the rest of `plugin_security` needs `cryptography` (recipe in
`README.md`).

```python
from recursion_core.plugin_security import ConnectionBreaker, Refused, create_breaker_store, TYPED_LIMITS
```

## Surface

| Call | Returns | Refusals (`Refused.code`) |
|---|---|---|
| `create_breaker_store(path)` | `None`. Installer step: creates the store (0600, WAL) | `store_sqlite_wal_bug` (this Python's SQLite has the WAL-reset bug; checked before the file is made), then `FileExistsError` if `path` exists (it never replaces a store) |
| `ConnectionBreaker(store_path, *, clock=time.monotonic, probe_lease_seconds=300.0)` | the breaker | `breaker_store_missing`, `store_sqlite_wal_bug`, `breaker_store_invalid` |
| `bind_run(run_id, connection, plugin_id, provider, model_version)` | `None`. Same binding again is a no-op | `invalid_run_id`, `invalid_connection`, `invalid_plugin_id`, `invalid_provider`, `invalid_model_version`, `run_connection_mismatch`, `run_binding_mismatch` |
| `check(run_id, connection, plugin_id)` | `{"provider": ..., "model_version": ...}` | `run_unknown`, `run_not_owned`, `run_connection_mismatch`, `run_faulted`, `connection_tripped` |
| `report(connection, event_type)` | `True` when it tripped the connection; `False` for the core's own `core_timeout`, `core_deadline`, `caller_cancelled` | `invalid_connection`, `untyped_breaker_event` |
| `fault_run(run_id)` | `None` | `invalid_run_id` |
| `begin_probe(connection, *, expected_revision=None)` (`expected_revision` is a keyword-only addition) | lease id (`str`), one per tripped connection; when `expected_revision` is given, returns `str` if the durable trip revision still matches or `None` if a newer trip superseded it | `invalid_connection`, `connection_not_tripped`, `probe_lease_held` (`ValueError` if `expected_revision` is not `None` or a non-negative `int`; `bool` is rejected) |
| `reset_after_probe(connection, lease, probe_ok)` | `True` only for the live lease and `probe_ok is True`; the trip is then cleared | `invalid_connection` |
| `tripped(connection)` | `bool` | none |
| `close()` | `None` | none |
| `ConnectionBreaker.model_recordable(model_version)` (static; an addition) | `bool`: whether `bind_run` would record this model version. Needs no store | none |
| `trip_revision(connection)` (an addition) | `int \| None`: current durable trip revision for a tripped connection (`0` for a legacy trip row without a `probes` row), or `None` when not tripped | `invalid_connection` |
| `lease_revision(connection, lease)` (an addition) | `int \| None`: durable trip revision bound to this handle's active probe lease, or `None` | `invalid_connection` |
| `last_reported_revision(connection)` (an addition) | `int \| None`: durable trip revision committed by this handle's most recent `report()`, or `None` | `invalid_connection` |

`TYPED_LIMITS` = `plan_limit`, `rate_limit`, `usage_window_exhausted`: the only events that trip.
Ids (`run_id`, `connection`, `plugin_id`, `provider`) match `[A-Za-z0-9_.:@/-]{1,128}`.
A `model_version` is recorded as given when it is 1 to 128 printable ASCII characters with no
space (0x21 to 0x7E); anything else is `invalid_model_version`. At the frozen head it had to
match the id grammar as well. Every value that was accepted then still is, the refusal code is
the same, and `check` returns the string that was bound. What is new for a consumer: `check` can
return a `model_version` outside the id grammar, such as `opus[1m]`.

## Behaviour that is part of the contract

- Bindings, faults and trips are on disk and survive a restart. Each `report()` increments the
  connection's durable trip revision and clears any prior probe claim; `begin_probe(...,
  expected_revision=...)` returns `None` without disturbing the newer trip if a newer trip
  superseded it. Probe leases are in memory: after a restart a tripped connection needs a new probe.
- A wrong lease returns `False` and leaves the held lease in place. A correct lease is spent by
  `reset_after_probe` whatever `probe_ok` is. An expired lease clears nothing.
- The store is created only by `create_breaker_store`; a missing store refuses, it is not created.
- Same-uid limit (B17): code in the same process or uid can rewrite the store. This is not a
  containment boundary.

## How the daemon uses it

`daemon/breaker.py` opens the store at `$XDG_STATE_HOME/recursion/plugin-security/breaker.sqlite3`
(creating it on first start, see S34 decision 5), binds each run (owner `host`), reports typed
connection limits, faults runs whose route result is an error, and pins probe lease renewals to the
observed durable trip revision via `trip_revision`, `lease_revision`, `last_reported_revision`, and
`begin_probe(..., expected_revision=...)`. It calls only the surface above.
