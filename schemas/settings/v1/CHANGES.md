# What each version of settings.v1 added

The format only grows: a version adds settings, keys and annotations, and never renames, removes or gives
another meaning to one.

## 1.0-draft.2

- Each leaf carries the annotation `x-tier`: who may change that setting, one of `model_sets` (the model may
  set it), `model_tunes` (the model tunes it as it works) and `person_only` (only the person). It is an
  annotation, not a constraint: the shape of the file is unchanged, and no file that was read before is read
  differently. The six settings of `1.0-draft.1` are `person_only`.
- The README's table gains the column "Who may change it".

## 1.0-draft.1

- The version this one grows from, as it stood before the tiers: `plugin_host.gil_check`, the table `[daemon]` with `daemon.stop_reserved_connections`, `daemon.stop_reserved_local`, `daemon.stop_reserved_per_peer` and `daemon.stop_reserved_silent_ms`, and the table `[accept_risk]` with `accept_risk.longest_hours`.
