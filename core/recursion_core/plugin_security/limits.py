"""The sizes of a plugin package the daemon accepts.

They live in this package so that the plugin host channel (``host_channel.py``) can derive the size of
its largest ``load`` frame from them without importing the daemon: ``daemon/plugins.py`` imports these
names from here and keeps them reachable under its own names. The values are the daemon's, unchanged.
Each has this ONE definition: ``manifest.py`` (``parse_manifest``) and ``host_channel.py`` import
``MAX_MANIFEST_BYTES`` from here too, so the bound the daemon reads, the bound the parser holds and the
bound both ends of the channel hold are one value.
"""

from __future__ import annotations

from recursion_core.approvals.record import APPROVAL_DEADLINE_SECONDS as APPROVAL_DEADLINE_SECONDS

ARTIFACT = "plugin.py"                  # the one package file the daemon reads beside the manifest
MAX_MANIFEST_BYTES, MAX_ARTIFACT_BYTES = 64 * 1024, 8 * 1024 * 1024
MAX_PQSIG_BYTES = 16 * 1024             # D37A PQ-1 reservation ceiling for detached manifest.pqsig
