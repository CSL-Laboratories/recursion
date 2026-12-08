"""Entry point for the plugin host child process.

When main() has returned, the channel has ended (a bye or the end of input) and the host's status is taken: this
entry point then ends the process with status 0 at once, whatever threads the plugin left running, so a thread of
the plugin's own does not keep the host alive after its channel. The end is the system's own exit call: it runs no
exit hook the plugin registered (atexit) and flushes no buffer the plugin's own code left open. A SystemExit or any
other exception that main() raises ends the process as Python ends it, after its threads. The end is made here,
not in main(), which a caller in its own process may still use.
"""

import os

from . import main

if __name__ == "__main__":
    main()
    os._exit(0)
