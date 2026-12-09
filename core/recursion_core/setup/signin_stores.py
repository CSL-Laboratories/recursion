"""The engines' sign-in stores under a home, as two plain values with no import at all.

``daemon.engine_user`` re-exports ``SIGNIN_STORES`` and ``subscription_routes.policy`` re-exports
``ENGINE_STORE_ENTRIES``, each the same object by the same name, so every reader of either keeps its import.
They stand here so that ``setup.deny`` can read both without importing the daemon package or the subscription
routes, which a setup check never needs.
"""

# Where each engine keeps its own CLI login when no session D-Bus (Secret Service) is
# reachable. Recursion never opens, reads, copies, stores or ships these: the paths
# are recorded only where repository evidence names them, otherwise "unconfirmed".
SIGNIN_STORES = {
    'claude_code': {
        'store_path': 'unconfirmed',
        'store_evidence': 'none in the repository',
        'without_session_bus': 'unconfirmed',
    },
    'codex': {
        'store_path': '~/.codex/auth.json',
        'store_evidence': ('recursion #321 core/recursion_core/subscription_routes/policy.py '
                           'ENGINE_STORE_ENTRIES (cites CSL-712 H3: Hermes imports '
                           '~/.codex/auth.json)'),
        'without_session_bus': 'unconfirmed (whether Codex prefers a keyring when one is '
                               'reachable is not in repository evidence)',
    },
}

# Pi, Hermes and OpenCode state that can hold or point at a stored login. Pi's and Hermes's own auth files
# are not named in the records, so their whole state dirs refuse: ~/.pi/agent (Pi frontier records),
# ~/.hermes (Hermes frontier h2 records). OpenCode: ~/.local/share/opencode/auth.json (csl501 custody map)
# and its config dir ~/.config/opencode. Hermes imports ~/.codex/auth.json (CSL-712 H3).
ENGINE_STORE_ENTRIES = (".pi", ".hermes", ".local/share/opencode", ".config/opencode", ".codex/auth.json")
