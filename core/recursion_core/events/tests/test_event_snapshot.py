import threading
import unittest
from unittest.mock import patch

from recursion_core.events import db


class EventSnapshot(unittest.TestCase):
    def test_reused_envelope_keeps_its_turn(self):
        event = dict(session_id="ses-a", run_id=None, turn_id="turn-a",
                     type="turn.started", source="core", trust="trusted", payload={})
        wire = db._wire

        def encode(snapshot):
            writer = threading.Thread(target=event.update, kwargs={"turn_id": None})
            writer.start()
            writer.join(5)
            self.assertFalse(writer.is_alive())
            return wire(snapshot)

        with patch.object(db, "_wire", encode):
            self.assertEqual(db._envelope(event)["turn_id"], "turn-a")
