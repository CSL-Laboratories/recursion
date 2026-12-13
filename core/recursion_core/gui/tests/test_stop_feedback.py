import io
import unittest
from unittest.mock import Mock

from recursion_core.gui.client import ControlClient
from recursion_core.gui.surface import Application


class StopFeedbackTests(unittest.TestCase):
    def test_stop_delivery_feedback(self):
        transport = Mock(return_value=(409, b'{"error":"already ended"}'))
        app = Application(ControlClient(transport), lambda env: True, frozenset(), frozenset())

        def submit(run):
            data = b"confirm=explicit&run_id=" + run
            return app._stop({"CONTENT_LENGTH": str(len(data)), "wsgi.input": io.BytesIO(data),
                              "CONTENT_TYPE": "application/x-www-form-urlencoded"})[1]

        local = submit(b"two+words")
        transport.assert_not_called()
        refusal = submit(b"r")
        transport.return_value = (504, b'{"error":"timeout"}')
        unknown = submit(b"r")
        self.assertIn("Stop refused", refusal)
        self.assertIn("already ended", refusal)
        self.assertIn("Stop not sent", local)
        self.assertIn("unknown", unknown)
