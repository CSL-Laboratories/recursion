"""RT4-C tests for strict ASCII-digit Content-Length validation in gui.surface."""

from __future__ import annotations

import unittest

from recursion_core.gui.tests.test_surface import GuiHarness


class ContentLengthTests(GuiHarness):
    def test_non_ascii_or_non_digit_content_length_is_400_and_never_forwarded(self) -> None:
        body = b"run_id=run-42&confirm=explicit"
        self.assertEqual(len(body), 30)
        for bad in ("3_0", "+30", " 30", "\u0663\u0660", 30):
            with self.subTest(content_length=bad):
                before = len(self.api.calls)
                status, _headers, _html = self.request(
                    "POST", "/stop", raw=body, headers={"CONTENT_LENGTH": bad},
                )
                self.assertEqual(status, "400 Bad Request")
                self.assertEqual(len(self.api.calls), before)

        status, _headers, _html = self.request(
            "POST", "/stop", raw=body, headers={"CONTENT_LENGTH": "30"},
        )
        self.assertEqual(status, "200 OK")
        self.assertEqual(self.api.calls[-1], ("POST", "/v1/runs/stop", {"run_id": "run-42"}))


if __name__ == "__main__":
    unittest.main()
