"""P2-F4: the Antigravity pin applies the package pin's ownership rule (R3 finding 11) to the binary and the
launcher. Red on master 186361bb (a group-writable binary passes); green after PR-RT4."""

from __future__ import annotations

import os
import unittest

from recursion_core.subscription_routes import SubscriptionRouteRefused, check_antigravity_route, measure_antigravity_pin
from recursion_core.subscription_routes.tests.test_subscription_routes import _Base
from recursion_core.subscription_routes.wrapper_pin import WrapperPinRefused


@unittest.skipIf(os.name == "nt", "POSIX owner and mode checks")
class AntigravityPinOwnedTests(_Base):
    def bare(self) -> dict:
        return {"PATH": "/usr/bin:/bin", "HOME": str(self.home)}

    def route(self, binary, launcher, pin):
        return check_antigravity_route(
            self.bare(), version="1.2.3", binary_path=str(binary), launcher_path=str(launcher), pin=pin,
            route_home=str(self.home), parent_env=self.parent(), operator_home=str(self.operator))

    def test_a_binary_or_folder_another_user_can_write_is_refused(self) -> None:
        folder = self.root / "agy-owned"
        folder.mkdir(mode=0o700)
        binary, launcher = folder / "agy", folder / "agy-launch"
        binary.write_text("agy-binary\n", encoding="ascii")
        launcher.write_text("agy-launch\n", encoding="ascii")
        binary.chmod(0o700)
        launcher.chmod(0o700)
        pin = measure_antigravity_pin("1.2.3", str(binary), str(launcher))
        self.route(binary, launcher, pin)  # the clean fixture passes
        for path, detail in ((binary, "binary: value_file_unsafe"), (launcher, "launcher: value_file_unsafe"),
                             (folder, "binary: value_chain_unsafe")):
            with self.subTest(path=path.name):
                path.chmod(0o777)
                try:
                    with self.assertRaises((SubscriptionRouteRefused, WrapperPinRefused)) as caught:
                        self.route(binary, launcher, pin)
                    refused = caught.exception
                    self.assertEqual((getattr(refused, "cause", None) or getattr(refused, "code", None),
                                      refused.detail), ("wrapper_path_unsafe", detail))
                finally:
                    path.chmod(0o700)


if __name__ == "__main__":
    unittest.main()
