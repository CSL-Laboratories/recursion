import errno
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from recursion_core.daemon import launcher as la


class EnvironmentCleanup(unittest.TestCase):
    def test_close_error_fences_unpublished_process(self):
        manager = Mock()
        manager.unit_identity.return_value = ("/group", 123)
        ctx = la.RunContext("r")
        system = MagicMock()
        system.open.side_effect = [11, 12, 13, 14]
        system.close.side_effect = [None, None, OSError(errno.EIO, "close")]
        with (patch.object(la, "require_launcher_platform"),
              patch.object(la, "os", system),
              patch.object(la, "private_dir", return_value=Path("run")),
              patch.object(la, "_unit_path_ok", return_value=True),
              patch.object(la, "_resolve_executable", return_value="engine"),
              patch.object(la, "UnitEngineProcess") as process,
              la.bound_run(ctx)):
            launch = la.ProductionLauncher("codex", Mock(), manager, ".")
            launch.child_environment = Mock()
            launch.child_environment.return_value.to_dict.return_value = {}
            launch._wait_env_read = Mock()
            with self.assertRaises(OSError) as caught:
                launch(["engine"], env={})
        self.assertEqual(caught.exception.errno, errno.EIO)
        self.assertEqual([c.args[0] for c in system.close.call_args_list], [11, 12, 14])
        self.assertIsNone(ctx.process)
        process.return_value.fence.assert_called_once_with("launch_failed")
        process.return_value.close.assert_called_once()
        system.unlink.assert_called_once()
