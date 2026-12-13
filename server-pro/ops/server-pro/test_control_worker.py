import importlib.util, unittest, tempfile
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("control_worker",Path(__file__).with_name("backup-worker.py"))
worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)
ID="a0000000-0000-4000-8000-000000000001"
class ControlWorkerTests(unittest.TestCase):
    def test_exact_allowlist(self):
        self.assertEqual(set(worker.COMMANDS),{"create_backup","refresh_metrics","restart_metrics_timer","verify_backup"})
        self.assertEqual(worker.COMMANDS["restart_metrics_timer"],(600,["/usr/bin/systemctl","restart","abysscore-metrics.timer"]))
        for raw in (ID+"|restart",ID+"|refresh_metrics|docker.service","bad|refresh_metrics"):
            with self.assertRaises(ValueError):worker.parse_claim(raw)
    def test_execute_and_cooldown(self):
        with tempfile.TemporaryDirectory() as d,patch.object(worker,"PRIVATE",Path(d)),patch.object(worker,"claim",return_value=ID+"|refresh_metrics"),patch.object(worker,"finish") as finish,patch.object(worker.subprocess,"run") as run,patch.object(worker.time,"time",return_value=1800000000):
            worker.execute()
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0],["/usr/bin/systemctl","start","abysscore-metrics.service"])
            finish.assert_called_with(ID,"succeeded")
            worker.execute()
            run.assert_called_once()
            finish.assert_called_with(ID,"failed")
    def test_no_retry_after_command_error(self):
        with tempfile.TemporaryDirectory() as d,patch.object(worker,"PRIVATE",Path(d)),patch.object(worker,"claim",return_value=ID+"|verify_backup"),patch.object(worker,"finish") as finish,patch.object(worker.subprocess,"run",side_effect=worker.subprocess.CalledProcessError(1,["fixed"])),patch.object(worker.time,"time",return_value=1800000000):
            with self.assertRaises(worker.subprocess.CalledProcessError):worker.execute()
            finish.assert_called_once_with(ID,"failed")
if __name__=="__main__":unittest.main()
