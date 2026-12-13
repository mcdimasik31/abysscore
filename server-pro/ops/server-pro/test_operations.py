import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from operations import events, peer_rows, checks, unit_status, UNITS

class OperationsTests(unittest.TestCase):
    def test_events_record_transitions_only(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            self.assertEqual(events(1000,{"api_http":"ok"},root),[])
            e=events(1030,{"api_http":"failed"},root)
            self.assertEqual(e,[{"at":1030,"check":"api_http","state":"failed"}])
            self.assertEqual(events(1060,{"api_http":"failed"},root),e)
            self.assertEqual(events(1090,{"api_http":"ok"},root)[0]["state"],"ok")
            self.assertEqual((root/"health-events.json").stat().st_mode & 0o777,0o600)
    def test_peer_rows_no_keys_and_bounded(self):
        hand={str(i):i for i in range(60)}
        rows=peer_rows("WireGuard",hand,{k:(1,2) for k in hand},100)
        self.assertEqual(len(rows),50)
        self.assertEqual(set(rows[0]),{"id","lastHandshakeAt","rxBytes","txBytes"})
        self.assertNotEqual(peer_rows("WireGuard",{"key":1},{"key":(1,2)},100)[0]["id"],peer_rows("AmneziaWG",{"key":1},{"key":(1,2)},100)[0]["id"])
        with self.assertRaises(ValueError): peer_rows("WireGuard",{"key":1},{},100)
    def test_unit_missing_does_not_hide_healthy(self):
        from subprocess import CompletedProcess
        out="Id=abysscore-metrics.timer\nLoadState=loaded\nActiveState=active\n\nId=abysscore-restore.timer\nLoadState=not-found\nActiveState=inactive\n"
        with patch("operations.subprocess.run",return_value=CompletedProcess([],1,out,"")):
            result=unit_status()
        self.assertEqual(result["abysscore-metrics.timer"],"ok")
        self.assertEqual(result["abysscore-restore.timer"],"unknown")
    def test_running_oneshot_is_not_an_incident(self):
        from subprocess import CompletedProcess
        out="Id=abysscore-backup.service\nLoadState=loaded\nActiveState=activating\nResult=success\n\nId=abysscore-ssl.service\nLoadState=loaded\nActiveState=failed\nResult=exit-code\n"
        with patch("operations.subprocess.run",return_value=CompletedProcess([],0,out,"")):
            result=unit_status()
        self.assertEqual(result["abysscore-backup.service"],"ok")
        self.assertEqual(result["abysscore-ssl.service"],"failed")
    def test_checks_distinguish_unknown_from_healthy(self):
        d={"sampledAt":1000,"containers":[],"vpn":[],"cpuPercent":None,"memory":{"availableBytes":50,"totalBytes":100},"disk":{"usedBytes":90,"totalBytes":100}}
        r=checks(d,{},"failed")
        self.assertEqual(r["api_http"],"failed")
        self.assertEqual(r["amnezia-awg2"],"unknown")
        self.assertEqual(r["disk"],"warning")
        self.assertEqual(r["ssl_file"],"unknown")
if __name__=="__main__": unittest.main()
