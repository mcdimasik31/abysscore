import json, tempfile, unittest
from pathlib import Path
from analytics import history, aggregate, backup_summary

def sample(t,cpu=20):
    return {"sampledAt":t,"cpuPercent":cpu,"memory":{"totalBytes":100,"availableBytes":70},"disk":{"totalBytes":100,"usedBytes":40},"network":{"rxBytesPerSecond":120,"txBytesPerSecond":80}}

class AnalyticsTests(unittest.TestCase):
    def test_history_dedup_and_gaps(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); out=base/"out"; out.mkdir(); private=base/"private"
            now=1800000000
            history(sample(now),out,private)
            history(sample(now+30,99),out,private)
            history(sample(now+600,40),out,private)
            raw=json.loads((out/"history.json").read_text())
            points=raw["ranges"]["24h"]
            self.assertEqual([p["t"] for p in points],[now,now+600])
            self.assertEqual([p["cpu"] for p in points],[20,40])
            self.assertEqual((private/"samples.json").stat().st_mode & 0o777,0o600)
            self.assertEqual((out/"history.json").stat().st_mode & 0o777,0o644)
    def test_aggregate_missing_values(self):
        rows=[{"t":300,"cpu":20,"ram":40,"disk":50,"rx":None,"tx":5},{"t":600,"cpu":40,"ram":60,"disk":50,"rx":None,"tx":15}]
        point=aggregate(rows,900,900,900)[0]
        self.assertEqual(point["cpu"],30)
        self.assertIsNone(point["rx"])
        self.assertEqual(point["tx"],10)
    def test_backup_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); snap=root/"abysscore-20261212T100000Z-test"; snap.mkdir()
            (snap/"database.dump").write_bytes(b"abc"); (snap/"SHA256SUMS").write_text("not checked here")
            (root/"abysscore-20261212T100001Z-link").symlink_to(snap)
            out=backup_summary(root)
            self.assertEqual(out["count"],1)
            self.assertEqual(out["totalBytes"],3)
            self.assertEqual(set(out["recent"][0]),{"createdAt","bytes"})
if __name__=="__main__": unittest.main()
