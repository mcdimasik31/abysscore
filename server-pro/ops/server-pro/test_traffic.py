import unittest, importlib.util
from pathlib import Path
spec=importlib.util.spec_from_file_location("traffic_worker",Path(__file__).with_name("traffic-worker.py"))
worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)
class TrafficTests(unittest.TestCase):
    def test_exact_counters(self):
        key="A"*43+"="
        self.assertEqual(worker.parse_transfer(key+" 18446744073709551615 0")[0]["rx"],2**64-1)
        for text in (key+" -1 0",key+" 18446744073709551616 0",key+" 1 2\n"+key+" 1 2","bad 1 2"):
            with self.assertRaises(ValueError):worker.parse_transfer(text)
    def test_empty(self):
        self.assertEqual(worker.parse_transfer(""),[])
if __name__=="__main__":unittest.main()
