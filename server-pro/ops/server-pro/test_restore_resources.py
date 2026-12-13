import unittest,importlib.util
from pathlib import Path
spec=importlib.util.spec_from_file_location("verify_backup",Path(__file__).with_name("verify-latest-backup.py"))
worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)
class RestoreResourcesTests(unittest.TestCase):
    def test_resource_guard(self):
        gib=1024**3
        self.assertTrue(worker.resources_ok(3*gib,100*1024**2,gib))
        self.assertFalse(worker.resources_ok(gib,100*1024**2,gib))
        self.assertFalse(worker.resources_ok(3*gib,gib,gib))
        self.assertFalse(worker.resources_ok(3*gib,100*1024**2,512*1024**2))
if __name__=="__main__":unittest.main()
