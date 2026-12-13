import unittest,importlib.util
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("update_worker",Path(__file__).with_name("update-worker.py"))
worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)
HEAD="b"*40
BASE="a"*40
class UpdateTests(unittest.TestCase):
    def test_exact_push_only_and_latest_attempt(self):
        def run(name,i,**kw):
            return dict(name=name,id=i,head_sha=HEAD,head_branch="main",event="push",status="completed",conclusion="success",run_attempt=1)|kw
        raw={"workflow_runs":[run(worker.WORKFLOWS[0],1),run(worker.WORKFLOWS[0],2,conclusion="failure"),run(worker.WORKFLOWS[0],3,event="pull_request"),run(worker.WORKFLOWS[1],4,head_sha=BASE)]}
        checks=worker.workflows(raw,HEAD)
        self.assertEqual(checks[0]["state"],"failed")
        self.assertEqual(checks[1]["state"],"missing")
    def test_compare_does_not_assume_unknown_base(self):
        with patch.object(worker,"get") as get:
            self.assertEqual(worker.compare(None,HEAD)["relation"],"unknown")
            self.assertEqual(worker.compare(HEAD,HEAD)["relation"],"identical")
            get.assert_not_called()
    def test_snapshot_filters_release_and_commit_metadata(self):
        responses=[{"object":{"sha":HEAD}},{"workflow_runs":[]},{"status":"ahead","ahead_by":1,"commits":[{"sha":HEAD,"commit":{"message":"Title\nOther"}}]},{"draft":False,"prerelease":True,"tag_name":"rc"}]
        with patch.object(worker,"get",side_effect=responses):
            result=worker.snapshot(BASE)
        self.assertEqual(result["comparison"]["commits"],[{"sha":HEAD,"title":"Title"}])
        self.assertIsNone(result["latestRelease"])
if __name__=="__main__":unittest.main()
