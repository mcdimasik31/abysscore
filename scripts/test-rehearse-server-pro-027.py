#!/usr/bin/env python3
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock

spec=importlib.util.spec_from_file_location("drill",Path(__file__).with_name("rehearse-server-pro-027.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class DrillTests(unittest.TestCase):
    def archive(self,name,data=b"x",kind=None):
        output=io.BytesIO()
        with tarfile.open(fileobj=output,mode="w:gz") as tar:
            info=tarfile.TarInfo(name);info.size=len(data)
            if kind:info.type=kind
            tar.addfile(info,io.BytesIO(data) if not kind else None)
        return output.getvalue()

    def test_pinned_helper(self):
        self.assertTrue(m.load_preflight().git_blob(b"test"))

    def test_archive_only_writes_verified_files(self):
        blob=m.load_preflight().git_blob
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            m.extract_candidate(self.archive("repo/server-pro/src/a.js"),root,{"src/a.js":blob(b"x")},blob)
            self.assertEqual((root/"src/a.js").read_bytes(),b"x")
            with self.assertRaises(RuntimeError):m.extract_candidate(self.archive("repo/server-pro/src/a.js",b"bad"),root,{"src/a.js":blob(b"x")},blob)
            with self.assertRaises(RuntimeError):m.extract_candidate(self.archive("repo/server-pro/src/a.js",kind=tarfile.SYMTYPE),root,{"src/a.js":blob(b"x")},blob)
            with self.assertRaises(RuntimeError):m.extract_candidate(self.archive("repo/server-pro/../../escape"),root,{"src/a.js":blob(b"x")},blob)
            self.assertFalse((root/"escape").exists())

    def test_original_rows_and_repeat_are_verified(self):
        m.unchanged({"accounts":{"count":1,"digest":"a"}},{"accounts":{"count":1,"digest":"a"}})
        for actual in ({},{"accounts":{"count":0,"digest":"b"}}):
            with self.assertRaises(RuntimeError):m.unchanged({"accounts":{"count":1,"digest":"a"}},actual)

    def test_cleanup_rejects_live_ids_and_wrong_labels(self):
        o=m.Rehearsal.__new__(m.Rehearsal);o.identity="test";o.live_api="api-live";o.live_db="db-live";o.call=Mock(return_value=b"exists")
        o.inspect=Mock(return_value={"Id":"db-live","Config":{"Labels":{m.LABEL:"test"}}})
        with self.assertRaisesRegex(RuntimeError,"refusing_live"):o.remove_owned("clone","container")
        self.assertFalse(any(c.args[0][:2]==["docker","rm"] for c in o.call.call_args_list))
        o.inspect=Mock(return_value={"Id":"other","Config":{"Labels":{m.LABEL:"not-owned"}}})
        with self.assertRaisesRegex(RuntimeError,"ownership"):o.remove_owned("clone","container")

    def test_cleanup_still_attempts_volume_after_container_error(self):
        o=m.Rehearsal.__new__(m.Rehearsal);o.name="clone";o.volume="volume";o.created_container=True;o.created_volume=True;o.phase=Mock()
        o.remove_owned=Mock(side_effect=[RuntimeError(),None,None])
        with self.assertRaises(RuntimeError):o.cleanup()
        self.assertEqual(o.remove_owned.call_args_list[-1].args,("volume","volume"))

    def test_missing_resource_is_not_removed(self):
        o=m.Rehearsal.__new__(m.Rehearsal);o.call=Mock(return_value=b"");o.inspect=Mock()
        o.remove_owned("not-created","container");o.inspect.assert_not_called()

    def test_failure_always_cleans_up_and_never_claims_migration(self):
        o=m.Rehearsal.__new__(m.Rehearsal);o.state={};o.phase=Mock();o.cleanup=Mock()
        o.preflight=Mock(side_effect=RuntimeError("test"));o.backup=Mock()
        self.assertEqual(o.execute(),1);o.cleanup.assert_called_once();o.backup.assert_not_called()
        self.assertFalse(o.state["liveDatabaseMigrated"])

if __name__=="__main__":unittest.main()
