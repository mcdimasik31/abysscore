#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

spec=importlib.util.spec_from_file_location("install",Path(__file__).with_name("install-managed-awg-agent.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Operations:
    steps=("preflight","prepare","runtime_proof","install","start","wait_idle","enable","verify")
    def __init__(self,fail=None):
        self.fail=fail;self.unit_written=False;self.enable_attempted=False;self.report={"phase":"test"};self.events=[]
    def __getattr__(self,name):
        if name not in self.steps+("disable","stop","cleanup_probe"):raise AttributeError(name)
        def run():
            self.events.append(name);self.report["phase"]=name
            if name=="install":self.unit_written=True
            if name==self.fail:raise m.Failure("synthetic_failed")
        return run
    def finish(self,state,reason=None):return {"status":state,"reason":reason,**self.report}

class InstallTests(unittest.TestCase):
    def test_bundle_is_pinned_and_complete(self):
        files=m.bundle();self.assertEqual(set(files),set(m.HASHES))
        self.assertIn("managed-awg-agent.py",files);self.assertIn("test-awg-isolated-runtime.py",files)

    def test_success_checks_runtime_and_service_before_enable(self):
        ops=Operations();self.assertEqual(m.execute(ops)["status"],"installed")
        self.assertEqual(ops.events,list(ops.steps))
        self.assertTrue(ops.enable_attempted)

    def test_any_pre_enable_error_keeps_api_disabled(self):
        for fault in Operations.steps[:6]:
            ops=Operations(fault);self.assertEqual(m.execute(ops)["status"],"aborted")
            self.assertNotIn("enable",ops.events);self.assertNotIn("disable",ops.events)
            self.assertEqual("stop" in ops.events,Operations.steps.index(fault)>=3)
            self.assertIn("cleanup_probe",ops.events)

    def test_uncertain_enable_or_verify_error_disables_record_and_stops_service(self):
        for fault in ("enable","verify"):
            ops=Operations(fault);m.execute(ops)
            self.assertLess(ops.events.index("disable"),ops.events.index("stop"))
            self.assertIn("cleanup_probe",ops.events)

    def test_disable_error_cannot_skip_stopping_our_service(self):
        ops=Operations("verify");ops.disable=Mock(side_effect=RuntimeError())
        result=m.execute(ops);self.assertEqual(result["status"],"needs_review")
        self.assertIn("stop",ops.events);self.assertIn("disable",result["requiresReview"])

    def test_failure_messages_do_not_include_secret(self):
        ops=Operations();ops.preflight=Mock(side_effect=RuntimeError("token=secret-canary"))
        self.assertNotIn("secret",json.dumps(m.execute(ops)))

    def test_post_enable_health_must_be_newer_than_activation_commit(self):
        ops=m.Install.__new__(m.Install);ops.phase=Mock();ops.state={};events=[]
        ops.operator_job=Mock(side_effect=lambda mode:events.append(mode))
        ops.h=Mock();ops.h.status.side_effect=lambda value:events.append("state_saved")
        ops.worker=Mock();ops.worker.clock.side_effect=lambda:events.append("activation_clock") or 500
        ops.after=100;ops.enable()
        self.assertEqual(ops.after,500)
        self.assertEqual(events,["enable","state_saved","activation_clock"])

    def test_unit_is_root_only_code_with_private_runtime_and_no_token(self):
        with tempfile.TemporaryDirectory() as folder:
            unit=m.unit_text(Path(folder))
            for value in ("RuntimeDirectory=abysscore-awg-agent","RuntimeDirectoryMode=0700",
                    "ProtectSystem=strict","ProtectHome=read-only","NoNewPrivileges=true","--serve","Restart=always"):
                self.assertIn(value,unit)
            self.assertNotIn("token",unit.lower())
            with self.assertRaises(m.Failure):m.unit_text(Path("relative"))

if __name__=="__main__":unittest.main()
