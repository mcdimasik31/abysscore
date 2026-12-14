#!/usr/bin/env python3
"""Guard tests and real POSIX process tests of the embedded watchdog; no live VPN writes."""
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock,patch

spec=importlib.util.spec_from_file_location("lease",Path(__file__).with_name("install-managed-awg-lease.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Operations:
    def __init__(self,fail=None):
        self.fail=fail;self.changed=False;self.events=[]
    def __getattr__(self,name):
        if name not in ("preflight","prepare","probe","cleanup_probe","install","verify","rollback"):raise AttributeError(name)
        def run():
            self.events.append(name)
            if name=="install":self.changed=True
            if self.fail==name:raise m.Failure("synthetic_failed")
        return run
    def finish(self,state,reason=None):return {"status":state,"reason":reason}

class GuardTests(unittest.TestCase):
    def test_pinned_installer(self):
        helper=m.helper();self.assertEqual(helper.NAME,"abysscore-awg-managed")
        self.assertNotEqual(helper.BOOT_SCRIPT,m.BOOT_SCRIPT)

    def test_proof_precedes_change(self):
        ops=Operations();self.assertEqual(m.execute(ops)["status"],"installed")
        self.assertEqual(ops.events,["preflight","prepare","probe","cleanup_probe","install","verify"])

    def test_failure_before_change_never_restarts_managed_engine(self):
        for fault in ("preflight","prepare","probe"):
            ops=Operations(fault);self.assertEqual(m.execute(ops)["status"],"failed_before_changes")
            self.assertNotIn("install",ops.events);self.assertNotIn("rollback",ops.events)

    def test_failure_after_change_restores_original_boot(self):
        for fault in ("install","verify"):
            ops=Operations(fault);self.assertEqual(m.execute(ops)["status"],"rolled_back")
            self.assertIn("rollback",ops.events)

    def test_cleanup_error_prevents_install(self):
        ops=Operations("cleanup_probe");self.assertEqual(m.execute(ops)["status"],"needs_review")
        self.assertNotIn("install",ops.events)

    def test_rollback_error_requires_review(self):
        ops=Operations("verify");ops.rollback=Mock(side_effect=RuntimeError())
        self.assertEqual(m.execute(ops)["status"],"needs_review")

    def test_errors_are_redacted(self):
        ops=Operations();ops.preflight=Mock(side_effect=RuntimeError("secret=do-not-output"))
        self.assertNotIn("secret",json.dumps(m.execute(ops)))

    def test_probe_guard_excludes_every_live_or_published_surface(self):
        name="abysscore-awg-lease-probe-"+"1"*16;nonce="2"*32;image="sha256:"+"3"*64
        info={"Name":"/"+name,"Id":"owned","Image":image,"Config":{"Labels":{m.LABEL:nonce}},
            "HostConfig":{"NetworkMode":"none","PortBindings":{},"Privileged":False}}
        m.probe_guard(info,name,nonce,image,"owned")
        for patch in ({"Name":"/amnezia-awg2"},{"Id":"other"},{"Image":"sha256:"+"4"*64},
                {"Config":{"Labels":{m.LABEL:"foreign"}}},
                {"HostConfig":{"NetworkMode":"bridge"}},
                {"HostConfig":{"NetworkMode":"none","PortBindings":{"41113/udp":[{}]}}},
                {"HostConfig":{"NetworkMode":"none","Privileged":True}}):
            with self.assertRaises(m.Failure):m.probe_guard({**info,**patch},name,nonce,image,"owned")

@unittest.skipUnless(os.name=="posix" and Path("/proc/uptime").is_file(),"Linux process tests")
class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        binpath=self.root/"bin";binpath.mkdir()
        fake_awg='''#!/bin/sh
if [ "$1" = setconf ]; then exit 0; fi
if [ "$3" = interfaces ] || [ "$2" = interfaces ]; then echo abyssawg0; exit 0; fi
if [ "$3" = peers ]; then
 if [ -f "$TEST_ROOT/block" ]; then exec sleep 30; fi
 cat "$TEST_ROOT/peers"; exit
fi
exit 1
'''
        for name,body in {"awg":fake_awg,"ip":"#!/bin/sh\nexit 0\n","iptables":"#!/bin/sh\nexit 0\n",
                "engine":'#!/bin/sh\necho $$ > "$TEST_ROOT/engine.pid"\nwhile :; do sleep 1; done\n'}.items():
            file=binpath/name;file.write_text(body);file.chmod(0o700)
        (self.root/"peers").write_text("")
        boot=m.BOOT_SCRIPT.replace("/run/abysscore-awg-",str(self.root)+"/abysscore-awg-")
        self.boot=self.root/"boot.sh";self.boot.write_text(boot)
        env={**os.environ,"PATH":str(binpath)+":"+os.environ["PATH"],"TEST_ROOT":str(self.root)}
        self.process=subprocess.Popen(["sh",str(self.boot),str(binpath/"engine")],env=env,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        end=time.monotonic()+8
        while not (self.root/"abysscore-awg-ready").is_file():
            if self.process.poll() is not None or time.monotonic()>end:self.fail("watchdog_fixture_not_ready")
            time.sleep(.05)
        self.engine_pid=int((self.root/"engine.pid").read_text())

    def tearDown(self):
        try:os.killpg(self.process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        self.process.wait(timeout=5);self.temp.cleanup()

    def lease(self,value):
        file=self.root/"next";file.write_text(str(value)+"\n")
        file.replace(self.root/"abysscore-awg-lease")

    def stopped(self):
        self.assertNotEqual(self.process.wait(timeout=10),0)
        self.assertFalse((self.root/"abysscore-awg-ready").exists())
        with self.assertRaises(ProcessLookupError):os.kill(self.engine_pid,0)

    def test_idle_without_peers_stays_up_then_short_lease_expires(self):
        time.sleep(1.1);self.assertIsNone(self.process.poll())
        self.lease(int(time.clock_gettime(time.CLOCK_BOOTTIME))+4)
        (self.root/"peers").write_text("synthetic-peer\n")
        time.sleep(1.1);self.assertIsNone(self.process.poll())
        self.stopped()

    def test_zero_lease_rejects_an_unpermitted_peer(self):
        (self.root/"peers").write_text("synthetic-peer\n");self.stopped()

    def test_malformed_lease_stops_engine(self):
        self.lease("0000000");self.stopped()

    def test_excessive_lease_stops_engine(self):
        self.lease(int(time.clock_gettime(time.CLOCK_BOOTTIME))+10000);self.stopped()

    def test_stalled_peer_cli_cannot_keep_engine_running(self):
        (self.root/"block").touch();self.stopped()

    def test_dead_watchdog_cannot_leave_engine_running(self):
        children=Path("/proc/"+str(self.process.pid)+"/task/"+str(self.process.pid)+"/children")
        watchdog=None;end=time.monotonic()+3
        while watchdog is None:
            for value in children.read_text().split():
                pid=int(value)
                try:cmd=Path("/proc/"+value+"/cmdline").read_bytes()
                except FileNotFoundError:continue
                if pid!=self.engine_pid and str(self.boot).encode() in cmd:
                    watchdog=pid;break
            if time.monotonic()>end:self.fail("watchdog_child_missing")
            time.sleep(.05)
        os.kill(watchdog,signal.SIGKILL);self.stopped()

if __name__=="__main__":unittest.main()
