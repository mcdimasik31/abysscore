#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock,patch

spec=importlib.util.spec_from_file_location("check",Path(__file__).with_name("check-managed-awg-agent.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def profile():
    return {"version":"3.1","parameters":{"Jc":4,"Jmin":10,"Jmax":50,"S1":12,"S2":12,"S3":12,"S4":12,"H1":1,"H2":2,"H3":3,"H4":4,
        "HeaderProtectionKey":"A"*43+"=","RekeyAfterTime":"100-120","RekeyTimeout":"3-7","RejectAfterTime":"150-180",
        "KeepaliveTimeout":"5-15","MaxHandshakeAttempts":"15-20","RandomTrailers":"on","DisableCookies":"on"}}

class Operations:
    def __init__(self,fail=None):
        self.fail=fail;self.report={"phase":"test"};self.events=[]
    def __getattr__(self,name):
        if name not in ("preflight","attest_engine","check_database","heartbeat","plan","ack","verify_unchanged"):raise AttributeError(name)
        def run(*args):
            self.events.append((name,args))
            if name==self.fail:raise m.Failure("synthetic_failed")
        return run
    def finish(self,state,reason=None):return {"status":state,"reason":reason,**self.report}

class AgentCheckTests(unittest.TestCase):
    def config(self):
        return "[Interface]\nPrivateKey = PRIVATE-CANARY\nListenPort = 41113\n"+"".join(k+" = "+str(v)+"\n" for k,v in profile()["parameters"].items())

    def test_registration_helper_is_pinned(self):
        self.assertIn("disabled",m.helper().__doc__)

    def test_canonical_hash_does_not_depend_on_file_order(self):
        p=profile();q={"parameters":dict(reversed(list(p["parameters"].items()))),"version":"3.1"}
        self.assertEqual(m.profile_hash(p),m.profile_hash(q))
        p["parameters"]["Extra"]="secret"
        with self.assertRaises(m.Failure):m.profile_hash(p)

    def test_engine_values_match_without_retaining_private_key(self):
        config=self.config();self.assertEqual(m.engine_mismatches(profile(),config),[])
        self.assertEqual(m.engine_mismatches(profile(),config.replace("RandomTrailers = on","RandomTrailers = true")),[])
        self.assertEqual(m.engine_mismatches(profile(),config.replace("H4 = 4","H4 = 0x4")),[])
        result=m.engine_mismatches(profile(),config.replace("S3 = 12","S3 = 13"))
        self.assertEqual(result,["S3"]);self.assertNotIn("PRIVATE-CANARY",json.dumps(result))

    def test_profile_secrets_missing_duplicate_or_peer_fail_closed(self):
        for config in (self.config().replace("HeaderProtectionKey = "+"A"*43+"=","HeaderProtectionKey = OTHER-SECRET"),
                self.config()+"[Peer]\nPublicKey = PEER-SECRET\n",
                self.config()+"Jc = 4\n",self.config().replace("[Interface]","[Unknown]"),
                self.config().replace("ListenPort = 41113","ListenPort = 41112"),"x"*16385):
            result=m.engine_mismatches(profile(),config);self.assertTrue(result)
            for secret in ("OTHER-SECRET","PEER-SECRET","PRIVATE-CANARY"):self.assertNotIn(secret,json.dumps(result))

    def test_plan_must_be_empty_bound_and_short_lived(self):
        good={"mode":"amneziawg31_provision_v1","profileHash":"a"*64,"leaseSeconds":120,"pool":"10.77.0","peers":[]}
        self.assertTrue(m.validate_plan(good,"a"*64))
        for patch in ({"mode":"wireguard_provision_v1"},{"profileHash":"b"*64},{"leaseSeconds":121},
                {"leaseSeconds":True},{"leaseSeconds":0},{"pool":"10.8.1"},{"peers":[{"desired":"present"}]},{"extra":"secret"}):
            self.assertFalse(m.validate_plan({**good,**patch},"a"*64))

    def test_failure_does_not_continue_to_plan_or_ack(self):
        for fault in ("preflight","attest_engine","check_database","heartbeat","plan"):
            ops=Operations(fault);self.assertEqual(m.execute(ops)["status"],"failed")
            self.assertNotIn(("ack",()),ops.events)
        ops=Operations();self.assertEqual(m.execute(ops)["status"],"passed")
        self.assertEqual(ops.events,[("preflight",()),("attest_engine",()),("check_database",(False,)),
            ("heartbeat",()),("plan",()),("ack",()),("check_database",(True,)),("verify_unchanged",())])

    def test_exception_text_is_redacted(self):
        ops=Operations();ops.preflight=Mock(side_effect=RuntimeError("secret=do-not-output"))
        self.assertNotIn("secret",json.dumps(m.execute(ops)))

    def test_http_is_fixed_localhost_without_proxy_or_redirects(self):
        response=Mock();response.status=200;response.read.return_value=b'{"accepted":0}'
        response.__enter__=Mock(return_value=response);response.__exit__=Mock(return_value=False)
        opener=Mock();opener.open.return_value=response
        with patch.object(m.urllib.request,"build_opener",return_value=opener),patch.object(m.urllib.request,"ProxyHandler") as proxy:
            self.assertEqual(m.post("ack",{"results":[]},"a"*43),{"accepted":0});proxy.assert_called_once_with({})
            request=opener.open.call_args.args[0]
            self.assertEqual(request.full_url,"http://127.0.0.1:18080/v1/agent/ack")
            self.assertEqual(request.get_header("Authorization"),"Node "+"a"*43)
        with self.assertRaises(m.Failure):m.NoRedirect().redirect_request(None,None,None,None,None,None)
        for route in ("http://external/","../admin","heartbeat?x=1"):
            with self.assertRaises(m.Failure):m.post(route,{},"a"*43)

    def test_http_response_size_status_and_error_body_are_not_trusted(self):
        for status,data in ((401,b"secret"),(200,b"x"*32769),(200,b"not-json"),(200,b"[]")):
            response=Mock();response.status=status;response.read.return_value=data
            response.__enter__=Mock(return_value=response);response.__exit__=Mock(return_value=False)
            with patch.object(m.urllib.request,"build_opener",return_value=Mock(open=Mock(return_value=response))):
                with self.assertRaises(m.Failure) as raised:m.post("plan",{},"a"*43)
                self.assertNotIn("secret",str(raised.exception))

    def test_readonly_database_job_compiles(self):
        result=subprocess.run(["node","--check","--input-type=module"],input=m.DATABASE_CHECK,text=True,capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn("REPEATABLE READ READ ONLY",m.DATABASE_CHECK)
        self.assertNotIn("UPDATE ",m.DATABASE_CHECK)

if __name__=="__main__":unittest.main()
