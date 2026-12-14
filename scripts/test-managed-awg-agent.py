#!/usr/bin/env python3
import base64
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

spec=importlib.util.spec_from_file_location("worker",Path(__file__).with_name("managed-awg-agent.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def key(n):return base64.b64encode(bytes([n])*32).decode()
def peer(n,desired="present"):return {"id":"00000000-0000-4000-8000-"+str(n).zfill(12),"publicKey":key(n),"address":"10.77.0."+str(n+1)+"/32","desired":desired}
def plan(peers=None):return {"mode":"amneziawg31_provision_v1","profileHash":"a"*64,"pool":"10.77.0","leaseSeconds":120,"peers":peers or []}

class Host:
    def __init__(self,peers=None,lease=0):
        self.identity={"interfaceName":"abyssawg0","publicKey":key(99),"profileHash":"a"*64};self.capacity=100
        self.peers=peers or {};self.lease=lease;self.generation="generation";self.events=[];self.token="do-not-output"
    def snapshot(self):return {"generation":self.generation,"peers":dict(self.peers),"lease":self.lease}
    def set_lease(self,value,generation):
        assert generation==self.generation;self.lease=value;self.events.append(("lease",value))
    def prepare_policy(self,generation):
        self.events.append(("policy",generation))
    def apply(self,desired,observed,generation):
        assert generation==self.generation;self.events.append(("apply",dict(desired)));self.peers=dict(desired)

class CycleTests(unittest.TestCase):
    def api(self,value,ack=None):
        def run(route,body):
            if route=="heartbeat":return {"health":"online","reserved":0,"mode":"observe_only"}
            if route=="plan":return value
            return {"accepted":len(body["results"])} if ack is None else ack
        return run

    def test_pinned_engine_checker(self):self.assertIn("Never changes peers",m.helper().__doc__)

    def test_new_peer_is_armed_before_change_and_extended_only_after_ack(self):
        host=Host();result=m.cycle(host,self.api(plan([peer(1)])),now=lambda:100)
        self.assertEqual(host.events,[("policy","generation"),("lease",115),("apply",{key(1):"10.77.0.2/32"}),("lease",220)])
        self.assertEqual(result["presentPeers"],1)

    def test_revocation_removes_peer_and_zeroes_lease(self):
        host=Host({key(1):"10.77.0.2/32"},200)
        m.cycle(host,self.api(plan([peer(1,"absent")])),now=lambda:100)
        self.assertEqual(host.peers,{});self.assertEqual(host.lease,0)

    def test_idle_plan_keeps_zero_lease(self):
        host=Host();m.cycle(host,self.api(plan()),now=lambda:100)
        self.assertEqual(host.lease,0);self.assertEqual(host.peers,{})

    def test_unknown_peer_and_wrong_address_cannot_be_adopted(self):
        for peers in ({key(2):"10.77.0.3/32"},{key(1):"10.77.0.3/32"}):
            host=Host(peers,200)
            with self.assertRaises(m.Failure):m.cycle(host,self.api(plan([peer(1)])),now=lambda:100)
            self.assertEqual(host.events,[])

    def test_no_permission_lease_never_adopts_existing_peer(self):
        host=Host({key(1):"10.77.0.2/32"})
        with self.assertRaises(m.Failure):m.cycle(host,self.api(plan([peer(1)])),now=lambda:100)
        self.assertEqual(host.events,[])

    def test_no_lease_extension_for_rejected_or_noninteger_ack(self):
        for response in ({"accepted":0},{"accepted":True},{"accepted":1,"extra":True}):
            host=Host()
            with self.assertRaises(m.Failure):m.cycle(host,self.api(plan([peer(1)]),response),now=lambda:100)
            self.assertEqual([x for x in host.events if x[0]=="lease"],[("lease",115)])

    def test_generation_change_and_late_ack_do_not_extend(self):
        for mode in ("generation","late"):
            host=Host();time_value=[100];base=self.api(plan([peer(1)]))
            def api(route,body):
                if route=="ack":
                    if mode=="generation":host.generation="other"
                    else:time_value[0]=116
                return base(route,body)
            with self.assertRaises(m.Failure):m.cycle(host,api,now=lambda:time_value[0])
            self.assertEqual([x for x in host.events if x[0]=="lease"],[("lease",115)])

    def test_network_delay_cannot_create_a_new_full_lease(self):
        host=Host();current=[100];base=self.api(plan([peer(1)]))
        def api(route,body):
            result=base(route,body)
            if route=="plan":current[0]=300
            return result
        with self.assertRaises(m.Failure):m.cycle(host,api,now=lambda:current[0])
        self.assertEqual(host.events,[])

    def test_pending_deadline_cannot_extend_previous_lease(self):
        host=Host(lease=105)
        m.cycle(host,self.api(plan()),now=lambda:100)
        self.assertEqual(host.events[1],("lease",105))

    def test_plan_rejects_unscoped_addresses_duplicates_and_wrong_dialect(self):
        good=plan([peer(1)])
        for patch in ({"mode":"wireguard_provision_v1"},{"profileHash":"b"*64},{"leaseSeconds":True},{"leaseSeconds":121},
            {"pool":"10.8.1"},{"peers":[peer(1),peer(1)]},
            {"peers":[{**peer(1),"address":"10.77.0.1/32"}]},
            {"peers":[{**peer(1),"address":"10.77.0.102/32"}]},
            {"peers":[{**peer(1),"address":"0.0.0.0/0"}]},
            {"peers":[{**peer(1),"publicKey":"not-a-key"}]}):
            with self.assertRaises(m.Failure):m.validate_plan({**good,**patch},"a"*64,100)

    def test_live_inventory_rejects_foreign_networks_and_ambiguous_routes(self):
        self.assertEqual(m.parse_peers(key(1)+"\\t10.77.0.2/32".replace("\\t","\t")),{key(1):"10.77.0.2/32"})
        for value in (key(1)+" 10.8.1.2/32",key(1)+" (none)",key(1)+" 10.77.0.2/32,10.77.0.3/32",
            key(1)+" 10.77.0.2/32\n"+key(2)+" 10.77.0.2/32"):
            with self.assertRaises(m.Failure):m.parse_peers(value)

    def test_cli_batch_only_changes_given_dedicated_interface(self):
        host=m.Host.__new__(m.Host);host.h=Mock(IFACE="abyssawg0");host.inside=Mock()
        host.apply({key(2):"10.77.0.3/32"},{key(1):"10.77.0.2/32"},"generation")
        self.assertEqual(host.inside.call_args.args[0],["awg","set","abyssawg0","peer",key(1),"remove",
            "peer",key(2),"allowed-ips","10.77.0.3/32"])

    def test_client_isolation_is_installed_only_in_owned_namespace(self):
        host=m.Host.__new__(m.Host);host.inside=Mock()
        host.prepare_policy("generation")
        self.assertEqual(host.inside.call_args.args,(["sh","-c",m.NETWORK_POLICY],"generation"))
        for network in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8"):
            self.assertIn(network,m.NETWORK_POLICY)
        self.assertIn("INPUT -i abyssawg0 -j DROP",m.NETWORK_POLICY)
        self.assertIn("! -o eth0 -j DROP",m.NETWORK_POLICY)

    def test_failed_cycle_and_interrupted_sleep_always_expire_engine_lease(self):
        host=Mock();host.credential={"serverId":"fixture"};host.h.write=Mock()
        with patch.object(m.signal,"signal"),patch.object(m,"cycle",side_effect=RuntimeError("secret=do-not-output")),patch.object(m.time,"sleep",side_effect=m.Failure("stop")):
            with self.assertRaises(m.Failure):m.serve(host,None)
        self.assertGreaterEqual(host.emergency.call_count,2)
        report=json.loads(host.h.write.call_args.args[1])
        self.assertEqual(report["state"],"failed");self.assertNotIn("secret",json.dumps(report))

if __name__=="__main__":unittest.main()
