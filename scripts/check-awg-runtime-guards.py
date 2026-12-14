import copy
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("probe",Path(__file__).with_name("test-awg-isolated-runtime.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class RuntimeGuards(unittest.TestCase):
    def setUp(self):
        self.image="sha256:"+"a"*64;self.name="abysscore-awg-probe-"+"b"*16;self.nonce="c"*32;self.cid="d"*64
        self.info={"Name":"/"+self.name,"Image":self.image,"Id":self.cid,
            "Config":{"Labels":{m.LABEL:self.nonce}},
            "HostConfig":{"NetworkMode":"none","PortBindings":None,"Privileged":False}}

    def test_isolated_launch_has_no_public_port_no_host_network_no_restart(self):
        args=m.probe_arguments(self.image,self.name,self.nonce,"/usr/bin/amneziawg-go",Path("/root/fixture"))
        self.assertEqual(args[args.index("--network")+1],"none")
        self.assertEqual(args[-2:],["-f","abyssprobe"])
        self.assertIn("NET_ADMIN",args)
        self.assertEqual(args[args.index("--pull")+1],"never")
        for forbidden in ("-p","--publish","--privileged","--restart","--volumes-from","/var/run/docker.sock"):
            self.assertNotIn(forbidden,args)

    def test_cleanup_requires_every_identity_guard(self):
        m.guard(self.info,self.name,self.nonce,self.image,self.cid)
        for section,key,bad in ((None,"Id","other"),(None,"Name","/amnezia-awg2"),(None,"Image","other"),
            ("HostConfig","NetworkMode","host"),("HostConfig","PortBindings",{"41113/udp":[{}]}),
            ("HostConfig","Privileged",True),("Config","Labels",{m.LABEL:"wrong"})):
            changed=copy.deepcopy(self.info)
            if section:changed[section][key]=bad
            else:changed[key]=bad
            with self.assertRaises(m.Failure):m.guard(changed,self.name,self.nonce,self.image,self.cid)

    def test_user_supplied_names_images_and_entrypoints_are_refused(self):
        for image,name,binary in (("bad",self.name,"/usr/bin/amneziawg-go"),
            (self.image,"amnezia-awg2","/usr/bin/amneziawg-go"),(self.image,self.name,"/bin/sh")):
            with self.assertRaises(m.Failure):m.probe_arguments(image,name,self.nonce,binary,Path("/root/fixture"))

    def test_generated_secrets_are_disposable_and_no_real_peer_is_added(self):
        one=m.test_config();two=m.test_config()
        self.assertNotEqual(one,two)
        self.assertNotIn(b"[Peer]",one)
        self.assertIn(b"HeaderProtectionKey = ",one)
        self.assertIn(b"S4 = 12",one)
        self.assertNotIn(b"Address =",one)  # setconf accepts protocol fields only

    def test_pool_selection_skips_live_and_docker_address_blocks(self):
        self.assertEqual(m.choose_pool(["10.77.0.0/24","10.8.1.0/24","172.29.172.0/24"]),"10.78.0.0/24")
        self.assertEqual(m.choose_pool(["10.0.0.0/8"]),"172.31.240.0/24")
        self.assertIsNone(m.choose_pool(["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]))

    def test_mutations_target_only_the_new_container(self):
        import inspect
        source=inspect.getsource(m)
        self.assertNotIn('"exec",LEGACY,"awg","set',source)
        self.assertNotIn('"stop",LEGACY',source)
        self.assertNotIn('"restart"',source)
        self.assertNotIn('"showconf"',source)
        self.assertNotIn('"dump"',source)
        self.assertIn('if info["Id"]==before["containerId"]',source)

if __name__=="__main__":unittest.main()
