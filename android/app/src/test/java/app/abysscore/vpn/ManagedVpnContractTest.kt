package app.abysscore.vpn

import org.amnezia.awg.crypto.KeyPair
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ManagedVpnContractTest {
    private val server="00000000-0000-4000-8000-000000000001"
    private val request="00000000-0000-4000-8000-000000000002"
    private fun local()=ManagedKey(server,KeyPair().privateKey.toBase64(),request)
    private fun connection(key:ManagedKey):JSONObject {
        val p=JSONObject().put("Jc",4).put("Jmin",10).put("Jmax",50)
        for(n in 1..4){p.put("S$n",12);p.put("H$n",n)}
        p.put("HeaderProtectionKey",KeyPair().privateKey.toBase64()).put("RekeyAfterTime","100-120")
            .put("RekeyTimeout","3-7").put("RejectAfterTime","150-180").put("KeepaliveTimeout","5-15")
            .put("MaxHandshakeAttempts","15-20").put("RandomTrailers","on").put("DisableCookies","on")
        return JSONObject().put("requestId",request).put("serverId",server).put("clientPublicKey",key.publicKey)
            .put("serverPublicKey",KeyPair().publicKey.toBase64()).put("protocol","AmneziaWG")
            .put("address","10.77.0.2/32").put("dns","1.0.0.1").put("endpoint","192.0.2.1:41113")
            .put("awgProfile",JSONObject().put("version","3.1").put("parameters",p))
    }
    @Test fun completeApiProfileProducesNativeAwgConfigForThePersistedKey() {
        val key=local();val json=connection(key);val text=ManagedVpnContract.config(json,key)
        val parsed=VpnProfileStore.parse(text)
        assertEquals(key.publicKey,parsed.getInterface().keyPair.publicKey.toBase64())
        assertEquals(json.getString("serverPublicKey"),parsed.peers.single().publicKey.toBase64())
        assertTrue(text.contains("AllowedIPs = 0.0.0.0/0, ::/0"))
        assertTrue(text.contains("HeaderProtectionKey = "))
        assertFalse(text.contains("PresharedKey"))
    }
    @Test fun anotherRequestServerOrClientKeyNeverUsesThePrivateKey() {
        val key=local()
        for((field,value) in listOf("requestId" to server,"serverId" to request,"clientPublicKey" to KeyPair().publicKey.toBase64(),
            "protocol" to "WireGuard","endpoint" to "192.0.2.1:41113\nPrivateKey = secret","address" to "0.0.0.0/0",
            "dns" to "127.0.0.1","serverPublicKey" to "invalid-private-canary")) {
            try {ManagedVpnContract.config(connection(key).put(field,value),key);fail("Unexpected profile accepted: $field")}
            catch(e:ManagedVpnException){assertFalse(e.toString().contains(key.privateKey));assertFalse(e.toString().contains("invalid-private-canary"))}
        }
    }
    @Test fun unsupportedFieldsInvalidRangesAndWeakParametersFailClosed() {
        val key=local()
        for((field,value) in listOf("PrivateKey" to "secret","Jc" to true,"S3" to 11,"H4" to 3,"RekeyTimeout" to "7-3",
            "RekeyAfterTime" to "100\nPrivateKey = secret","RejectAfterTime" to "110-120","DisableCookies" to "yes")) {
            val j=connection(key);j.getJSONObject("awgProfile").getJSONObject("parameters").put(field,value)
            try {ManagedVpnContract.config(j,key);fail("Invalid field accepted")}
            catch(e:ManagedVpnException){assertFalse(e.toString().contains(key.privateKey))}
        }
    }
    @Test fun authorizationUsesStartTimeAndMonotonicExpiryWithoutSlidingTheLease() {
        val json=JSONObject().put("requestId",request).put("remainingSeconds",120)
        assertEquals(120100L,ManagedVpnContract.deadline(json,request,100,15000))
        for(j in listOf(json.put("remainingSeconds",121),JSONObject().put("requestId",server).put("remainingSeconds",30),
            JSONObject().put("requestId",request).put("remainingSeconds",true))) {
            try {ManagedVpnContract.deadline(j,request,100,200);fail("Invalid lease accepted")}catch(_:ManagedVpnException){}
        }
        try {ManagedVpnContract.deadline(JSONObject().put("requestId",request).put("remainingSeconds",1),request,100,1100);fail("Expired lease accepted")}
        catch(_:ManagedVpnException){}
    }
    @Test fun lostEnrollmentReplyRetriesTheSameAlreadyPersistedIdentity() {
        val original=ManagedKey(server,KeyPair().privateKey.toBase64());var saved:ManagedKey?=null
        val sent=mutableListOf<String>();val events=mutableListOf<String>()
        try {
            ManagedEnrollment.submit(original,{saved=it;events.add("save")}) {
                events.add("post");sent.add(it.getString("publicKey"));throw java.io.IOException("lost reply")
            };fail("Network failure expected")
        }catch(_:java.io.IOException){}
        assertEquals(listOf("save","post"),events);assertEquals(original.privateKey,saved!!.privateKey)
        val result=ManagedEnrollment.submit(saved!!,{saved=it}) {
            sent.add(it.getString("publicKey"));assertFalse(it.toString().contains(original.privateKey))
            JSONObject().put("id",request).put("status","existing")
        }
        assertEquals(listOf(original.publicKey,original.publicKey),sent)
        assertEquals(request,result.requestId);assertEquals(original.privateKey,result.privateKey)
    }
    @Test fun secretContainersHaveRedactedDescriptions() {
        val key=local();assertFalse(key.toString().contains(key.privateKey))
        assertEquals("ManagedKey(redacted)",key.toString())
    }
}
