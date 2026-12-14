package app.abysscore.vpn

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.amnezia.awg.crypto.KeyPair
import org.junit.After
import org.junit.Test
import org.junit.Assert.*
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class ManagedVpnStorageTest {
    private val context get()=InstrumentationRegistry.getInstrumentation().targetContext
    private val scopes=mutableListOf<ManagedScope>()
    private fun id()=UUID.randomUUID().toString()
    private fun scope(base:String="https://192.0.2.1:8443",account:String=id(),device:String=id())=
        ManagedScope(base,account,device).also{scopes.add(it)}
    @After fun cleanup(){scopes.forEach{ManagedVpnStore.delete(context,it)}}

    @Test fun privateKeyAndRequestSurviveReloadBeforeAndAfterEnrollment() {
        val scope=scope();val server=id();val original=ManagedVpnStore.create(context,scope,server)
        assertEquals(original.privateKey,ManagedVpnStore.load(context,scope)!!.privateKey)
        assertEquals(original.publicKey,ManagedVpnStore.create(context,scope,server).publicKey)
        val request=id();ManagedVpnStore.save(context,scope,original.withRequest(request))
        val restored=ManagedVpnStore.load(context,scope)!!
        assertEquals(request,restored.requestId);assertEquals(original.privateKey,restored.privateKey)
        assertFalse(ManagedVpnStore.target(context,scope).baseFile.readText(Charsets.ISO_8859_1).contains(original.privateKey))
    }
    @Test fun accountDeviceAndApiOriginSeparateFilesAndAuthenticateCiphertext() {
        val a=scope();val key=ManagedVpnStore.create(context,a,id())
        for(b in listOf(scope(account=id(),device=a.device),scope(account=a.account,device=id()),
            scope(base="https://192.0.2.2:8443",account=a.account,device=a.device))) {
            assertNull(ManagedVpnStore.load(context,b))
            assertNotEquals(ManagedVpnStore.target(context,a).baseFile.path,ManagedVpnStore.target(context,b).baseFile.path)
            ManagedVpnStore.target(context,b).baseFile.writeBytes(ManagedVpnStore.target(context,a).baseFile.readBytes())
            try {ManagedVpnStore.load(context,b);fail("Cross-scope ciphertext accepted")}catch(_:ManagedVpnException){}
        }
        assertEquals(key.publicKey,ManagedVpnStore.load(context,a)!!.publicKey)
    }
    @Test fun atomicBackupIsRecoveredInsteadOfCreatingAnotherIdentity() {
        val a=scope();val key=ManagedVpnStore.create(context,a,id())
        val file=ManagedVpnStore.target(context,a).baseFile
        assertTrue(file.renameTo(File(file.path+".bak")))
        assertEquals(key.publicKey,ManagedVpnStore.load(context,a)!!.publicKey)
    }
    @Test fun failedReplacementDoesNotDestroyThePersistedPrivateKey() {
        val a=scope();val key=ManagedVpnStore.create(context,a,id());val before=ManagedVpnStore.target(context,a).baseFile.readBytes()
        try {ManagedVpnStore.save(context,a,ManagedKey(key.serverId,"invalid"));fail("Invalid private key accepted")}catch(_:ManagedVpnException){}
        assertArrayEquals(before,ManagedVpnStore.target(context,a).baseFile.readBytes())
        assertEquals(key.publicKey,ManagedVpnStore.load(context,a)!!.publicKey)
    }
}
