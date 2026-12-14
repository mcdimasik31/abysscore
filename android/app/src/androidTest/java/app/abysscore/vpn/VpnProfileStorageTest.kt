package app.abysscore.vpn

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.amnezia.awg.crypto.KeyPair
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.Assert.*
import org.junit.runner.RunWith
import java.io.File

/** Synthetic keys only: exercises the real Android Keystore and AtomicFile, without a tunnel. */
@RunWith(AndroidJUnit4::class)
class VpnProfileStorageTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    @Before fun prepare() { VpnProfileStore.delete(context) }
    @After fun cleanup() { VpnProfileStore.delete(context) }
    private fun profile(): String {
        val privateKey = KeyPair().privateKey.toBase64()
        val server = KeyPair().publicKey.toBase64()
        val psk = KeyPair().privateKey.toBase64()
        val protection = KeyPair().privateKey.toBase64()
        return """
            [Interface]
            Address = 10.77.0.2/32
            DNS = 1.1.1.1, 1.0.0.1
            PrivateKey = $privateKey
            Jc = 4
            Jmin = 10
            Jmax = 50
            S1 = 12
            S2 = 12
            S3 = 12
            S4 = 12
            H1 = 1
            H2 = 2
            H3 = 3
            H4 = 4
            HeaderProtectionKey = $protection
            RekeyAfterTime = 100-120
            RekeyTimeout = 3-7
            RejectAfterTime = 150-180
            KeepaliveTimeout = 5-15
            MaxHandshakeAttempts = 15-20
            RandomTrailers = on
            DisableCookies = on
            [Peer]
            PublicKey = $server
            PresharedKey = $psk
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = 192.0.2.1:51820
            PersistentKeepalive = 25-35
        """.trimIndent()
    }
    @Test fun realKeystoreRoundTripAndCiphertextOnlyOnDisk() {
        val raw = profile()
        VpnProfileStore.save(context, raw)
        assertTrue(VpnProfileStore.exists(context))
        assertEquals(VpnProfileStore.parse(raw).toAwgUserspaceString(), VpnProfileStore.load(context).toAwgUserspaceString())
        val bytes = File(context.noBackupFilesDir, "vpn-profile.bin").readBytes()
        assertEquals(1.toByte(), bytes[0])
        assertEquals(12.toByte(), bytes[1])
        assertFalse(String(bytes, Charsets.ISO_8859_1).contains("[Interface]"))
        assertFalse(String(bytes, Charsets.ISO_8859_1).contains(raw.lineSequence().first { it.startsWith("PrivateKey") }))
    }
    @Test fun failedReplacementPreservesExistingEncryptedProfile() {
        val raw = profile()
        VpnProfileStore.save(context, raw)
        val before = File(context.noBackupFilesDir, "vpn-profile.bin").readBytes()
        try {
            VpnProfileStore.save(context, raw.replace(Regex("PrivateKey = [^\\n]+"), "PrivateKey = invalid_fixture"))
            fail("Invalid profile was accepted")
        } catch (_: VpnProfileException) { }
        assertArrayEquals(before, File(context.noBackupFilesDir, "vpn-profile.bin").readBytes())
        assertEquals(VpnProfileStore.parse(raw).toAwgQuickString(), VpnProfileStore.load(context).toAwgQuickString())
    }
    @Test fun utf8BomAndUtf16ImportsCanBeSavedAndLoaded() {
        val raw = profile()
        for (bytes in listOf(byteArrayOf(0xef.toByte(), 0xbb.toByte(), 0xbf.toByte()) + raw.toByteArray(),
            byteArrayOf(0xff.toByte(), 0xfe.toByte()) + raw.toByteArray(Charsets.UTF_16LE))) {
            VpnProfileStore.save(context, VpnProfileImport.decode(bytes))
            assertEquals(VpnProfileStore.parse(raw).toAwgQuickString(), VpnProfileStore.load(context).toAwgQuickString())
        }
    }
}
