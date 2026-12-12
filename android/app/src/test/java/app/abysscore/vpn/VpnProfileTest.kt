package app.abysscore.vpn

import org.amnezia.awg.crypto.KeyPair
import org.junit.Assert.*
import org.junit.Test

class VpnProfileTest {
    private fun profile(): String {
        val client = KeyPair().privateKey.toBase64()
        val peer = KeyPair().publicKey.toBase64()
        val protection = KeyPair().privateKey.toBase64()
        return """
            [Interface]
            Address = 10.77.0.2/32
            DNS = 1.1.1.1
            PrivateKey = $client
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
            PublicKey = $peer
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = 192.0.2.1:51820
            PersistentKeepalive = 25-35
        """.trimIndent()
    }
    @Test fun awg31ParametersAreNotDiscarded() {
        val result = VpnProfileStore.parse(profile()).toAwgUserspaceString()
        assertTrue(result.contains("header_protection_key="))
        assertTrue(result.contains("rekey_after_time=100-120"))
        assertTrue(result.contains("persistent_keepalive_interval=25-35"))
    }
    @Test fun missingEndpointFailsBeforeOverwritingProfile() {
        assertThrows(IllegalArgumentException::class.java) { VpnProfileStore.parse(profile().replace("Endpoint = 192.0.2.1:51820", "")) }
    }
    @Test fun oversizedImportRejected() {
        assertThrows(IllegalArgumentException::class.java) { VpnProfileStore.parse("x".repeat(65537)) }
    }
}
