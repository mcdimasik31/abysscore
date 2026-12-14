package app.abysscore.vpn

import org.amnezia.awg.crypto.KeyPair
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream

class VpnProfileTest {
    private fun profile(): String {
        val client = KeyPair().privateKey.toBase64()
        val peer = KeyPair().publicKey.toBase64()
        val protection = KeyPair().privateKey.toBase64()
        val preshared = KeyPair().privateKey.toBase64()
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
            PresharedKey = $preshared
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

    @Test fun utf8BomAndWindowsLineEndingsPreserveAllParameters() {
        val raw = profile()
        val decoded = VpnProfileImport.decode(byteArrayOf(0xef.toByte(), 0xbb.toByte(), 0xbf.toByte()) +
            raw.replace("\n", "\r\n").toByteArray(Charsets.UTF_8))
        assertEquals(VpnProfileStore.parse(raw).toAwgUserspaceString(), VpnProfileStore.parse(decoded).toAwgUserspaceString())
        assertEquals(VpnProfileStore.parse(raw).toAwgQuickString(), VpnProfileStore.parse("\uFEFF" + raw).toAwgQuickString())
    }
    @Test fun utf16BothByteOrdersPreserveKeysAndAwg31Parameters() {
        val raw = profile()
        for ((bom, charset) in listOf(
            byteArrayOf(0xff.toByte(), 0xfe.toByte()) to Charsets.UTF_16LE,
            byteArrayOf(0xfe.toByte(), 0xff.toByte()) to Charsets.UTF_16BE)) {
            val result = VpnProfileImport.decode(bom + raw.toByteArray(charset))
            assertEquals(VpnProfileStore.parse(raw).toAwgUserspaceString(), VpnProfileStore.parse(result).toAwgUserspaceString())
        }
    }
    @Test fun brokenEncodingAndEmptyFilesHaveSafeCodes() {
        assertEquals("ENCODING", assertThrows(VpnProfileException::class.java) {
            VpnProfileImport.decode(byteArrayOf(0xc3.toByte(), 0x28))
        }.code)
        assertEquals("EMPTY", assertThrows(VpnProfileException::class.java) { VpnProfileImport.decode(byteArrayOf()) }.code)
        assertEquals("ENCODING", assertThrows(VpnProfileException::class.java) {
            VpnProfileImport.decode(byteArrayOf(0xff.toByte(), 0xfe.toByte(), 0x41))
        }.code)
    }
    @Test fun boundedStreamStopsAfterOneExtraByteAndHandlesProviderFailures() {
        var consumed = 0
        val endless = object : InputStream() { override fun read(): Int { consumed++; return 65 } }
        assertEquals("SIZE", assertThrows(VpnProfileException::class.java) { VpnProfileImport.read(endless) }.code)
        assertEquals(65537, consumed)
        val failed = object : InputStream() { override fun read(): Int { throw IOException("PRIVATE_FIXTURE_SECRET") } }
        val error = assertThrows(VpnProfileException::class.java) { VpnProfileImport.read(failed) }
        assertEquals("READ", error.code)
        assertFalse(VpnProfileImport.message(error).contains("PRIVATE_FIXTURE_SECRET"))
    }
    @Test fun unsupportedFieldsAreRejectedWithoutLeakingTheirValue() {
        val secret = "PRIVATE_FIXTURE_SECRET"
        val error = assertThrows(VpnProfileException::class.java) {
            VpnProfileStore.parse(profile().replace("[Peer]", "UnsupportedSetting = " + secret + "\n[Peer]"))
        }
        assertTrue(error.code.endsWith("UNKNOWN_ATTRIBUTE"))
        assertFalse(VpnProfileImport.message(error).contains(secret))
        assertNull(error.cause)
    }
    @Test fun invalidPrivateKeyReportsFieldWithoutPrintingKeyText() {
        val bad = profile().replace(Regex("PrivateKey = [^\\n]+"), "PrivateKey = PRIVATE_FIXTURE_SECRET")
        val error = assertThrows(VpnProfileException::class.java) { VpnProfileStore.parse(bad) }
        assertTrue(error.code.contains("PRIVATE_KEY"))
        assertTrue(error.code.endsWith("INVALID_KEY"))
        assertFalse(VpnProfileImport.message(error).contains("PRIVATE_FIXTURE_SECRET"))
    }
    @Test fun amneziaShareLinksAndContainersAreNotMistakenForConf() {
        for (raw in listOf("vpn://PRIVATE_FIXTURE_SECRET", "{\"secret\":\"PRIVATE_FIXTURE_SECRET\"}")) {
            assertEquals("FORMAT", assertThrows(VpnProfileException::class.java) { VpnProfileStore.parse(raw) }.code)
        }
    }
    @Test fun unexpectedErrorsAreRedactedAndStreamParsingMatchesText() {
        assertFalse(VpnProfileImport.message(IllegalStateException("PRIVATE_FIXTURE_SECRET")).contains("PRIVATE_FIXTURE_SECRET"))
        val raw = profile()
        assertEquals(VpnProfileStore.parse(raw).toAwgQuickString(), VpnProfileStore.parse(VpnProfileImport.read(ByteArrayInputStream(raw.toByteArray()))).toAwgQuickString())
    }
}
