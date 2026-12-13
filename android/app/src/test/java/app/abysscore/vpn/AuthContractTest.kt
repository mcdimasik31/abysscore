package app.abysscore.vpn

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class AuthContractTest {
    private fun wire()=JSONObject().put("accessToken","a".repeat(43)).put("refreshToken","b".repeat(43))
        .put("tokenType","Bearer").put("expiresIn",900).put("sessionId","00000000-0000-4000-8000-000000000001")
    @Test fun serverProSessionIsValidatedAndRedacted() {
        val value=AuthApi.tokens(wire(),"tester","00000000-0000-4000-8000-000000000002")
        assertEquals("a".repeat(43),value.token)
        assertEquals("b".repeat(43),value.refreshToken)
        assertFalse(value.toString().contains("a".repeat(43)))
    }
    @Test fun malformedTokensAndExpiryFailClosed() {
        for(json in listOf(wire().put("accessToken","short"),wire().put("expiresIn",86400),
            wire().put("tokenType","Device"),wire().put("refreshToken",""))) {
            assertThrows(Exception::class.java) {AuthApi.tokens(json,"tester","00000000-0000-4000-8000-000000000002")}
        }
    }
    @Test fun serverErrorsAreNotExposedAsRawMessages() {
        assertTrue(AuthApiException(403,"otp_required").message!!.contains("аутентификатора"))
        assertFalse(AuthApiException(500,"private_database_error").message!!.contains("private_database_error"))
    }
}
