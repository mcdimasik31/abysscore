package app.abysscore.vpn

import org.junit.Assert.*
import org.junit.Test

class HomeSnapshotTest {
    private val sub=HomeSubscription("STANDART",false,86400000L)
    private val device=HomeDevice("device-id","expected-key",true,true)
    private fun snapshot()=HomeSnapshot(0,60000,1000,sub,device)
    @Test fun expiredLeaseDoesNotAuthorizeAnOtherwiseActiveSubscription() {
        assertTrue(snapshot().canConnect(1001,"expected-key"))
        assertFalse(snapshot().canConnect(61000,"expected-key"))
        assertTrue(snapshot().active(61000))
    }
    @Test fun unboundUnprovisionedOrWrongProfilesCannotStart() {
        assertFalse(snapshot().canConnect(1001,"other-key"))
        assertFalse(snapshot().copy(device=null).canConnect(1001,"expected-key"))
        assertFalse(snapshot().copy(device=device.copy(ready=false)).canConnect(1001,"expected-key"))
        assertFalse(snapshot().copy(device=device.copy(entitled=false)).canConnect(1001,"expected-key"))
    }
    @Test fun lifetimeIsIndependentOfCalendarButNotOfServerAuthorizationLease() {
        val data=snapshot().copy(subscription=HomeSubscription("FAMILY",true,null))
        assertTrue(data.active(864000001))
        assertEquals("Бессрочно",data.remaining(1000))
        assertFalse(data.canConnect(864000001,"expected-key"))
    }
    @Test fun remainingTimeUsesServerClockAndMonotonicElapsedTime() {
        assertEquals("1 день",snapshot().remaining(1000))
        assertFalse(snapshot().active(86401000))
        assertEquals("0 дней",snapshot().remaining(86401000))
        assertFalse(snapshot().copy(subscription=null).active(1000))
        assertEquals("30 дней",snapshot().copy(subscription=sub.copy(expiresAt=30L*86400000)).remaining(1000))
    }
}
