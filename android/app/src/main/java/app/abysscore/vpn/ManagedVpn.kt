package app.abysscore.vpn

import android.content.Context
import android.os.SystemClock
import org.json.JSONObject

internal class ManagedResolved(val config:org.amnezia.awg.config.Config,val ready:ManagedReady,val deadline:Long) {
    override fun toString()="ManagedResolved(redacted)"
}
internal object ManagedVpn {
    private fun session(scope:ManagedScope) {
        if(!AuthApi.matches(scope.base,scope.account))throw ManagedVpnException("SESSION")
        if(Thread.currentThread().isInterrupted)throw InterruptedException()
    }
    private fun call(ctx:Context,scope:ManagedScope,path:String,method:String="GET",body:JSONObject?=null):JSONObject {
        session(scope)
        return DeviceAccess.device(ctx,scope.base,scope.account,path,method,body).also {session(scope)}
    }
    private fun rows(json:JSONObject,name:String):List<JSONObject> {
        val array=json.getJSONArray(name);require(array.length()<=300)
        return (0 until array.length()).map{array.getJSONObject(it)}
    }
    @Synchronized fun prepare(ctx:Context,base:String,account:String):ManagedReady {
        if(!AuthApi.matches(base,account))throw ManagedVpnException("SESSION")
        val current=DeviceAccess.current(ctx,base,account)?:throw ManagedVpnException("NO_DEVICE")
        val scope=ManagedScope(base,account,current.getString("deviceId"))
        session(scope)
        val saved=ManagedVpnStore.load(ctx,scope)
        val servers=rows(call(ctx,scope,"/v1/vpn/servers"),"servers")
        val server=if(saved!=null)servers.firstOrNull{it.optString("id")==saved.serverId&&it.optString("protocol")=="AmneziaWG"}
            else servers.firstOrNull{it.optString("protocol")=="AmneziaWG"&&it.optBoolean("smartReady")}
        if(server==null)throw ManagedVpnException("UNAVAILABLE")
        val serverId=server.getString("id");require(ManagedVpnContract.uuid(serverId))
        var local=saved?:ManagedVpnStore.create(ctx,scope,serverId)
        var requests=rows(call(ctx,scope,"/v1/vpn/requests"),"requests")
        var own=requests.firstOrNull{it.optString("serverId")==serverId&&it.optString("publicKey")==local.publicKey}
        if(requests.any{it!==own})throw ManagedVpnException("CONFLICT")
        if(own?.optString("status")=="revoked") {
            val id=own.getString("id");require(ManagedVpnContract.uuid(id))
            call(ctx,scope,"/v1/vpn/requests/$id","DELETE")
            local=ManagedVpnStore.rotateRetired(ctx,scope,serverId)
            own=null
        }
        if(own!=null) {
            val id=own.getString("id");require(ManagedVpnContract.uuid(id))
            local=local.withRequest(id);ManagedVpnStore.save(ctx,scope,local)
        } else {
            if(!server.optBoolean("smartReady"))throw ManagedVpnException("UNAVAILABLE")
            fun submit(value:ManagedKey)=ManagedEnrollment.submit(value,{ManagedVpnStore.save(ctx,scope,it)}) {
                call(ctx,scope,"/v1/vpn/requests","POST",it)
            }
            local=try {submit(local)} catch(e:AuthApiException) {
                if(e.error!="key_retired")throw e
                local=ManagedVpnStore.rotateRetired(ctx,scope,serverId)
                submit(local)
            }
        }
        val id=requireNotNull(local.requestId)
        val until=SystemClock.elapsedRealtime()+90000
        while(SystemClock.elapsedRealtime()<until) {
            session(scope)
            requests=rows(call(ctx,scope,"/v1/vpn/requests"),"requests")
            val request=requests.firstOrNull{it.optString("id")==id&&it.optString("serverId")==serverId&&it.optString("publicKey")==local.publicKey}
                ?:throw ManagedVpnException("REVOKED")
            when(request.optString("status")) {
                "revoked"->throw ManagedVpnException("REVOKED")
                "provisioned"->{
                    val ready=ManagedReady(scope,id,local.publicKey)
                    resolve(ctx,ready)
                    return ready
                }
                "pending","reserved"->Unit
                else->throw ManagedVpnException("PROFILE")
            }
            Thread.sleep(5000)
        }
        throw ManagedVpnException("PENDING")
    }
    fun resolve(ctx:Context,ready:ManagedReady):ManagedResolved {
        session(ready.scope)
        val current=DeviceAccess.current(ctx,ready.scope.base,ready.scope.account)?:throw ManagedVpnException("REVOKED")
        if(current.getString("deviceId")!=ready.scope.device)throw ManagedVpnException("REVOKED")
        val local=ManagedVpnStore.load(ctx,ready.scope)?:throw ManagedVpnException("STORAGE")
        if(local.requestId!=ready.requestId||local.publicKey!=ready.publicKey)throw ManagedVpnException("PROFILE")
        val parameters=call(ctx,ready.scope,"/v1/vpn/requests/${ready.requestId}/connection")
        val config=VpnProfileStore.parse(ManagedVpnContract.config(parameters,local))
        require(config.getInterface().keyPair.publicKey.toBase64()==ready.publicKey)
        val deadline=authorize(ctx,ready)
        return ManagedResolved(config,ready,deadline)
    }
    fun authorize(ctx:Context,ready:ManagedReady):Long {
        session(ready.scope);val start=SystemClock.elapsedRealtime()
        val value=call(ctx,ready.scope,"/v1/vpn/requests/${ready.requestId}/authorization")
        return ManagedVpnContract.deadline(value,ready.requestId,start,SystemClock.elapsedRealtime())
    }
    fun message(error:Throwable):String = when(error) {
        is ManagedVpnException->error.message.orEmpty()
        is AuthApiException->if(error.status in setOf(401,403))ManagedVpnException("REVOKED").message.orEmpty()
            else if(error.error in setOf("server_unavailable","connection_unavailable"))ManagedVpnException("UNAVAILABLE").message.orEmpty()
            else if(error.error in setOf("request_conflict","request_limit"))ManagedVpnException("CONFLICT").message.orEmpty()
            else "Не удалось подготовить VPN. Проверьте интернет и повторите попытку."
        else->"Не удалось подготовить VPN. Проверьте интернет и повторите попытку."
    }
}
