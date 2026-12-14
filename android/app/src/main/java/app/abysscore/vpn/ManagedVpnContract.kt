package app.abysscore.vpn

import org.amnezia.awg.crypto.Key
import org.amnezia.awg.crypto.KeyPair
import org.json.JSONObject

internal class ManagedVpnException(val reason:String):IllegalStateException(message(reason)) {
    companion object {
        private fun message(reason:String)=when(reason) {
            "NO_DEVICE"->"Добавьте это устройство в подписку: Профиль → Устройства и доступ."
            "UNAVAILABLE"->"Сервер временно недоступен. Попробуйте подключиться позже."
            "PENDING"->"Сервер ещё готовит подключение. Нажмите «Включить» повторно через несколько секунд."
            "CONFLICT"->"Устройство уже имеет другой VPN-профиль. Удалите это устройство из подписки и добавьте заново."
            "REVOKED"->"Не удалось подтвердить доступ устройства. Проверьте подписку и список устройств."
            "SESSION"->"Войдите в нужный аккаунт повторно."
            else->"Не удалось подготовить безопасное подключение. Повторите попытку."
        }
    }
}
internal data class ManagedScope(val base:String,val account:String,val device:String) {
    init { require(ManagedVpnContract.uuid(account)&&ManagedVpnContract.uuid(device));AuthApi.endpoint(base,"/v1/me") }
    fun aad()=(base.trimEnd('/')+"|"+account+"|"+device).toByteArray(Charsets.UTF_8)
}
internal class ManagedKey(val serverId:String,val privateKey:String,val requestId:String?=null) {
    val publicKey:String get()=KeyPair(Key.fromBase64(privateKey)).publicKey.toBase64()
    fun withRequest(id:String)=ManagedKey(serverId,privateKey,id)
    override fun toString()="ManagedKey(redacted)"
}
internal class ManagedReady(val scope:ManagedScope,val requestId:String,val publicKey:String) {
    override fun toString()="ManagedReady(redacted)"
}
internal object ManagedVpnContract {
    private val id=Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    fun uuid(value:String)=id.matches(value)
    private fun keys(json:JSONObject)=json.keys().asSequence().toSet()
    private fun text(json:JSONObject,key:String)=json.get(key).let { require(it is String);it }
    private fun integer(json:JSONObject,key:String,min:Long,max:Long):Long {
        val n=json.get(key);require(n is Int||n is Long)
        return (n as Number).toLong().also {require(it in min..max)}
    }
    private fun key(value:String):String {
        val parsed=Key.fromBase64(value);require(parsed.toBase64()==value&&parsed.bytes.any{it!=0.toByte()});return value
    }
    private fun ipv4(value:String):Boolean {
        val parts=value.split('.');return parts.size==4&&parts.all {p->p.toIntOrNull()?.let {it in 0..255&&it.toString()==p}==true}&&
            parts[0].toInt() in 1..223&&parts[0]!="127"&&!(parts[0]=="169"&&parts[1]=="254")
    }
    fun config(json:JSONObject,local:ManagedKey):String {
        try {
            require(uuid(local.serverId)&&local.requestId!=null&&uuid(local.requestId))
            require(text(json,"requestId")==local.requestId&&text(json,"serverId")==local.serverId&&
                text(json,"clientPublicKey")==local.publicKey&&text(json,"protocol")=="AmneziaWG")
            val server=key(text(json,"serverPublicKey"));val dns=text(json,"dns");require(ipv4(dns))
            val address=text(json,"address")
            val match=Regex("10\\.77\\.0\\.([1-9][0-9]{0,2})/32").matchEntire(address)
            require(match!=null&&match.groupValues[1].toInt() in 2..254)
            val endpoint=text(json,"endpoint");val split=endpoint.split(':')
            require(split.size==2&&ipv4(split[0])&&split[1].toIntOrNull()?.let{it in 1..65535&&it.toString()==split[1]}==true)
            val awg=json.getJSONObject("awgProfile");require(awg.getString("version")=="3.1")
            require(keys(awg)==setOf("version","parameters"))
            val p=awg.getJSONObject("parameters")
            val numeric=listOf("Jc","Jmin","Jmax","S1","S2","S3","S4","H1","H2","H3","H4")
            val ranges=listOf("RekeyAfterTime","RekeyTimeout","RejectAfterTime","KeepaliveTimeout","MaxHandshakeAttempts")
            val flags=listOf("RandomTrailers","DisableCookies")
            require(keys(p)==(numeric+ranges+flags+"HeaderProtectionKey").toSet())
            val values=linkedMapOf<String,String>()
            for(name in numeric) {
                val bounds=when(name) {"Jc"->0L..64;"Jmin","Jmax"->0L..1280;"S1","S2","S3","S4"->12L..1024;else->0L..0xffffffffL}
                values[name]=integer(p,name,bounds.first,bounds.last).toString()
            }
            require(values.getValue("Jmin").toInt()<=values.getValue("Jmax").toInt())
            require(listOf("H1","H2","H3","H4").map {values[it]}.toSet().size==4)
            values["HeaderProtectionKey"]=key(text(p,"HeaderProtectionKey"))
            fun range(name:String,max:Int):Pair<Int,Int> {
                val value=text(p,name);require(Regex("[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?").matches(value))
                val numbers=value.split('-').map{it.toInt()};val a=numbers[0];val b=numbers.last()
                require(a<=b&&b<=max);values[name]=value;return a to b
            }
            val after=range("RekeyAfterTime",3600);range("RekeyTimeout",60)
            val reject=range("RejectAfterTime",7200);require(reject.first>after.second)
            range("KeepaliveTimeout",120);range("MaxHandshakeAttempts",100)
            for(name in flags)values[name]=text(p,name).also{require(it=="on"||it=="off")}
            return buildString {
                append("[Interface]\nPrivateKey = ").append(local.privateKey).append("\nAddress = ").append(address)
                append("\nDNS = ").append(dns).append('\n')
                for((name,value) in values)append(name).append(" = ").append(value).append('\n')
                append("\n[Peer]\nPublicKey = ").append(server)
                append("\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = ").append(endpoint)
                append("\nPersistentKeepalive = 25\n")
            }
        }catch(_:Exception){throw ManagedVpnException("PROFILE")}
    }
    fun deadline(json:JSONObject,requestId:String,started:Long,now:Long):Long {
        try {
            require(text(json,"requestId")==requestId&&uuid(requestId)&&started>=0&&now>=started)
            val seconds=integer(json,"remainingSeconds",1,120)
            val end=Math.addExact(started,seconds*1000)
            require(end>now)
            return end
        }catch(_:Exception){throw ManagedVpnException("REVOKED")}
    }
}

internal object ManagedEnrollment {
    fun submit(local:ManagedKey,persist:(ManagedKey)->Unit,post:(JSONObject)->JSONObject):ManagedKey {
        persist(local)
        val reply=post(JSONObject().put("serverId",local.serverId).put("publicKey",local.publicKey).put("deviceName","Android"))
        val id=reply.getString("id")
        require(ManagedVpnContract.uuid(id)&&reply.getString("status") in setOf("pending","existing"))
        return local.withRequest(id).also(persist)
    }
}
