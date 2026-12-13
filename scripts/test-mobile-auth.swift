import Foundation

private final class Counter {
    private let lock=NSLock()
    private var values=[String:Int]()
    func add(_ key:String) {lock.lock();defer{lock.unlock()};values[key,default:0]+=1}
    func get(_ key:String)->Int {lock.lock();defer{lock.unlock()};return values[key,default:0]}
}
@main struct AuthContractTests {
    static func wire(_ char:String,session:String="00000000-0000-4000-8000-000000000001")->Data {
        try! JSONSerialization.data(withJSONObject:[
            "account":["id":"00000000-0000-4000-8000-000000000002","username":"tester"],
            "accessToken":String(repeating:char,count:43),"refreshToken":String(repeating:char.uppercased(),count:43),
            "sessionId":session,"tokenType":"Bearer","expiresIn":900])
    }
    static func main() async throws {
        let old=try AuthReply.decode(wire("a")),next=try AuthReply.decode(wire("b"))
        precondition(old.user.username=="tester" && old.token?.count==43)
        precondition(!old.description.contains(old.accessToken))
        do {_=try AuthReply.decode(Data(#"{"user":{"username":"old"},"token":"legacy"}"#.utf8));fatalError("legacy accepted")} catch {}
        do {_=try AuthReply.decode(wire("c",session:"00000000-0000-4000-8000-000000000003"),previous:old);fatalError("wrong session accepted")} catch {}
        let counts=Counter()
        let session=AuthSession(loader:{_ in nil},persist:{_,_ in counts.add("write")},erase:{counts.add("erase")},rotate:{_ in
            counts.add("refresh");try await Task.sleep(nanoseconds:50_000_000);return next
        })
        try await session.establish(old,base:"https://example.test")
        try await withThrowingTaskGroup(of:String.self) {group in
            for _ in 0..<12 {group.addTask {try await session.access(base:"https://example.test",force:true,rejected:old.accessToken)}}
            for try await token in group {precondition(token==next.accessToken)}
        }
        precondition(counts.get("refresh")==1 && counts.get("write")==2)
        try await session.clear()
        let empty=await session.restore(base:"https://example.test")
        precondition(empty==nil)
        let lateCounts=Counter()
        let late=AuthSession(loader:{_ in old},persist:{_,_ in lateCounts.add("write")},erase:{},rotate:{_ in
            try? await Task.sleep(nanoseconds:100_000_000);return next
        })
        try await late.establish(old,base:"https://example.test")
        let task=Task {try await late.access(base:"https://example.test",force:true,rejected:old.accessToken)}
        try await Task.sleep(nanoseconds:20_000_000);try await late.clear()
        do {_=try await task.value;fatalError("late refresh restored logout")} catch {}
        let absent=await late.restore(base:"https://example.test")
        precondition(absent==nil && lateCounts.get("write")==1)
        precondition(AuthError.api(403,"otp_required").code=="otp_required")
        print("AUTH_CONTRACT_OK: parsing, rotation, concurrent refresh and logout race")
    }
}
