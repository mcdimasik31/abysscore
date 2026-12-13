import SwiftUI

struct HomeView: View {
    @StateObject private var model: HomeModel
    @StateObject private var vpn=VpnController()
    @AppStorage("appearance") private var appearance="system"
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var page: String?
    @State private var previewDark = false
    private let signedOut: ()->Void
    private var dark:Bool { model.isPreview ? previewDark : colorScheme == .dark }
    private var ink:Color { dark ? .white:.black }
    private var paper:Color { dark ? .black:.white }
    init(session:AuthReply,signedOut:@escaping()->Void) {
        _model=StateObject(wrappedValue:HomeModel(session:session));self.signedOut=signedOut
    }
    #if DEBUG
    init(previewSubscribed:Bool,previewDark:Bool=false,signedOut:@escaping()->Void) {
        _model=StateObject(wrappedValue:HomeModel(previewSubscribed:previewSubscribed));self.signedOut=signedOut
        _previewDark=State(initialValue:previewDark)
    }
    #endif
    var body: some View {
        GeometryReader { geo in
            ZStack {
                paper.ignoresSafeArea()
                if page=="purchase" { PurchaseView(accountID:model.accountID,dark:dark,preview:model.isPreview,back:{page=nil},devices:{page="devices"},changed:{Task{await model.refresh()}}) }
                else if page=="devices" { DeviceManagerView(accountID:model.accountID,dark:dark,preview:model.isPreview,back:{page="profile"},changed:{Task{await model.refresh()}}) }
                else if let page { placeholder(page) }
                else {
                    ZStack {
                        ScrollView(.vertical,showsIndicators:false) {
                        HomeArtwork(dark:dark,reply:model.reply,pingMs:model.pingMs,
                            powerLabel:vpn.running && !model.isPreview ? (vpn.stats.handshake>0 ? "Выключить":"Подключение…"):"Включить",
                            preview:model.isPreview,power:{ Task { await model.connect(vpn) } },
                            theme:{ changeTheme() },
                            refresh:{ Task { await model.refresh();await model.measurePing() } },latency:{ Task { await model.measurePing() } },
                            profile:{ page="profile" },settings:{ page="settings" })
                            .frame(width:geo.size.width,height:max(geo.size.height,geo.size.width*2048/1152))
                        }
                        if model.refreshing || model.loadingError != nil {
                            Text(model.refreshing ? "Обновление подписки…":model.loadingError ?? "")
                                .font(.manrope(size:13)).multilineTextAlignment(.center)
                                .frame(width:geo.size.width*0.82).position(x:geo.size.width/2,y:geo.size.height*0.75)
                        }
                    }.blur(radius:model.purchaseRequired ? 14:0)
                        .allowsHitTesting(!model.purchaseRequired).accessibilityHidden(model.purchaseRequired)
                    if model.purchaseRequired {
                        SubscriptionGate(dark:dark) { page="purchase" }
                            .transition(reduceMotion ? .opacity:.scale(scale:0.96).combined(with:.opacity))
                    }
                }
            }
        }.foregroundStyle(ink).background(paper).buttonStyle(.plain)
            .animation(.easeOut(duration:reduceMotion ? 0.12:0.22),value:model.purchaseRequired)
            .ignoresSafeArea().statusBarHidden(true).persistentSystemOverlays(.hidden)
            .interactiveDismissDisabled(true)
            .preferredColorScheme(model.isPreview ? (previewDark ? .dark:.light) : (appearance == "dark" ? .dark : appearance == "light" ? .light : nil))
            .task {
                guard !model.isPreview else { return }
                await model.refresh(); await model.measurePing()
                while !Task.isCancelled {
                    do { try await Task.sleep(nanoseconds:30_000_000_000) } catch { break }
                    await model.refresh();await model.measurePing()
                }
            }
            .onReceive(Timer.publish(every:1,on:.main,in:.common).autoconnect()) { _ in
                model.pulse += 1
                if model.purchaseRequired && vpn.running && !model.isPreview { model.connectionRequested=false;vpn.disconnect() }
            }
            .onChange(of:scenePhase) { phase in if phase == .active { Task { await model.refresh();await model.measurePing() } } }
            .onChange(of:model.reauthenticate) { value in if value { model.connectionRequested=false;vpn.disconnect();signedOut() } }
            .onChange(of:vpn.running) { running in
                if !running && model.connectionRequested && !model.purchaseRequired && !model.isPreview {
                    model.connectionRequested=false;model.message="Не удалось сохранить VPN-соединение. Попробуйте подключиться снова."
                }
            }
            .alert("ABYSSCORE",isPresented:Binding(get:{model.message != nil},set:{ if !$0 { model.message=nil } })) {
                Button("Понятно",role:.cancel) { model.message=nil }
            } message: { Text(model.message ?? "") }
    }
    private func changeTheme() {
        if model.isPreview { previewDark.toggle() } else { appearance=dark ? "light":"dark" }
    }
    private func placeholder(_ value:String)->some View {
        VStack(spacing:24) {
            Text(value=="purchase" ? "Покупка подписки":value=="profile" ? "Профиль":"Настройки")
                .font(.manrope(size:26,weight:.bold))
            if value=="profile" {
                Text(model.username).font(.manrope(size:20))
                action("Подписка и заказы"){page="purchase"}
                action("Устройства и доступ"){page="devices"}
                action("Выйти") { Task { vpn.disconnect();if await model.logout() { signedOut() } } }
            }
            if value=="settings" { action(dark ? "Светлая тема":"Тёмная тема") { changeTheme() } }
            #if DEBUG
            if model.isPreview && value=="purchase" { action("Все предпросмотры",run:signedOut) }
            #endif
            action("Назад") { page=nil }
        }.padding(24).frame(maxWidth:.infinity,maxHeight:.infinity).background(paper)
    }
    private func action(_ title:String,run:@escaping()->Void)->some View {
        Button(action:run) {
            Text(title).font(.manrope(size:18,weight:.bold)).foregroundStyle(paper)
                .padding(.horizontal,24).frame(minHeight:48).background(ink,in:RoundedRectangle(cornerRadius:14))
        }
    }
}

#if DEBUG
struct HomePreviewGallery: View {
    private struct Scenario: Identifiable { let id=UUID();let subscribed:Bool;let dark:Bool }
    @State private var scenario:Scenario?
    var body:some View {
        NavigationStack {
            List {
                ForEach([true,false],id:\.self) { active in
                    ForEach([false,true],id:\.self) { dark in
                        Button("\(active ? "С подпиской":"Без подписки") · \(dark ? "Тёмная":"Светлая")") {
                            scenario=Scenario(subscribed:active,dark:dark)
                        }
                    }
                }
            }.navigationTitle("Предпросмотр главной")
        }.fullScreenCover(item:$scenario) { selected in
            HomeView(previewSubscribed:selected.subscribed,previewDark:selected.dark) { scenario=nil }
        }
    }
}
#endif
