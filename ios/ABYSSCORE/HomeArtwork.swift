import SwiftUI

struct HomeSquircle: Shape {
    func path(in rect: CGRect) -> Path {
        var path=Path()
        for i in 0...128 {
            let angle=Double(i)*2*Double.pi/128
            let x=cos(angle),y=sin(angle)
            let point=CGPoint(x:rect.midX+rect.width/2*CGFloat((x<0 ? -1:1)*pow(abs(x),0.45)),
                              y:rect.midY+rect.height/2*CGFloat((y<0 ? -1:1)*pow(abs(y),0.45)))
            if i==0 { path.move(to:point) } else { path.addLine(to:point) }
        }
        path.closeSubpath(); return path
    }
}
struct HomeArtwork: View {
    let dark: Bool
    let reply: HomeReply?
    let pingMs: Int?
    let powerLabel: String
    let preview: Bool
    let power: ()->Void
    let theme: ()->Void
    let refresh: ()->Void
    let latency: ()->Void
    let profile: ()->Void
    let settings: ()->Void
    private var ink: Color { dark ? .white:.black }
    private var paper: Color { dark ? .black:.white }
    private var latencyColor: Color { guard let pingMs else { return .gray }; return pingMs<=100 ? Color(red:0.086,green:0.612,blue:0.318):Color(red:0.898,green:0.224,blue:0.208) }
    var body: some View {
        GeometryReader { geo in
            let sx=geo.size.width/1152, sy=geo.size.height/2048
            ZStack(alignment:.topLeading) {
                paper
                Button(action:theme) {
                    Image(systemName:dark ? "sun.max.fill":"moon.fill")
                        .font(.system(size:86*sx)).frame(width:154*sx,height:154*sx)
                }.position(x:1056*sx,y:94*sy).accessibilityLabel("Переключить тему")
                Button(action:power) {
                    ZStack {
                        Circle().fill(ink)
                        Circle().strokeBorder(Color(white:0.706),lineWidth:20*sx)
                        Image(systemName:"power").font(.system(size:210*sx,weight:.medium)).foregroundStyle(paper)
                    }.frame(width:528*sx,height:528*sx)
                }.position(x:576*sx,y:512*sy)
                    .accessibilityLabel(powerLabel=="Включить" ? "Включить VPN":"Отключить VPN")
                Text(powerLabel).font(.manropeFixed(size:76*sx,weight:.bold)).position(x:576*sx,y:890*sy)
                subscriptionLines(sx:sx,sy:sy)
                location(sx:sx,sy:sy)
                bottom(sx:sx,sy:sy,height:geo.size.height)
                if preview {
                    Text("Предпросмотр").font(.manropeFixed(size:28*sx)).foregroundStyle(.gray).position(x:576*sx,y:42*sy)
                }
            }.foregroundStyle(ink).buttonStyle(.plain)
        }
    }
    private func subscriptionLines(sx:CGFloat,sy:CGFloat)->some View {
        Group {
            (Text("Подписка: ").font(.manropeFixed(size:52*sx))+Text(reply?.subscription?.plan ?? "—").font(.manropeFixed(size:52*sx,weight:.bold))).position(x:576*sx,y:1067*sy)
            (Text("Срок подписки: ").font(.manropeFixed(size:52*sx))+Text(reply?.remaining ?? "—").font(.manropeFixed(size:52*sx,weight:.bold))).position(x:576*sx,y:1137*sy)
        }
    }
    private func location(sx:CGFloat,sy:CGFloat)->some View {
        Group {
            Text("Протокол \(reply?.server.protocol ?? "AmneziaWG")").font(.manropeFixed(size:31*sx))
                .frame(width:600*sx,alignment:.leading).position(x:560*sx,y:1280*sy)
            Button(action:latency) {
                Image(systemName:"speedometer").font(.system(size:58*sx)).foregroundStyle(latencyColor)
                    .frame(width:140*sx,height:140*sx).contentShape(Rectangle())
            }.position(x:845*sx,y:1280*sy).accessibilityLabel("Измерить задержку до сервера")
            Button(action:refresh) {
                Image(systemName:"arrow.triangle.2.circlepath").font(.system(size:58*sx))
                    .frame(width:140*sx,height:140*sx).contentShape(Rectangle())
            }.position(x:988*sx,y:1280*sy).accessibilityLabel("Обновить подписку")
            VStack(spacing:0) { Color.black;Color(red:0.867,green:0,blue:0);Color(red:1,green:0.808,blue:0) }
                .frame(width:110*sx,height:110*sx).clipShape(HomeSquircle())
                .overlay(HomeSquircle().stroke(ink,lineWidth:3*sx))
                .position(x:177*sx,y:1329*sy+55*sx).accessibilityLabel("Флаг Германии")
            HStack {
                Text(reply?.server.countryName ?? "Германия").font(.manropeFixed(size:52*sx,weight:.bold)).lineLimit(1).minimumScaleFactor(0.7)
                Spacer(minLength:0)
                Text(pingMs.map { "\($0) мс" } ?? "— мс").foregroundStyle(latencyColor)
                    .accessibilityLabel(pingMs.map { "Задержка до VPS по HTTPS: \($0) миллисекунд" } ?? "Задержка не измерена")
            }.font(.manropeFixed(size:52*sx)).padding(.horizontal,32*sx)
                .frame(width:770*sx,height:110*sx)
                .background(dark ? Color(white:0.2):Color(white:0.85),in:RoundedRectangle(cornerRadius:42*sx))
                .position(x:645*sx,y:1329*sy+55*sx)
        }
    }
    private func bottom(sx:CGFloat,sy:CGFloat,height:CGFloat)->some View {
        Group {
            RoundedRectangle(cornerRadius:130*sx).fill(ink)
                .frame(width:1084*sx,height:max(300*sx,height-1804*sy+200*sx))
                .position(x:576*sx,y:1804*sy+max(300*sx,height-1804*sy+200*sx)/2)
            navIcon("house.fill",size:200*sx,x:216*sx,y:1805*sy,primary:true) { }
                .accessibilityLabel("Главная")
            navIcon("person.fill",size:126*sx,x:576*sx,y:1805*sy,primary:false,action:profile)
                .accessibilityLabel("Профиль")
            navIcon("gearshape.fill",size:126*sx,x:936*sx,y:1805*sy,primary:false,action:settings)
                .accessibilityLabel("Настройки")
            Text("Главная").font(.manropeFixed(size:48*sx)).foregroundStyle(paper).position(x:216*sx,y:1962*sy)
                .onTapGesture { }.accessibilityHidden(true)
            Text("Профиль").font(.manropeFixed(size:48*sx)).foregroundStyle(paper).position(x:576*sx,y:1962*sy)
                .onTapGesture(perform:profile).accessibilityHidden(true)
            Text("Настройки").font(.manropeFixed(size:48*sx)).foregroundStyle(paper).position(x:936*sx,y:1962*sy)
                .onTapGesture(perform:settings).accessibilityHidden(true)
        }
    }
    private func navIcon(_ name:String,size:CGFloat,x:CGFloat,y:CGFloat,primary:Bool,action:@escaping()->Void)->some View {
        Button(action:action) {
            Image(systemName:name).font(.system(size:size*0.56,weight:.bold)).foregroundStyle(ink)
                .frame(width:size,height:size).background(paper,in:HomeSquircle())
                .overlay(HomeSquircle().stroke(ink,lineWidth:size*(primary ? 0.04:0.035)))
        }.position(x:x,y:y)
    }
}
struct SubscriptionGate: View {
    let dark: Bool
    let buy: ()->Void
    private var ink:Color { dark ? .white:.black }
    private var paper:Color { dark ? .black:.white }
    var body: some View {
        GeometryReader { geo in
            let width=min(geo.size.width*0.83,min(500,geo.size.height*0.90*1200/1240))
            ZStack {
                Color.clear.contentShape(Rectangle()).onTapGesture { }.accessibilityHidden(true)
                ZStack {
                    HomeSquircle().fill(ink).frame(width:1200,height:1120).position(x:600,y:680)
                    keyBadge.frame(width:240,height:240).position(x:600,y:120).accessibilityHidden(true)
                    Text("У вас ещё нет\nподписки!").font(.manropeFixed(size:96,weight:.bold))
                        .lineSpacing(30).multilineTextAlignment(.center).foregroundStyle(paper)
                        .position(x:600,y:470).accessibilityAddTraits(.isHeader)
                    Text("Приобретите подписку чтобы пользоваться\nсервисом VPN от ABYSSCORE")
                        .font(.manropeFixed(size:47)).lineSpacing(12).multilineTextAlignment(.center)
                        .foregroundStyle(dark ? Color(white:0.45):Color(white:0.67)).position(x:600,y:750)
                    Button(action:buy) {
                        Text("Купить").font(.manropeFixed(size:62,weight:.bold)).foregroundStyle(ink)
                            .frame(width:450,height:153).background(paper,in:HomeSquircle())
                            .frame(width:450,height:200).contentShape(Rectangle())
                    }.position(x:600,y:1006.5).accessibilityLabel("Купить подписку")
                }.frame(width:1200,height:1240).scaleEffect(width/1200)
                    .frame(width:width,height:width*1240/1200)
                    .position(x:geo.size.width/2,y:geo.size.height/2)
            }
        }.accessibilityAddTraits(.isModal).buttonStyle(.plain)
    }
    private var keyBadge:some View {
        HomeSquircle().fill(paper).overlay(HomeSquircle().stroke(ink,lineWidth:10))
            .overlay {
                Canvas { context,size in
                    var c=context;c.scaleBy(x:size.width/40,y:size.height/40)
                    c.fill(Path(ellipseIn:CGRect(x:10,y:5,width:14,height:14)),with:.color(ink))
                    c.fill(Path(roundedRect:CGRect(x:5,y:22,width:25,height:13),cornerRadius:7),with:.color(ink))
                    c.fill(Path(ellipseIn:CGRect(x:21,y:21,width:17,height:17)),with:.color(paper))
                    c.fill(Path(ellipseIn:CGRect(x:23,y:23,width:13,height:13)),with:.color(ink))
                    var key=Path();key.move(to:CGPoint(x:27,y:31));key.addLine(to:CGPoint(x:19,y:38))
                    key.addLine(to:CGPoint(x:19,y:40));key.addLine(to:CGPoint(x:25,y:40))
                    key.addLine(to:CGPoint(x:25,y:37));key.addLine(to:CGPoint(x:28,y:37));key.addLine(to:CGPoint(x:28,y:34));key.closeSubpath()
                    c.fill(key,with:.color(ink));c.fill(Path(ellipseIn:CGRect(x:31,y:25,width:2.5,height:2.5)),with:.color(paper))
                }.padding(16)
            }
    }
}
