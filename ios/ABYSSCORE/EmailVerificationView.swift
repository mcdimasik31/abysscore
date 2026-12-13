import SwiftUI

struct EmailVerificationView:View {
    let dark:Bool
    @Binding var code:String
    let notice:String
    let busy:Bool
    let deadline:TimeInterval
    let confirm:()->Void
    let cancel:()->Void
    let resend:()->Void
    @FocusState private var focused:Bool
    private var paper:Color {dark ? .white:.black}
    private var ink:Color {dark ? .black:.white}
    var body:some View {
        GeometryReader { geo in
            let width=min(geo.size.width*0.88,500)
            ScrollView {
                VStack(spacing:0) {
                    card(width:width)
                }.frame(maxWidth:.infinity,minHeight:geo.size.height)
            }.scrollDismissesKeyboard(.interactively)
        }
        .background(Color.black.opacity(0.001).contentShape(Rectangle()).onTapGesture {})
        .accessibilityAddTraits(.isModal)
    }
    private func card(width:CGFloat)->some View {
        let s=width/1200
        let confirmHeight=max(44,153*s)
        let confirmY=934.5*s
        let cancelY=max(1082.5*s,confirmY+confirmHeight/2+26)
        let resendY=max(1190*s,cancelY+48)
        let statusY=max(1305*s,resendY+44)
        let height=max(1360*s,statusY+28)
        return ZStack(alignment:.topLeading) {
            HomeSquircle().fill(paper).frame(width:width,height:height-125*s)
                .position(x:width/2,y:(height+125*s)/2)
            ZStack {
                HomeSquircle().fill(ink)
                HomeSquircle().stroke(paper,lineWidth:8*s)
                Image(systemName:"checkmark.shield.fill").font(.system(size:170*s)).foregroundStyle(paper)
            }.frame(width:244*s,height:244*s).position(x:width/2,y:127.5*s).accessibilityHidden(true)
            Text("Введите код").font(.manropeFixed(size:94*s,weight:.bold))
                .lineLimit(1).minimumScaleFactor(0.8).frame(width:width*0.9)
                .position(x:width/2,y:405*s).accessibilityAddTraits(.isHeader)
            otp(scale:s).frame(height:145*s).position(x:width/2,y:582*s)
            Text("Код отправлен на указанную почту.")
                .font(.manropeFixed(size:42*s)).lineLimit(1).minimumScaleFactor(0.8)
                .foregroundStyle(dark ? Color(white:0.25):Color(white:0.75))
                .frame(width:width*0.9).position(x:width/2,y:716*s)
            TimelineView(.periodic(from:.now,by:1)) { _ in
                let seconds=max(0,Int(deadline-ProcessInfo.processInfo.systemUptime))
                Text(seconds>0 ? String(format:"Действует ещё %02d:%02d",seconds/60,seconds%60) : "Код истёк. Повторите регистрацию.")
                    .font(.manropeFixed(size:40*s)).lineLimit(1).minimumScaleFactor(0.8)
                    .foregroundStyle(dark ? Color(white:0.25):Color(white:0.75))
            }.frame(width:width*0.9).position(x:width/2,y:774*s)
            Button(action:confirm) {
                Text(busy ? "Подождите…" : "Подтвердить").font(.manropeFixed(size:57*s,weight:.bold))
                    .foregroundStyle(paper).lineLimit(1).minimumScaleFactor(0.7)
                    .frame(width:450*s,height:confirmHeight,alignment:.center)
                    .background(ink,in:HomeSquircle())
            }.accessibilityLabel("Подтвердить почту").disabled(busy)
                .position(x:width/2,y:confirmY)
            Button("Отменить регистрацию",action:cancel)
                .font(.manropeFixed(size:55*s,weight:.bold)).frame(minHeight:44)
                .disabled(busy).position(x:width/2,y:cancelY)
            TimelineView(.periodic(from:.now,by:1)) { _ in
                let now=ProcessInfo.processInfo.systemUptime
                let wait=max(0,Int(ceil(deadline-840-now)))
                Button(now>=deadline ? "Код истёк" : wait>0 ? "Отправить код через \(wait) с" : "Отправить код повторно",action:resend)
                    .font(.manropeFixed(size:43*s,weight:.semibold)).frame(minHeight:44)
                    .disabled(busy || wait>0 || now>=deadline)
                    .opacity(busy || wait>0 || now>=deadline ? 0.55:1)
            }.position(x:width/2,y:resendY)
            Text(notice).font(.manropeFixed(size:max(11,28*s))).multilineTextAlignment(.center)
                .lineLimit(2).minimumScaleFactor(0.8).frame(width:width*0.9)
                .position(x:width/2,y:statusY).accessibilityLabel(notice)
        }.frame(width:width,height:height).foregroundStyle(ink).buttonStyle(.plain)
    }
    private func otp(scale s:CGFloat)->some View {
        ZStack {
            TextField("",text:$code).keyboardType(.numberPad).textContentType(.oneTimeCode)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
                .foregroundStyle(.clear).tint(.clear).focused($focused)
                .accessibilityLabel("Код подтверждения почты из 6 цифр")
                .onChange(of:code) { value in code=String(value.filter { $0.isASCII && $0.isNumber }.prefix(6)) }
                .disabled(busy)
            HStack(spacing:9*s) {
                ForEach(0..<6) { index in
                    if index==3 {Text("−").font(.manropeFixed(size:70*s)).frame(width:66*s)}
                    Text(index<code.count ? String(Array(code)[index]):String(index+1))
                        .font(.manropeFixed(size:96*s,weight:.bold))
                        .foregroundStyle(index<code.count ? paper:(dark ? Color(white:0.4):Color(white:0.66)))
                        .frame(width:138*s,height:138*s).background(ink,in:HomeSquircle())
                }
            }.allowsHitTesting(false).accessibilityHidden(true)
        }.frame(width:950*s).contentShape(Rectangle()).onTapGesture {focused=true}
    }
}
