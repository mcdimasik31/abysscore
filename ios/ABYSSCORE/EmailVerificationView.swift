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
        return ZStack(alignment:.top) {
            HomeSquircle().fill(paper).frame(height:1235*s).offset(y:125*s)
            VStack(spacing:0) {
                ZStack {
                    HomeSquircle().fill(ink)
                    HomeSquircle().stroke(paper,lineWidth:8*s)
                    Image(systemName:"checkmark.shield.fill").font(.system(size:170*s)).foregroundStyle(paper)
                }.frame(width:244*s,height:244*s).accessibilityHidden(true)
                Text("Введите код").font(.manrope(size:94*s,weight:.bold))
                    .lineLimit(1).minimumScaleFactor(0.8)
                    .accessibilityAddTraits(.isHeader).padding(.top,110*s)
                otp(scale:s).frame(height:145*s).padding(.top,50*s)
                Text("Код отправлен на указанную почту.").multilineTextAlignment(.center)
                    .font(.manrope(size:42*s)).foregroundStyle(dark ? Color(white:0.25):Color(white:0.75))
                    .padding(.top,30*s)
                TimelineView(.periodic(from:.now,by:1)) { _ in
                    let seconds=max(0,Int(deadline-ProcessInfo.processInfo.systemUptime))
                    Text(seconds>0 ? String(format:"Действует ещё %02d:%02d",seconds/60,seconds%60) : "Код истёк. Повторите регистрацию.")
                        .font(.manrope(size:40*s)).foregroundStyle(dark ? Color(white:0.25):Color(white:0.75))
                }.padding(.top,12*s)
                Button(action:confirm) {
                    Text(busy ? "Подождите…" : "Подтвердить").font(.manrope(size:57*s,weight:.bold))
                        .foregroundStyle(paper).lineLimit(1).minimumScaleFactor(0.7).frame(width:450*s,height:max(44,153*s),alignment:.center)
                        .background(ink,in:HomeSquircle())
                }.accessibilityLabel("Подтвердить почту").padding(.top,58*s).disabled(busy)
                Button("Отменить регистрацию",action:cancel)
                    .font(.manrope(size:55*s,weight:.bold)).frame(minHeight:44)
                    .padding(.top,20*s).disabled(busy)
                TimelineView(.periodic(from:.now,by:1)) { _ in
                    let now=ProcessInfo.processInfo.systemUptime
                    let wait=max(0,Int(ceil(deadline-840-now)))
                    Button(now>=deadline ? "Код истёк" : wait>0 ? "Отправить код через \(wait) с" : "Отправить код повторно",action:resend)
                        .font(.manrope(size:43*s,weight:.semibold)).frame(minHeight:44)
                        .disabled(busy || wait>0 || now>=deadline)
                        .opacity(busy || wait>0 || now>=deadline ? 0.55:1)
                }
                Text(notice).font(.manrope(size:max(11,28*s))).multilineTextAlignment(.center)
                    .padding(.horizontal,15).padding(.top,10)
                    .accessibilityLabel(notice)
            }
        }.frame(width:width,height:max(1360*s,440)).foregroundStyle(ink).buttonStyle(.plain)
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
                    if index==3 {Text("−").font(.manrope(size:70*s)).frame(width:66*s)}
                    Text(index<code.count ? String(Array(code)[index]):String(index+1))
                        .font(.manrope(size:96*s,weight:.bold))
                        .foregroundStyle(index<code.count ? paper:(dark ? Color(white:0.4):Color(white:0.66)))
                        .frame(width:138*s,height:138*s).background(ink,in:HomeSquircle())
                }
            }.allowsHitTesting(false).accessibilityHidden(true)
        }.frame(width:950*s).contentShape(Rectangle()).onTapGesture {focused=true}
    }
}
