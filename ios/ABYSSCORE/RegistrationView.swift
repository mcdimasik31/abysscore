import SwiftUI

struct RegistrationView: View {
    @Environment(\.colorScheme) private var colorScheme
    @AppStorage("appearance") private var appearance = "system"
    @State private var challenge: RegistrationChallenge?
    @State private var code = ""
    @State private var verificationNotice = ""
    @State private var previewVerification = false
    @State private var showVpn = false
    @State private var showHomePreviews = false
    @State private var showPasswordRecovery = false
    @State private var email = ""
    @State private var username = ""
    @State private var password = ""
    @State private var login = false
    @State private var otpRequired=false
    @State private var otp=""
    @State private var restoring=true
    @State private var busy = false
    @State private var notice = ""
    @State private var session: AuthReply?
    @State private var action: Task<Void, Never>?
    @FocusState private var focus: Field?
    private enum Field { case email, username, password }
    private var dark: Bool { colorScheme == .dark }
    private var ink: Color { dark ? .white : .black }
    private var paper: Color { dark ? .black : .white }
    private var fieldColor: Color { dark ? Color(white: 0.2) : Color(white: 0.85) }

    var body: some View {
        Group {
            if restoring {
                ProgressView().tint(ink).frame(maxWidth:.infinity,maxHeight:.infinity).background(paper)
            } else if let current = session {
                HomeView(session: current) { session=nil;password="";notice="";login=true }
            } else {
                ZStack {
                    authenticationBody.blur(radius:challenge == nil ? 0:14)
                        .disabled(challenge != nil).accessibilityHidden(challenge != nil)
                    if let pending=challenge {
                        EmailVerificationView(dark:dark,code:$code,notice:verificationNotice,busy:busy,deadline:pending.deadline,
                            confirm:{verify()},cancel:{cancelRegistration()},resend:{resendCode()})
                    }
                }
            }
        }
        .task {
            guard restoring else {return}
            #if DEBUG
            if ProcessInfo.processInfo.arguments.contains("--email-preview") || ProcessInfo.processInfo.arguments.contains("--auth-preview") {restoring=false;return}
            #endif
            session=await AuthApi.restored();restoring=false
        }
        .onAppear {
            #if DEBUG
            if ProcessInfo.processInfo.arguments.contains("--auth-preview") {
                appearance=ProcessInfo.processInfo.arguments.contains("--dark") ? "dark":"light"
                login=ProcessInfo.processInfo.arguments.contains("--login")
            }
            if ProcessInfo.processInfo.arguments.contains("--email-preview") {
                appearance=ProcessInfo.processInfo.arguments.contains("--dark") ? "dark":"light"
                previewVerification=true;code="";verificationNotice=""
                challenge=RegistrationChallenge(verificationId:"",deadline:ProcessInfo.processInfo.systemUptime+900)
            }
            #endif
        }
    }
    private var authenticationBody: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(spacing: 0) {
                    header
                    form
                        .frame(width: min(380, max(0, geometry.size.width - 40), max(280, geometry.size.width * 0.82)))
                        .disabled(busy).padding(.bottom, 32)
                }.padding(.top, 12)
            }.scrollDismissesKeyboard(.interactively)
        }
        .background(paper).foregroundStyle(ink).buttonStyle(.plain)
        .textInputAutocapitalization(.never).autocorrectionDisabled()
        .onDisappear { action?.cancel() }
        .sheet(isPresented: $showVpn) { VpnDiagnosticsView() }
        #if DEBUG
        .sheet(isPresented: $showHomePreviews) { HomePreviewGallery() }
        #endif
        .alert("Восстановление пароля", isPresented: $showPasswordRecovery) {
            Button("Понятно", role: .cancel) { }
        } message: {
            Text("Восстановление пароля по email пока недоступно.")
        }
    }
    private var header: some View {
        VStack(spacing: 0) {
            HStack {
                Spacer()
                Button { appearance = dark ? "light" : "dark" } label: {
                    Image(systemName: dark ? "sun.max.fill" : "moon.fill")
                        .font(.system(size: 28)).frame(width: 48, height: 48)
                }
                .accessibilityLabel(dark ? "Включить светлую тему" : "Включить тёмную тему")
                .disabled(busy)
            }.padding(.horizontal, 16)
            Color.clear.frame(height: 24)
            LogoMark(color: ink).frame(width: 110, height: 85)
            Text(session != nil ? "ABYSSCORE" : login ? "АВТОРИЗАЦИЯ" : "РЕГИСТРАЦИЯ")
                .font(.manrope(size: 26, weight: .bold))
                .lineLimit(1).minimumScaleFactor(0.8).padding(.horizontal, 20)
                .frame(minHeight: 48).padding(.top, 12)
                .accessibilityAddTraits(.isHeader)
            Color.clear.frame(height: 24)
        }
    }
    private var form: some View {
        VStack(spacing: 0) {
            if !notice.isEmpty {
                Text(notice).font(.manrope(size: 14))
                    .multilineTextAlignment(.center).padding(.bottom, 12)
            }
            if let current = session {
                Text("Здравствуйте, \(current.user.username)").font(.manrope(size: 20, weight: .bold))
                Text("Вы вошли в аккаунт").padding(.top, 8)
                submitButton("Выйти") { logout() }.padding(.top, 24)
            } else {
                inputFields
            }
            #if DEBUG
            Button("Проверить VPN") { showVpn = true }
                .frame(minHeight: 48).padding(.top, 24)
            Button("Предпросмотр главной") { showHomePreviews=true }.frame(minHeight:48)
            Button("Предпросмотр подтверждения почты") {
                previewVerification=true;code="";verificationNotice=""
                challenge=RegistrationChallenge(verificationId:"",deadline:ProcessInfo.processInfo.systemUptime+900)
            }.frame(minHeight:48)
            #endif
        }
    }
    private var inputFields: some View {
        VStack(spacing: 0) {
            if !login {
                fieldLabel("Укажите email", symbol: "envelope.fill")
                TextField("Укажите почту", text: $email)
                    .keyboardType(.emailAddress).textContentType(.emailAddress)
                    .focused($focus, equals: .email).submitLabel(.next)
                    .onSubmit { focus = .username }
                    .modifier(AuthFieldStyle(paper: fieldColor, ink: ink, compact: login))
            }
            fieldLabel(login ? "Логин" : "Придумайте логин", symbol: "person.fill")
            TextField(login ? "Укажите свой логин или email" : "Укажите желаемый логин", text: $username)
                .keyboardType(login ? .emailAddress : .asciiCapable)
                .textContentType(.username).focused($focus, equals: .username)
                .submitLabel(.next).onSubmit { focus = .password }
                .modifier(AuthFieldStyle(paper: fieldColor, ink: ink, compact: login))
            fieldLabel(login ? "Пароль" : "Придумайте пароль", symbol: "lock.fill")
            SecureField(login ? "Введите свой пароль" : "Укажите пароль от 8 символов", text: $password)
                .textContentType(login ? .password : .newPassword)
                .focused($focus, equals: .password).submitLabel(.go)
                .onSubmit { submit() }
                .modifier(AuthFieldStyle(paper: fieldColor, ink: ink, compact: login))
            if login && otpRequired {
                fieldLabel("Код аутентификатора",symbol:"checkmark.shield.fill")
                TextField("6 цифр",text:$otp)
                    .keyboardType(.numberPad).textContentType(.oneTimeCode)
                    .onChange(of:otp) {value in otp=String(value.filter { $0.isASCII && $0.isNumber }.prefix(6))}
                    .modifier(AuthFieldStyle(paper:fieldColor,ink:ink,compact:login))
            }
            if login {
                HStack(alignment: .center, spacing: 8) {
                    Button { showPasswordRecovery = true } label: {
                        Text("Забыли пароль?").multilineTextAlignment(.leading)
                            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                            .contentShape(Rectangle())
                    }
                    Button { switchMode() } label: {
                        Text("Создать аккаунт").multilineTextAlignment(.trailing)
                            .frame(maxWidth: .infinity, minHeight: 44, alignment: .trailing)
                            .contentShape(Rectangle())
                    }
                }.font(.manrope(size: 14))
            } else {
                Button("Уже есть аккаунт?") { switchMode() }
                    .font(.manrope(size: 15)).frame(minHeight: 48)
            }
            submitButton(busy ? "Подождите…" : login ? "Войти" : "Создать") { submit() }
                .padding(.top, login ? 0 : 16)
        }
    }
    private func switchMode() {
        guard !busy else { return }
        if login && username.contains("@") {
            email = username.trimmingCharacters(in: .whitespacesAndNewlines); username = ""
        }
        login.toggle(); password = "";otp="";otpRequired=false;notice = "";focus = nil
    }
    private func fieldLabel(_ title: String, symbol: String) -> some View {
        HStack(spacing: 14) {
            Image(systemName: symbol).font(.system(size: 18, weight: .bold))
                .foregroundStyle(paper).frame(width: 30, height: 30)
                .background(ink, in: RoundedRectangle(cornerRadius: 8)).accessibilityHidden(true)
            Text(title).font(.manrope(size: 17))
            Spacer(minLength: 0)
        }.frame(minHeight: 40)
    }
    private func submitButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title).font(.manrope(size: 18, weight: .bold))
                .foregroundStyle(paper).padding(.horizontal, 16).frame(minHeight: 48)
                .background(ink, in: RoundedRectangle(cornerRadius: 13))
        }.disabled(busy)
    }
    private func submit() {
        guard !busy else { return }
        let user = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let mail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let count = password.unicodeScalars.count
        if !login && (mail.count > 254 || mail.range(of: "^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$", options: .regularExpression) == nil) {
            notice = "Укажите корректный email."; return
        }
        if (!login && user.range(of: "^[A-Za-z0-9_]{3,32}$", options: .regularExpression) == nil) ||
            (login && user.isEmpty) {
            notice = login ? "Укажите email или логин." : "Логин: 3–32 латинские буквы, цифры или подчёркивание."; return
        }
        guard count >= (login ? 1 : 8) && password.utf8.count <= 256 else {
            notice = "Пароль: от 8 символов, максимум 256 байт."; return
        }
        focus = nil; busy = true; notice = ""
        let wasLogin = login
        if login && otpRequired && otp.count != 6 { notice="Введите код аутентификатора из 6 цифр.";return }
        var values = login ? ["identifier": user, "password": password] :
            ["email": mail, "username": user, "password": password]
        if login && otpRequired {values["otp"]=otp}
        action = Task { @MainActor in
            defer { busy = false }
            do {
                if wasLogin {
                    let reply=try await AuthApi.submit(login:true,values:values)
                    try Task.checkCancellation();password="";otp="";session=reply
                } else {
                    let pending=try await AuthApi.register(values:values)
                    try Task.checkCancellation();password="";code="";verificationNotice="";challenge=pending
                }
            } catch is CancellationError {
            } catch {
                if !Task.isCancelled {
                    if let failure=error as? AuthError,["otp_required","invalid_otp"].contains(failure.code ?? "") {otpRequired=true;otp=""}
                    notice = (error as? AuthError)?.localizedDescription ??
                        "Не удалось связаться с сервером. Попробуйте позже."
                }
            }
        }
    }
    private func verify() {
        guard !busy,let pending=challenge else {return}
        guard !previewVerification else {verificationNotice="Предпросмотр. Письмо не отправляется.";return}
        guard code.count==6 else {verificationNotice="Введите код из 6 цифр.";return}
        guard ProcessInfo.processInfo.systemUptime<pending.deadline else {verificationNotice="Код истёк. Повторите регистрацию.";return}
        focus=nil;busy=true;verificationNotice=""
        let value=code
        action=Task { @MainActor in
            defer {busy=false}
            do {
                let reply=try await AuthApi.verify(pending.verificationId,code:value)
                try Task.checkCancellation();code="";challenge=nil;session=reply
            } catch {
                if !Task.isCancelled {verificationNotice=(error as? AuthError)?.localizedDescription ?? "Нет связи с сервером. Попробуйте ещё раз."}
            }
        }
    }
    private func resendCode() {
        guard !busy,let pending=challenge else {return}
        guard !previewVerification else {verificationNotice="Предпросмотр. Письмо не отправляется.";return}
        let now=ProcessInfo.processInfo.systemUptime
        guard now>=pending.deadline-840,now<pending.deadline else {return}
        busy=true;verificationNotice=""
        action=Task { @MainActor in
            defer {busy=false}
            do {
                let next=try await AuthApi.resend(pending.verificationId)
                try Task.checkCancellation();challenge=next;code="";verificationNotice="Новый код отправлен."
            } catch {
                if !Task.isCancelled {verificationNotice=(error as? AuthError)?.localizedDescription ?? "Нет связи с сервером. Попробуйте ещё раз."}
            }
        }
    }
    private func cancelRegistration() {
        guard !busy,let pending=challenge else {return}
        if previewVerification {challenge=nil;previewVerification=false;code="";return}
        busy=true;verificationNotice=""
        action=Task { @MainActor in
            defer {busy=false}
            do {
                try await AuthApi.cancel(pending.verificationId)
                try Task.checkCancellation();challenge=nil;code="";password="";notice="Регистрация отменена."
            } catch {
                if !Task.isCancelled {verificationNotice=(error as? AuthError)?.localizedDescription ?? "Нет связи с сервером. Повторите отмену."}
            }
        }
    }
    private func logout() {
        guard !busy, let token = session?.token else { return }
        busy = true; notice = ""
        action = Task { @MainActor in
            defer { busy = false }
            do {
                try await AuthApi.logout(token: token)
                try Task.checkCancellation()
                session = nil; password = ""
            } catch {
                if !Task.isCancelled { notice = "Не удалось выйти. Попробуйте позже." }
            }
        }
    }
}
private struct AuthFieldStyle: ViewModifier {
    let paper: Color
    let ink: Color
    let compact: Bool
    func body(content: Content) -> some View {
        content.font(.manrope(size: 14)).foregroundStyle(ink)
            .padding(.horizontal, 12).padding(.vertical, 8).frame(minHeight: 48, alignment: .center)
            .background(paper, in: RoundedRectangle(cornerRadius: 14))
            .padding(.top, 6).padding(.bottom, 10)
    }
}
private struct LogoMark: View {
    let color: Color
    var body: some View {
        Canvas { context, size in
            context.scaleBy(x: size.width / 601, y: size.height / 463)
            context.translateBy(x: -276, y: -662)
            context.fill(StartupLogo.path, with: .color(color))
        }.accessibilityHidden(true)
    }
}
