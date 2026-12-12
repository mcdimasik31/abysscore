import SwiftUI

struct RegistrationView: View {
    @Environment(\.colorScheme) private var colorScheme
    @AppStorage("appearance") private var appearance = "system"
    @State private var email = ""
    @State private var username = ""
    @State private var password = ""
    @State private var login = false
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
        GeometryReader { geometry in
            ScrollView {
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
                    Color.clear.frame(height: 30)
                    LogoMark(color: ink).frame(width: 110, height: 85)
                    Text(session != nil ? "ABYSSCORE" : login ? "ВХОД" : "РЕГИСТРАЦИЯ")
                        .font(.system(size: 26, weight: .bold)).frame(height: 64)
                        .accessibilityAddTraits(.isHeader)
                    Color.clear.frame(height: 24)
                    VStack(spacing: 0) {
                        if !notice.isEmpty {
                            Text(notice).font(.system(size: 14))
                                .multilineTextAlignment(.center).padding(.bottom, 12)
                        }
                        if let session = session {
                            Text("Здравствуйте, \(session.user.username)").font(.title3.bold())
                            Text("Вы вошли в аккаунт").padding(.top, 8)
                            submitButton("Выйти") { logout() }.padding(.top, 24)
                        } else {
                            if !login {
                                fieldLabel("Укажите email", symbol: "envelope.fill")
                                TextField("Укажите почту", text: $email)
                                    .keyboardType(.emailAddress).textContentType(.emailAddress)
                                    .focused($focus, equals: .email).submitLabel(.next)
                                    .onSubmit { focus = .username }
                                    .modifier(AuthFieldStyle(paper: fieldColor, ink: ink))
                            }
                            fieldLabel(login ? "Email или логин" : "Придумайте логин", symbol: "person.fill")
                            TextField(login ? "Укажите email или логин" : "Укажите желаемый логин", text: $username)
                                .textContentType(.username).focused($focus, equals: .username)
                                .submitLabel(.next).onSubmit { focus = .password }
                                .modifier(AuthFieldStyle(paper: fieldColor, ink: ink))
                            fieldLabel(login ? "Введите пароль" : "Придумайте пароль", symbol: "lock.fill")
                            SecureField(login ? "Укажите пароль" : "Укажите пароль от 8 символов", text: $password)
                                .textContentType(login ? .password : .newPassword)
                                .focused($focus, equals: .password).submitLabel(.go)
                                .onSubmit { submit() }
                                .modifier(AuthFieldStyle(paper: fieldColor, ink: ink))
                            Button(login ? "Создать аккаунт" : "Уже есть аккаунт?") {
                                login.toggle(); password = ""; notice = ""; focus = nil
                            }.font(.system(size: 15)).frame(minHeight: 48)
                            submitButton(busy ? "Подождите…" : login ? "Войти" : "Создать") { submit() }
                                .padding(.top, 16)
                        }
                    }
                    .frame(width: min(380, max(240, geometry.size.width * 0.67)))
                    .disabled(busy).padding(.bottom, 32)
                }.padding(.top, 12)
            }.scrollDismissesKeyboard(.interactively)
        }
        .background(paper).foregroundStyle(ink).buttonStyle(.plain)
        .textInputAutocapitalization(.never).autocorrectionDisabled()
        .onDisappear { action?.cancel() }
    }
    private func fieldLabel(_ title: String, symbol: String) -> some View {
        HStack(spacing: 14) {
            Image(systemName: symbol).font(.system(size: 18, weight: .bold))
                .foregroundStyle(paper).frame(width: 30, height: 30)
                .background(ink, in: RoundedRectangle(cornerRadius: 8)).accessibilityHidden(true)
            Text(title).font(.system(size: 17))
            Spacer(minLength: 0)
        }.frame(minHeight: 40)
    }
    private func submitButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title).font(.system(size: 20, weight: .bold))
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
        if (!login && user.range(of: "^[A-Za-z0-9]{4,24}$", options: .regularExpression) == nil) ||
            (login && user.isEmpty) {
            notice = login ? "Укажите email или логин." : "Логин: от 4 до 24 латинских букв или цифр."; return
        }
        guard count >= (login ? 1 : 8) && count <= 128 else {
            notice = "Пароль: от 8 до 128 символов."; return
        }
        focus = nil; busy = true; notice = ""
        let wasLogin = login
        let values = login ? ["identifier": user, "password": password] :
            ["email": mail, "username": user, "password": password]
        action = Task { @MainActor in
            defer { busy = false }
            do {
                let reply = try await AuthApi.submit(login: wasLogin, values: values)
                try Task.checkCancellation()
                password = ""
                if wasLogin { session = reply }
                else { login = true; notice = "Аккаунт создан. Теперь войдите." }
            } catch is CancellationError {
            } catch {
                if !Task.isCancelled {
                    notice = (error as? AuthError)?.localizedDescription ??
                        "Не удалось связаться с сервером. Попробуйте позже."
                }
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
    func body(content: Content) -> some View {
        content.font(.system(size: 14)).foregroundStyle(ink)
            .padding(.horizontal, 10).frame(minHeight: 48)
            .background(paper, in: RoundedRectangle(cornerRadius: 14))
            .padding(.top, 8).padding(.bottom, 10)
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
