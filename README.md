# ABYSSCORE

VPN-приложение для **Android и iOS** с собственным VPS и протоколом AmneziaWG.

## Состояние

Начальный каркас 0.1.0: два нативных приложения и автоматическая проверка сборок.
Добавлен [экран запуска](docs/startup-screen.md) по светлому и тёмному макетам. Добавлены [регистрация и вход](docs/registration.md), а также [собственный API и PostgreSQL](backend/README.md). Подключены движки AmneziaWG для Android и iOS и [экран проверки VPN](docs/vpn-integration.md).
Добавлена [главная](docs/home-screen.md): обе темы, проверка подписки, окно покупки и задержка до сервера.
Реальный handshake с VPS ещё не проверен: нужен личный профиль устройства.
Приложения не содержат профилей, ключей или паролей и не меняют настройки сервера.

## Структура

- `android/` — Kotlin, Android 8.0+ (API 26).
- `ios/` — SwiftUI, iOS 16+, описание проекта XcodeGen.
- `backend/` — сервер регистрации/входа, PostgreSQL, конфигурация self hosting.
- `docs/` — архитектура, этапы разработки и правила работы с профилями.
- `.github/workflows/build.yml` — Android APK и сборка iOS для симулятора.

## Сборка

Android: JDK 17, Android SDK 35, Gradle 8.11.1.
Из папки `android`: `gradle :app:assembleDebug :app:lintDebug`.
Gradle Wrapper пока не добавлен; CI устанавливает фиксированную версию Gradle.

iOS: macOS, Xcode с iOS SDK и XcodeGen.
Из папки `ios`: `xcodegen generate`, затем открыть `ABYSSCORE.xcodeproj`.
Команда проверки: `xcodebuild -project ABYSSCORE.xcodeproj -scheme ABYSSCORE -configuration Debug -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build`.

В Actions доступен ручной запуск. Android-артефакт — отладочный APK технического каркаса.
Его подпись предназначена только для разработки и может меняться между CI-запусками.
iOS проверяется без подписи для симулятора. Установка на iPhone и TestFlight потребует настройки Apple Developer и подписания приложения и VPN-расширения.

## Подключение сервера

Действующий VPS обслуживает backend **SERVER PRO 0.9.9-rc.2** по адресу
**https://89.127.210.211:8443**. Его контракт использует accessToken/refreshToken
и отличается от раннего API в папке `backend/` этого репозитория.
[Текущее состояние и подключение почтового модуля](docs/server-deployment.md).
Почтовый модуль установлен, SMTP доставляет тестовые письма.
[Мобильный вход адаптирован к SERVER PRO](docs/mobile-server-pro.md): защищённое
хранение сессии, обновление токенов, MFA и реальная подписка.
Подтверждение регистрации включено на VPS; минимум пароля — 8 символов.
Реальная регистрация подтверждена владельцем и проверкой записи аккаунта на VPS: почта привязана и подтверждена, аккаунт активен.

## Следующий этап

1. Проверить сохранение сессии, ротацию токенов, выход и повторный вход на телефоне; синхронизировать исходники действующего SERVER PRO.
2. Проверить подключение AmneziaWG на реальных устройствах с индивидуальными профилями устройств.
3. Настроить подписанную iOS-сборку с Team/Network Extension/Keychain Group.
4. Подключить платёжный провайдер и адаптер выдачи/отзыва персональных VPN-профилей.
5. Проверить реальный handshake, маршрутизацию, DNS, IPv6 и восстановление соединения на устройствах.

Подробнее: [архитектура](docs/architecture.md), [профили и ключи](docs/profiles.md).

Подтверждение email: [код из 6 цифр, SMTP и автоматический вход](docs/email-verification.md).
