# ABYSSCORE

VPN-приложение для **Android и iOS** с собственным VPS и протоколом AmneziaWG.

## Состояние

Начальный каркас 0.1.0: два нативных приложения и автоматическая проверка сборок.
Добавлен [экран запуска](docs/startup-screen.md) по светлому и тёмному макетам. Добавлены [регистрация и вход](docs/registration.md), а также [собственный API и PostgreSQL](backend/README.md). Подключение VPN пока не реализовано.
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

## Следующий этап

1. Сверить экраны с исходной графикой; настроить домен, HTTPS и развёртывание API.
2. Зафиксировать версии Android- и Apple-модулей AmneziaWG с поддержкой 3.1, проверить лицензии и сборку.
3. Реализовать импорт и защищённое хранение личного профиля.
4. Подключить Android VpnService и iOS Network Extension.
5. Проверить реальный handshake, маршрутизацию, DNS, IPv6 и восстановление соединения на устройствах.

Подробнее: [архитектура](docs/architecture.md), [профили и ключи](docs/profiles.md).
