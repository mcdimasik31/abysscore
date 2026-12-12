# Компоненты VPN

AmneziaWG подключён исходниками через Git submodule, без загрузки непроверенных AAR.

| Компонент | Закреплённая ревизия | Лицензия |
|---|---|---|
| amnezia-vpn/amneziawg-android | ff15093bf3856fea0947923474870b86efb682f0 | Apache-2.0 |
| amnezia-vpn/amneziawg-apple | 3bca528aca844bbe6b665d8ab5c6724cd261fd54 | MIT |

Нативные библиотеки собираются из исходников, Go-движок AmneziaWG 3.1 берётся
из go.mod/go.sum соответствующего компонента. Android использует только GoBackend,
а не root/WgQuickBackend. Apple-мост собирается только из api-apple.go: Xray не используется.

Скрипты сборки применяют upstream-патч часов Go, учитывающий сон устройства.
Системная установка Go не меняется. Лицензии используемых Go-модулей и обоих
upstream-проектов включаются в THIRD_PARTY_NOTICES.txt внутри клиентов.

После клонирования: `git submodule update --init`.
Инструкции сборки VPN см. в docs/vpn-integration.md.
