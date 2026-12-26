# S17G — итог статического security-аудита

- [Происхождение Cronet и границы аудита](cronet.md)
- [Хеши всех нативных архивов и DLL поставщика](cronet-artifacts.json)
- [Триаж CVE M154](cronet-cve-triage.json)
- [OSV и матрица до изменений S17G](osv-s17f.json)
- [OSV и матрица после обновления зависимостей](osv-s17g.json)
- [План Windows Security Backport](windows-backport.md)

| OSV | S17F | S17G |
| --- | ---: | ---: |
| Идентификаторы с алиасами | 135 | 108 |
| Уникальные алиас-группы | 79 | 64 |
| Модули с совпадениями | 35 | 30 |
| Confirmed reachable | 23 | 0 |
| Potentially reachable | 6 | 0 |
| Present but unreachable в проверенных профилях | 1 | 1 |
| Not linked | 82 | 84 |
| Test-only | 23 | 23 |
| Build-time only, Unsupported configuration, Fixed in fork, False positive, Unknown | 0 | 0 |

Шесть минимальных обновлений для подтверждённых путей в опциональных сборках: gobwas/ws 1.5.0, go-jose/v4 4.1.6, pgx/v5 5.9.2, pion/dtls/v3 3.1.14, pion/stun/v3 3.1.5 и pkg/sftp 1.13.13. MVS также повысил testify до 1.12.1 и добавил pion/transport/v5 5.0.0. Контракты и extended replace сохранены. GO-2026-7150 остаётся на уровне модуля: уязвимый пакет wsflate отсутствует в обследованных runtime графах. pgx/v4 остаётся только в несвязанной части графа, даже после исправления совпадения для pgx/v5. Из-за алиасов число записей не равно числу уникальных CVE.

Основание для Confirmed reachable — статическая цепочка stock govulncheck по заявленному build profile. Это не динамическое доказательство и не оценка условий эксплуатации. Отдельные исходные запуски проверяли профили Sudoku/OpenConnect/Call, Cloudflared, Manager и Tailscale. В 14 готовых артефактах Android Hub и Android/Windows WP Toolkit модули с оставшимися совпадениями не наблюдались. Профили runtime и test перечислены в JSON. Для широких Linux-профилей admin_panel использован временный файл embed только для инвентаризации Go-пакетов. FreeBSD с Naive исключён из успешных профилей из-за build constraints, отдельный FreeBSD release не проверен. Факт отсутствия пакетов относится к указанным конфигурациям. Динамическая загрузка, экспорт из C/C++ и нестандартные теги требуют отдельного доказательства.

Анализ оставил Cronet и отдельные Windows-порты на прежних ревизиях. Списки CVE и SHA-256 поставщика привязаны к артефактам S17E/S17F. CRONET/C++ вне охвата Go scanner.
