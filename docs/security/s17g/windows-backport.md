# Windows Security Backport, план S17G

Windows-ветки и NF-Box Desktop сохранены в исходном состоянии.

| Ветка | Проверенный HEAD | CI |
| --- | --- | --- |
| experiment/nf-core-windows | c24b3c8cb46c40670ed9a8b301a3bcfac06d9573 | [49531410220](https://github.com/niedigger4237/NieFigger-Core/actions/runs/49531410220), failure |
| experiment/nf-core-masque-windows | f04b2df0934b6f912e7d772ebf90de96e8d00d53 | [49566176814](https://github.com/niedigger4237/NieFigger-Core/actions/runs/49566176814), failure |
| Отдельная проверка Wintun на прежнем HEAD | 50f2e978 | [49531361223](https://github.com/niedigger4237/NieFigger-Core/actions/runs/49531361223), success |

На обоих текущих HEAD упали Native Windows Auto Select and XHTTP regressions и Native Windows DNS cache runtime baseline. Для точного диагноза нужна повторная базовая проверка. В истории DNS документированы отказы определения физического underlay, условия фикстур и наблюдатели LUID, маршрутов и соседей.

Оба go.mod используют Go 1.26.4 и исходные версии восьми модулей S17. Локальные replace для sing-tun, WireGuard и uTLS и Windows source overlay нужно сохранить. Wintun Go wrapper закреплён на 0fa3db229ce2. Скрипт build.ps1 выпускает amd64 с узким набором тегов. Существующие Wintun workflow и fixtures покрывают WFP dynamic session, маршруты, DNS, откат сессии и SYSTEM/MIXED. MASQUE-ветка добавляет M1–M5, включая lifecycle, credentials и fallback.

## Порядок

1. После разрешения создать audit/nf-core-windows-security-backport от c24b3c8c. Для MASQUE вести отдельный перенос от f04b2df0. Проверить исходные HEAD на одинаковых Windows runners, зафиксировать отличия среды и сбои до обновления.
2. Перенести **30a782fa3f9015aa2780a39d0187c4f85127460b** на уровне go.mod, go.sum и Windows setup. Выбрать **Go 1.26.12**, последний патч проверенной ветки 1.26 в официальном списке. Сверить build.ps1, nf-core-windows.yml и nf-core-windows-wintun.yml, включая ограничения версии и кеши. Генерировать go.sum через Go и выполнять go mod verify.
3. Целевые версии S17: brotli 1.2.7, chi/v5 5.5.0, DHCP c76316d4aa82, compress 1.20.2, x/crypto 0.60.0, x/mod 0.42.0, x/net 0.64.0, grpc 1.83.2. Пересчитать MVS для обеих веток. Учитывать подтверждённые в S17G обновления для тех профилей, где зависимости используются.
4. Из **ba174ab6251602bf59d49986a72c82fcfa0bada6** переносить только нужные для vet изменения отладочного пути после проверки Windows-семантики. **1d8e6b7584e1e96fbdeb797679c51bdd8b23f8be** относится к Linux batch read и привилегированному Linux CI. **9eb032cc63125a0affbd937f269d2e1ef2ad78d5** — тестовый перенос Sudoku для полного набора при совпадении контракта.
5. В MASQUE-ветке вручную сопоставить .github/workflows/nf-masque-m1.yml, protocol/masque и transport/masque. В обеих ветках проверить семантические пересечения в go.mod, go.sum, build.ps1 и Windows packaging. Механический merge Android/Linux-ветки затронет Windows-реализацию M1–M5.

## Контроль и откат

| Уровень | Критерий |
| --- | --- |
| Toolchain | go version, go mod verify, полный vet/test, race на поддерживаемых наборах, OSV по MVS и govulncheck с фактическими тегами и готовым exe. |
| Windows amd64 | Версия Go, Go modules, PE, DLL, импорты, SHA-256, запуск и loopback smoke. Arm64 отдельно при наличии полного пакета. |
| Wintun/WFP | Происхождение и хеш Wintun DLL, WFP dynamic session, аварийное закрытие и восстановление фильтров, маршрутов и интерфейса. Проверка SYSTEM/MIXED и rollback на Windows runner. |
| Сеть | Listener bind, IPv4/IPv6, LUID, смена underlay, DNS policy, recovery, suspend/resume, network monitor, MASQUE H2/H3/Auto на второй ветке. |
| Persistent DNS | Холодный запуск, приватное NTFS-хранилище, reparse/неверный владелец и отказ без повреждения, блокировки, restart, handover, invalidation scope. |
| Откат | Хеши прежнего exe/zip/DLL и атомарная замена пакета. При сбое вернуть весь пакет, затем сверить маршруты, WFP и DNS. Резервная копия базы отдельно от отката бинарника. |

NF-Box Desktop на 65f6317cd390bef7b0f4107651dcd479b88af8b8 — UI-прототип без сетевого backend и pin NF Core. Будущая интеграция должна отдельно закрепить потребляемый ABI, доверенную поставку DLL и сценарии отката.
