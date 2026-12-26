# S18C.6 — возможности outbound и обработка UDP

## Причина и сравнение с upstream

В тестировании S18C.5 на OnePlus 13 / Android 16 заявлено 1164 повторения `router: UDP is not supported by outbound: proxy` при Naive H2 и QUIC. Исходный журнал для отдельного пересчёта в рабочей области отсутствовал. Скорость H2 и QUIC в этих условиях могла различаться. Причина разницы не установлена.

До исправления `resolveOutbound` уже проверял `Network()` окончательного outbound или обнаруживал, что группа не смогла выбрать его для данной сети. При несовместимости маршрутизатор закрывал входящее соединение до вызова ConnectionManager. Не было ни незапланированного исходящего подключения, ни перехода к direct. Ошибка создавалась общим строковым типом, поэтому `RoutePacketConnectionEx` отправлял каждый штатный отказ как ERROR. Сравнение с sing-box v1.14.6 (`a713aee3058f97f3facc98e85244a3e73c82dca1`) и базовым extended v1.14.6-extended-2.7.4 (`ec8956ae07d2c0103b19d56b02f0c798e802a68b`) показало ту же классификацию в обоих снимках. NF Core дополнительно разрешает per-connection Auto Select. [Upstream](https://github.com/SagerNet/sing-box/blob/a713aee3058f97f3facc98e85244a3e73c82dca1/route/route.go) · [Extended](https://github.com/shtorm-7/sing-box/blob/ec8956ae07d2c0103b19d56b02f0c798e802a68b/route/route.go)

Naive H2 и QUIC объявляют UDP приложений только при включённом UoT. Внешний QUIC является способом соединения с прокси. Этот параметр сам по себе не добавляет UDP в `Network()`.

## Исправление

- Типизировано несовпадение возможностей. Для UDP используется существующая семантика `RejectedError` и сохранён существующий путь закрытия входящего соединения. Проверка остаётся после пользовательских правил и определения конечного outbound, до фактического dial. Для Auto Select пустой UDP-пул с самого начала означает отсутствие возможности. Ошибки готовности и недоступности ранее допустимых участников остаются обычными ошибками.
- На один экземпляр Router допускается один WARN за 30 секунд для этого класса отказа, с количеством подавленных повторов с момента предыдущего сообщения. Отчёт появляется на следующем допущенном событии. Состояние фиксированного размера состоит из существующего token bucket `x/time/rate` и атомарного счётчика. Нет фонового таймера, таблицы адресов или сообщений с содержимым трафика. Диагностика включает причину и тег outbound. Логирование прочих ошибок сохранено.
- Существующие `hijack-dns`, TUN DNS, пользовательские правила для LAN и явные `reject`/ядровые `bypass` сохранены. Последний применяется только при явном выборе правила. Обычный выбор при отказе по возможности не повторяется через default/direct. Proxy Chain использует существующий явный detour. Проверка возможности на каждом новом routed flow учитывает Selector и смену профиля, отдельного кеша возможностей нет.
- Внесены изменения в `adapter/outbound.go`, `protocol/group/auto_select.go`, `route/route.go`, `route/router.go` и новый тест `route/udp_capability_test.go`. Cronet, CGO, транспортные настройки, профили и нативные архивы сохранены.

VPN и ROOT TUN используют TUN-вход, ROOT MIXED — TPROXY, ROOT TUN2SOCKS и ROOT BPF2SOCKS — управляемый локальный SOCKS-вход. Обычные UDP-сессии всех входов проходят через общий Router. Ядровой pre-match для маршрутизации сохранён. Точная доставка ICMP/закрытия и поведение при смене профиля на устройстве остаются физическими проверками.

## Проверки

Локальный `go test -race` прошёл в восьми пакетах: Router, route/rule, dialer, группы и Auto Select, MASQUE, WireGuard и MASQUE transport. Новый тест подтвердил для 1164 последовательных UDP-сессий один WARN и 1163 подавленных отчёта. После открытия следующего окна счётчик попал в лог. Ни одной несовместимой сессии не передано dialer. Явный разрешённый маршрут на UDP-capable outbound сработал, отсутствующий outbound остался ERROR, пользовательский reject сохранил причину, обе ветки DNS вернули ответ, горячее переключение Selector и Auto Select использовало текущего участника. Проверка Proxy Chain прошла через существующий тест отказа явного detour без подмены default.

Дополнительная локальная CGO-проверка использовала настоящий `naive.NewOutbound` и закреплённую Linux shared library Cronet. Все четыре комбинации H2/QUIC и UoT on/off объявили ожидаемые сети. С включённым `cgocheck2` прошёл существующий H2 loopback CONNECT с обменом. Конфигурационная проверка QUIC не открывала живой H3-сеанс.

Документ не делает вывод о росте скорости: исправление сокращает диагностические записи, а количество принятых или отклонённых сессий и характеристики транспорта остаются в рамках прежних правил. Бенчмарк производительности Android не проводился.

| Репозиторий | Исходная ревизия | Проверяемый commit кода |
| --- | --- | --- |
| NF Core | `c570e61233a83cfa1893a035b32ca480865421df` | `9c584fe9048a0453c270d5f7ef290bdd5c3656df` |
| Hub | `3cd59d0dcf7f0b2002a8d65f3330eb17d1ee30ef` | `396896dbf6e6e53cc6aca4e9874a504450ec7a72` |
| WP Toolkit | `5be94b4f7fff09efa6e613333b4a331c08f0bd46` | `fd835a0d9cfa5c9bcb5410cb0cf0bfa7293687c8` |

Pins приложений обновлены после трёх успешных CI ядра. В Hub обновлён `buildScript/lib/core/get_source_env.sh`, его точный путь добавлен в `buildScript/test/reviewed_debt_changes.py`. В WP Toolkit синхронизированы три существующих checkout pin в `.github/workflows/packages.yml` и описание Probe в `tools/nf-probe/README.md`. Windows- и Desktop-ветки не менялись. [NF Core Go](https://github.com/niedigger4237/NieFigger-Core/actions/runs/50814752105) · [Transport](https://github.com/niedigger4237/NieFigger-Core/actions/runs/50814775678) · [NF Core Android](https://github.com/niedigger4237/NieFigger-Core/actions/runs/50814776954) · [Hub](https://github.com/niedigger4237/VladBox/actions/runs/50846852698) · [WP Toolkit](https://github.com/niedigger4237/WARPGen-ProtonVPN-Converter-App/actions/runs/50846816397)

| ABI | Standalone S18C.3, байт | Standalone S18C.6, байт | ELF LOAD |
| --- | ---: | ---: | ---: |
| arm64-v8a | 70 763 184 | 70 766 704 | 16 КиБ |
| armeabi-v7a | 63 390 504 | 63 393 624 | 4 КиБ |
| x86_64 | 75 154 504 | 75 158 312 | 16 КиБ |

[Проверенный standalone](https://github.com/niedigger4237/NieFigger-Core/actions/runs/50814776954/artifacts/17443646901). CI WP Toolkit завершил Android Preview и существующие проверочные сборки Probe. [Артефакт NF Probe Android](https://github.com/niedigger4237/WARPGen-ProtonVPN-Converter-App/actions/runs/50846816397/artifacts/17458905530)

В CI Hub прошли Transport JVM, ROOT host regressions и компиляция ROOT helpers. Из отчётов проверены 1617/1617 JVM-тестов без пропусков, Architecture 106/106, Namespace 26/26 и 333 точных пути reviewed maintenance. Эти проверки охватывают хостовую и статическую часть. Физический прогон VPN и четырёх ROOT-режимов остаётся отдельным этапом. [JVM XML](https://github.com/niedigger4237/VladBox/actions/runs/50846852698/artifacts/17458901109) · [Статический аудит](https://github.com/niedigger4237/VladBox/actions/runs/50846852698/artifacts/17456994604)

## Подписанные Preview

| APK | S18C.3, байт | S18C.6, байт | Разница, байт |
| --- | ---: | ---: | ---: |
| Hub arm64-v8a | 74 589 071 | 74 593 919 | +4 848 |
| Hub armeabi-v7a | 74 252 327 | 74 253 875 | +1 548 |
| Hub x86_64 | 77 972 715 | 77 978 791 | +6 076 |
| WP Toolkit, три ABI | 22 747 439 | 22 747 439 | 0 |

Проверка `apksigner` подтвердила прежние сертификаты Preview. `zipalign -c -P 16 4` прошёл для всех четырёх APK. Все 64-битные библиотеки имеют ELF LOAD alignment 16 КиБ. У части 32-битных библиотек LOAD alignment 4 КиБ, включая Go JNI и standalone. В каждом APK Hub восемь нативных библиотек. В метаданных `libgojni.so` и `libsingbox.so` присутствует обёртка S18C.3 и прежний Cronet native module `2767273ce7ab`. В APK WP Toolkit по три библиотеки на ABI, в метаданных `libgojni.so` Cronet отсутствует. `aapt2` подтвердил Hub 1.0.2 (1017), SDK 29/35/35 и WP Toolkit 1.1, SDK 23/35/35. [Hub, три подписанных APK](https://github.com/niedigger4237/VladBox/actions/runs/50846852698/artifacts/17458821966) · [WP Toolkit, подписанный Android APK](https://github.com/niedigger4237/WARPGen-ProtonVPN-Converter-App/actions/runs/50846816397/artifacts/17458861449)

| APK | SHA-256 |
| --- | --- |
| Hub arm64-v8a | `01522e76dce95b60189c56b784ac9dad14455a92e98bc5955932234c6b771fb5` |
| Hub armeabi-v7a | `4fd6f0b352beaaeccc485fb418a907c9695ba767b646d626bba4719596e3362d` |
| Hub x86_64 | `6d98f2bd55d416fe618d1200fc85be8f59e542a48d0f3837ca7f67bbecf8c8b4` |
| WP Toolkit, три ABI | `6ae91ea42d62ae8ead1108cd6c27f3fdf7ef0f82c033cc35ba71ab04bf0de330` |

## Итог CI

Все задания NF Core, Hub и WP Toolkit на указанных ревизиях завершились успешно. OSS Lint Hub выдал 25 записей. Сравнение с XML S18C.3 сохранило все 24 прежние записи, а дополнительная рекомендация `NewerVersionAvailable` для `zxing-lite` 2.1.1 → 3.2.0 уже учтена в неизменённом реестре из 25 записей. Сборочный файл и версия зависимости остались прежними. `ObsoleteSdkInt`, `NewApi` и `InlinedApi` отсутствуют в XML. [Полный Lint](https://github.com/niedigger4237/VladBox/actions/runs/50846852698/artifacts/17458863617)

## Оставшиеся проверки на устройстве

1. Установить подписанный ARM64 Preview на OnePlus 13. Зафиксировать SHA-256 APK и проверить NaiveProxy H2 и живой QUIC в VPN и четырёх режимах ROOT.
2. При выключенном UoT создать серию пользовательских UDP-потоков к контролируемому адресу. Проверить первый WARN, счётчик в следующем окне и отсутствие прямых соединений к тестовому адресу. Для QUIC учитывать штатное внешнее UDP-соединение с прокси.
3. Проверить разрешённый UDP через поддерживаемый outbound, локальный DNS и явное правило LAN. Повторить после смены активного профиля и переключения Wi-Fi/LTE. Проверять новые потоки отдельно от уже открытых соединений.

Android 10 и физическое окружение с 16 КиБ остаются отложенными. Предыдущий физический тест выполнялся до этого исправления. Производительность H2/QUIC, причина разницы скорости и поведение нового APK при длительной нагрузке на Android требуют измерений.

Код прошёл проверки для дальнейшего физического прогона Preview. Merge и Release не выполнялись.
