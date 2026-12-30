# HD2. Автономные измерения

[Основной отчёт](../hd2.md) · [Сырые значения](measurements.csv) · [Простой](idle.csv) · [Сводка pprof](heap-128.txt)

## Условия

Linux amd64, Go 1.26.12, 4 CPU по квоте, сборка без PGO. Для каждого цикла создаются локальные клиент и сервер MASQUE, два WireGuard Device, виртуальные стеки, ключи и второй пользователь общего CONNECT-IP. После независимого прогрева H2 и H3 чередуются поровну. В замер входят обе стороны, Go test и служебные пулы. Это не оценка занимаемой памяти одного endpoint на телефоне.

В точках `warm` после двух прогревочных переходов, `closed` сразу после заданного числа циклов и `settled` через 6 секунд тест вызывает `runtime.GC` перед чтением `runtime.MemStats`. В рабочем коде вызовов GC не добавлено. RSS снят по `/proc/self/statm`. FD по `/proc/self/fd` включают дескриптор самого перечисления. Значения в таблицах даны в байтах. Это дискретные снимки, не максимум за время опыта.

| Запуск | Циклы и точка | HeapAlloc | HeapInuse | RSS |
|---|---|---:|---:|---:|
| Обычный | Прогрев | 45 046 392 | 46 800 896 | 26 333 184 |
| Обычный | 100 | 99 167 968 | 103 899 136 | 264 441 856 |
| Обычный | 500 | 63 436 904 | 68 009 984 | 470 884 352 |
| Обычный | 1000 | 45 993 112 | 49 889 280 | 476 622 848 |
| Обычный | 1000 + 6 с | 1 145 800 | 2 703 360 | 141 520 896 |
| GOMEMLIMIT=128MiB | 1000 | 28 119 832 | 30 867 456 | 129 961 984 |
| GOMEMLIMIT=128MiB | 1000 + 6 с | 1 164 936 | 2 580 480 | 66 215 936 |
| Медиана пяти отдельных процессов | 100 | 98 629 752 | 103 776 256 | 315 555 840 |
| Медиана тех же процессов | 100 + 6 с | 1 001 504 | 2 596 864 | 205 737 984 |
| GitHub Actions | 100 + 6 с | 996 208 | 2 506 752 | 169 750 528 |

Во всех строках `measurements.csv` наблюдались **7 FD, 0 сокетов, 2 горутины**. В обеих длинных сериях прошли 500 H2 и 500 H3 плюс прогрев. Между точками 100, 500 и 1000 линейного роста занятой Go-кучи нет. У пяти отдельных процессов через 6 секунд RSS лежал между 109 531 136 и 321 167 360 байт. Нормализация HeapAlloc не означает моментальный возврат RSS. Прогон с мягким лимитом выполнен однократно в отдельном процессе и не служит рекомендацией изменить лимит в приложении.

Для отдельной серии `idle` после 100 циклов и контрольной точки 6 с дополнительных ручных GC не выполнялось. На 10-й и 30-й секундах NumGC оставался равен 27. За это время HeapReleased вырос с 185 114 624 до 360 718 336, RSS снизился с 166 576 128 до 40 349 696 байт. На 60-й и 135-й секундах RSS оставался равным 40 349 696 байтам, сокетов по-прежнему было 0. Это согласуется с возвратом свободных страниц Go. Профиль `inuse_space` после серии с лимитом показывает выборки runtime и таблиц локализации. Профиль семплирован, малые удержания им не исключаются. Наблюдения ограничены данным стендом.

Остановка таймеров проверена косвенно через отмену, штатные тесты паузы, повторный запуск, ожидание дольше срока тестовой операции, закрытие серверных обработчиков и отсутствие оставшихся сокетов. Абсолютный подсчёт активных runtime-таймеров не проводился. В диагностике локального H3 возможны сообщения `tunnel closed` и `use of closed network connection` при завершении потока. Тест проверяет, что после закрытия владельца число обслуживаемых CONNECT-IP вернулось к нулю.

## Воспроизведение

Из каталога `source/sing-box` с подготовленными зависимостями. В CI применяется дополнительная изоляция `buildScript/lx/isolated.sh` с единственным интерфейсом loopback. Ресурсный тест активируется явно и запускается отдельно от race.

```bash
export GOWORK=off GOTOOLCHAIN=local
tags=with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0,with_masque
lab=$(mktemp -d)
go test -mod=readonly -tags "$tags" -race -count=3 -run '^TestHD2' ./transport/wireguard
NF_HD2_SOAK=1000 go test -mod=readonly -tags "$tags" -count=1 -v -timeout=6m -run '^TestHD2Resources$' ./transport/wireguard
go test -mod=readonly -tags "$tags" -ldflags "$(cat release/LDFLAGS)" -c -o "$lab/wg.test" ./transport/wireguard
NF_HD2_SOAK=1000 GOMEMLIMIT=128MiB "$lab/wg.test" -test.run '^TestHD2Resources$' -test.v -test.timeout=8m -test.memprofile="$lab/heap-128.pprof"
go tool pprof -top -inuse_space "$lab/wg.test" "$lab/heap-128.pprof"
for i in 1 2 3 4 5
do
  NF_HD2_SOAK=100 "$lab/wg.test" -test.run '^TestHD2Resources$' -test.v >"$lab/control-$i"
done
f="$PWD/transport/wireguard/nf_detour_soak_linux_test.go"
cat "$f" ../../docs/hd2/idle.go.txt >"$lab/idle.go"
printf '{"Replace":{"%s":"%s"}}' "$f" "$lab/idle.go" >"$lab/idle.json"
NF_HD2_SOAK=100 go test -count=1 -v -mod=readonly -overlay "$lab/idle.json" -tags "$tags" -timeout=5m -run '^TestHD2ObserveIdle$' ./transport/wireguard
```

## Проверки и сборки

В Cloud тесты HD2 трижды пройдены с `-race`. Дополнительно прошли 156 выполнений верхнеуровневых регрессий за три повтора с проверкой гонок, включая таймеры WireGuard, UDP recovery, AWG, Proton TCP/Stealth и владение MASQUE. Прошли целевой `go vet`, `go mod verify` и 48 проверок CLI на собранном Linux-бинарнике, включая 20 сценариев HD2.

[GitHub Actions №52784013295](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52784013295) проверяет код `5969d0188ec501aa67ab1ac4381fbf17ba4b26f8`. В каждом задании сборки повторная компиляция с отдельным пустым GOCACHE дала идентичные байты и build info. Ниже SHA-256 CI для CLI. Релизы и установочные пакеты не публиковались.

| Платформа | Байт | SHA-256 |
|---|---:|---|
| Linux amd64 | 82 691 814 | `129827f13cabdd5679fa35e60298066317ea049850d2dbbff3428ac57f651a14` |
| Android arm64 | 84 053 928 | `59ac115cf0a14985f6d7c5cc11facb8b24965562ec463bb0d94bf0580eb8a76a` |
| Windows amd64 | 81 414 656 | `5cf673d639d914a7fd7413d1bac315d1f77d116d87d6e7618751412b4b490799` |

Все шесть заданий завершились успешно с первой попытки. Ссылки ведут на конкретные задания этого запуска.

* [local](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52784013295/job/163379937166)
* [cross (android, arm64)](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52784013295/job/163379937525)
* [cross (windows, amd64)](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52784013295/job/163379937647)
* [audit (core)](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52784013295/job/163379937793)
* [audit (optional)](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52784013295/job/163379937836)
* [audit (race)](https://github.com/niedigger4237/NieFigger-Core/actions/runs/52784013295/job/163379937872)

Основной проход сообщил 757 успешных верхнеуровневых тестов и 7 пропусков. Непривилегированный race-проход сообщил 639 успешных и 1 пропущенный (TestNetworkUpdateMonitorReceiveOverrun). Шесть интеграционных TLS-тестов и проверка переполнения монитора отдельно пройдены в привилегированном сетевом задании, всего там 12 проверок без пропусков. Под race пропуск монитора сохраняется. В optional прошли 41 проверка native Cronet с cgocheck2. Для Tailscale на выбранном профиле задание сообщило 0 тестов. Покрытие S62 остаётся частичным.

В задании local отдельно подтверждены H2 и H3 с одной инициацией и поколением 1 у обоих peer. Три прогона HD2 под race дали 21 верхнеуровневое выполнение, включая вход в ресурсный тест, который без переменной окружения сразу возвращается. Нагрузочный проход 100 циклов состоялся отдельно в изолированном namespace. Помимо HD2 прошли серии Repeat (576) и Reliability (147). Цифры разных проходов пересекаются и не суммируются в число уникальных тестов.
