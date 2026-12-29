# S69. Локальная диагностика MASQUE CONNECT-IP

[Отчёт](../s69.md) · [Схема Go](../../source/sing-box/adapter/nf_masque_session.go) · [Наблюдения Probe Lite](../../source/sing-box/transport/masque/nf_probe.go) · [20 снимков loopback](timing.jsonl)

## Кто получает снимок

Клиент читает состояние уже существующего объекта. Чтение не запускает регистрацию, DNS, подключение или восстановление, не продлевает активность и не открывает соединений. Снимок может устареть сразу после возврата. При перезагрузке экземпляра нужно заново получить ссылку на его outbound.

| Уровень | Совместимый интерфейс S20/S21 | Расширение S69 |
| --- | --- | --- |
| Go, `*masque.Tunnel` и `*masque.ManagedClient` | `SessionSnapshot() SessionSnapshot` | `SessionDiagnostics() adapter.NFMasqueSessionDiagnostics` |
| Go, `protocol/masque.Outbound` | `SessionSnapshot()`, `adapter.NFMasqueSessionStatusProvider` | `adapter.NFMasqueSessionDiagnosticsProvider` с методом `NFMasqueSessionDiagnostics()` |
| `experimental/libbox.CommandServer` | `GetNFMasqueSessionStatus(tag string) *NFMasqueSessionStatus` | `GetNFMasqueSessionDiagnostics(tag string) string` возвращает JSON версии 2 |
| Владелец изолированного `*Tunnel` | Существующие `OpenTunnel`, `Close` | `ProbeDiagnostics(ProbeObservation) ProbeReport` |

В исходном S68 отдельного API ветки S37 не было. Воспроизведена форма публичного контракта без объединения веток. В старой структуре сохранены поля `State`, `HTTPMajor`, `PublishedAtMillis`, `RetryAtMillis`, `ConsecutiveSetupFailures`. Нулевые версия HTTP и абсолютные времена в этой структуре означают отсутствие данных. В V2 проверяйте `version == 2`, игнорируйте новые незнакомые поля, неизвестные состояния показывайте как недоступные. Если расширенного метода нет, используйте доступный старый метод или показывайте отсутствие диагностики.

```go
node, found := instance.Outbound().Outbound(tag) // непустой тег конкретного MASQUE
if found {
    if provider, ok := node.(adapter.NFMasqueSessionDiagnosticsProvider); ok {
        d := provider.NFMasqueSessionDiagnostics()
        // Текущий транспорт можно показывать только для опубликованной сессии.
        if d.State == "session_published" && (d.HTTPMajor == 2 || d.HTTPMajor == 3) {
            showTransport(d.HTTPMajor)
        }
    }
}
```

## Семантика полей V2

| Поле | Интерпретация |
| --- | --- |
| `state` | `no_session` до подключения или между попытками, `connecting` во время установки, `retry_wait` до срока повтора, `session_published` после успешного CONNECT-IP и публикации, `cancelled` при отмене контекста |
| Управляемый клиент | `suspended` при паузе, `torn_down` без построенного туннеля, `transition` при занятой блокировке владельца. Читайте позже без активного опроса в цикле |
| Граница outbound | `outbound_pending` до публикации клиента, `outbound_unavailable` при его отсутствии, `outbound_unsupported` при отсутствии метода, включая L4 |
| Поиск по тегу | `invalid_tag`, `service_unavailable`, `outbound_not_found` или `outbound_unsupported`. Нет перехода к default, члену группы или другому сервису |
| `requested`, `attempt_http`, `http_major` | Настройка `h2/h3/auto`, номер последней начатой попытки транспорта (2 либо 3), версия активной сессии после ALPN и CONNECT 200. Во время установки фактическая версия отсутствует |
| `auto_state`, `fallback_reason` | `primary` при выборе H3, `fallback` при переходе к H2, `sticky` при следующей попытке сразу по H2 в том же Tunnel. Причина перехода сохраняется отдельно, возможны `timeout`, `refused`, `unreachable`. Состояние описывает выбор попытки даже при её неудаче |
| `attempts`, `round_attempts`, `consecutive_setup_failures` | Число реальных вызовов коннектора за время жизни Tunnel и за текущий или последний цикл соответственно. Один Auto может дать две попытки. Серия неудачных циклов ограничена 8 по существующему механизму задержки |
| `session_id` | Порядковый номер публикации **внутри одного Tunnel**. Сбрасывается при замене объекта, в том числе после teardown. Сопоставлять только при сохранении владельцем того же объекта |
| `published_at_ms`, `retry_at_ms` | Unix-время в миллисекундах для интерфейса. Отсутствуют вне соответствующих состояний |
| `connect_status` | Код HTTP-ответа CONNECT-IP, если получен. Код проверочного HTTPS-ответа находится отдельно |
| `last_error`, `last_error_stage` | Последняя известная ошибка может относиться к предыдущей попытке даже после успешного восстановления. Категории `cancelled`, `timeout`, `refused`, `unreachable`, `tls`, `http_rejected`, `closed`, `failed`. Фазы `udp/tcp/quic/tls/http_init/connect_ip/ready/setup/data`. Категория TLS включает ошибки соответствующей стадии и опознанные TLS-alert, точный отказ ключа из неё вывести нельзя |
| `local_settings` | `observed` означает локальное событие создания H3 SETTINGS, `not_observed` означает, что запись пока отсутствует. Без наблюдения поле пропущено. Доставка и ACK требуют отдельных доказательств |
| `close_completed`, `close_failed` | После синхронного Close у владельца Tunnel или ManagedClient. У отменённого outbound доступ к клиенту уже может отсутствовать. Завершение Close не гарантирует сборку мусора, получение FIN удалённой стороной или завершение всех внутренних таймеров библиотеки |

## Как читать время

Часы длительностей монотонные (`time.Now`, `Sub`, `Since`). В `timings` все интервалы даны в наносекундах. Неизмеренные и неразличимые по точности величины отсутствуют в JSON. В Go их нулевое значение означает отсутствие измерения. Тайминги последней попытки могут оставаться в истории после отключения, сверяйте `state` и `session_id`. При очередной попытке её интервалы заполняются после возврата коннектора.

| Поле | Границы наблюдения |
| --- | --- |
| `outer_ns` | От начала попытки до готового внешнего TCP или UDP-сокета, включая подготовку. Внутренний dialer может сам использовать цепочку |
| `tcp_ns` | H2, только вызов TCP dialer внутри outer |
| `quic_ns` | H3, от готовности UDP до возврата аутентифицированного QUIC, включая настройку, TLS и проверку ALPN |
| `tls_ns` | H2, подготовка TLS-клиента, handshake и ALPN. В H3 нет отдельной достоверной границы TLS |
| `http_init_ns` | Подготовка H2 ClientConn и health check либо клиента H3 с ожиданием SETTINGS сервера |
| `connect_ip_ns` | Вызов CONNECT-IP до успешного ответа. В него могут попасть внутренние ожидания библиотеки |
| `ready_ns` | После ответа до завершения проверки и подготовки, включая объявление маршрутов H3 |
| `attempt_ns`, `setup_ns` | Последняя попытка до возврата, в том числе при ошибке, и успешный цикл от начала установки до публикации вместе с возможным fallback. Ожидание backoff до цикла исключено |
| `first_write_ns`, `first_read_ns` | От публикации до первой принятой записи IP без локального ICMP и до первой передачи корректного входящего пакета устройству соответственно. Включают ожидание трафика. Эти значения не измеряют RTT |

Не суммируйте вложенные интервалы. При прерванном этапе доступно время попытки и могут быть доступны предшествующие завершённые фазы. Счётчики и времена не включают адреса, тег, ключи, URL или текст ошибки. Не добавляйте их в пользовательский журнал.

## Контракт проверки трафика

Только владелец изолированной пробы знает её реальный маршрут. Ядро само не вызывает DNS/HTTPS. Для одной и той же ссылки на Tunnel фиксируйте номер сессии до и после DNS, если он уже опубликован. При смене сессии отбросьте результат. Затем передайте номер после DNS и результаты обоих этапов в `ProbeDiagnostics` до Close. Если DNS вызывает первоначальную установку, явно учитывайте это в длительности DNS. Обязательны привязка resolver и HTTPS dialer к этому же туннелю, запрет прямого обхода, штатная проверка TLS, отсутствие редиректов и завершённый ответ.

```go
report := tunnel.ProbeDiagnostics(masque.ProbeObservation{
    SessionID: afterDNS.SessionID,
    DNS: dnsDuration, DNSPassed: dnsOK,
    HTTPS: httpsDuration, HTTPSCompleted: responseComplete,
    HTTPStatus: statusCode,
})
closeErr := tunnel.Close()
closed := tunnel.SessionDiagnostics()
```

`ProbeReport` содержит `session`, опциональные `dns_ns`, `https_ns`, `http_status` и `outcome`. Результаты — `unavailable`, `dns_failed`, `session_changed`, `https_failed`, `unexpected_status`, `verified`. Последний требует положительных длительностей, успешного DNS, совпадающей опубликованной сессии и подтверждения завершённого HTTPS 204 от вызывающего кода. Ядро не может проверить достоверность переданного наблюдения или исключить обход по произвольному внешнему dialer. Ошибки отмены, смены сети и освобождения владелец обрабатывает отдельно. Закрывайте в том числе неуспешные пробы, дожидайтесь завершения предыдущей перед следующей. В журнал передавайте категории, исключите исходный `closeErr`.

## План интеграции приложений

1. **[WP Toolkit](https://github.com/niedigger4237/WARPGen-ProtonVPN-Converter-App/tree/aef343107e9bf123fdcee1564c62e0f2ebf2ba59/tools/nf-probe)**. В `lite/masque.go` доступен конкретный Tunnel. Сохранить опциональную ссылку после `p.open` на время отдельной пробы. В `lite/dns.go` измерить резолвинг через этот exit, в `lite/https.go` отдельно измерить HTTPS, прочитать реальный статус, запретить прямой fallback. Текущий один интервал `client.Do` включает работу dialer. Не вычитать его из setup. В `lite-api/session.go` оставить числовой Run и добавить отдельный метод отчёта. Для Windows согласовать версию конверта отдельно от `WP_NF_PROBE_V1`. В отчёте хранить копию до Close и итог Close без удержания Tunnel.
2. **[NieFigger Hub](https://github.com/niedigger4237/VladBox/tree/84f496ae935da9413a407856be45687cbcb736e2)**. Вызовы `ProtonNativeConnectivity.probeMasque` → `TestInstance` → `libcore/box.go:UrlTest` дают время, без полной структуры этапов. Добавить опциональный метод на временном BoxInstance. При наличии единственного проверяемого outbound разрешить точный тег `proxy` и запросить provider именно у него. Исключить ветви с nil-instance, системным клиентом либо основным VPN. В коде пробы отдельно собрать DNS, статус и результат HTTPS. Дождаться завершения закрытия тестового экземпляра, сохранить лишь итог. CommandServer запущенного пользовательского VPN для этого не подходит.
3. **Оба приложения**. При старом pin использовать существующий режим. Не подставлять HTTP/3 по выбору Auto. Изменение pin, Android bindings, Windows-обёртки и запись в кэш WG15.1 потребуют отдельного этапа. Перед записью стратегии подтвердить маршрут и работоспособность на той же сети под тем же аккаунтом. Проверить отмену, смену сети и освобождение на устройствах. В S69 приложение и его кэш не менялись.
