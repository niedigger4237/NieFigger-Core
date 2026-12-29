# Контрольный снимок источников для S38–S43

Ревизии default branch проверены в начале исследования через Git. Для rc.5 проверен также целевой коммит аннотированного тега. Сведения взяты из LICENSE соответствующих ревизий. Код Aether и клиент LxBox не включены в NF. Использованы опубликованные принципы работы и собственные тесты. Сохраняются уведомления об авторстве в локальных модулях NF, GPLv3 или новее в корне и отдельные условия компонентов.

| Источник | Ревизия | Лицензия |
|---|---|---|
| Leadaxe/sing-box-lx | [`0a321a9b18405b0b74a839d1eb7b447919f6f9ef`](https://github.com/Leadaxe/sing-box-lx/tree/0a321a9b18405b0b74a839d1eb7b447919f6f9ef) | GPLv3+ |
| Leadaxe/sing-tun-lx | [`21d474babf7195d1228b52f59cdbda737abfab63`](https://github.com/Leadaxe/sing-tun-lx/tree/21d474babf7195d1228b52f59cdbda737abfab63) | GPLv3+ |
| Leadaxe/LxBox | [`74e3ad7dc48c19662548b9ddd4f35c98a44f1de0`](https://github.com/Leadaxe/LxBox/tree/74e3ad7dc48c19662548b9ddd4f35c98a44f1de0) | GPLv3 |
| Leadaxe/sing-wireguard-lx | [`d98b1712984a9e23e65a3eb3abcb6f0ac56ba88b`](https://github.com/Leadaxe/sing-wireguard-lx/tree/d98b1712984a9e23e65a3eb3abcb6f0ac56ba88b) | GPLv3, части wireguard-go MIT |
| Leadaxe/wireguard-go-awg2-lx | [`e11fde1d0043b62c1ff71167ad6f914fdba32e95`](https://github.com/Leadaxe/wireguard-go-awg2-lx/tree/e11fde1d0043b62c1ff71167ad6f914fdba32e95) | MIT |
| SagerNet/sing-box | [`1914b7044e237153661c19205a4f9f9fc525354d`](https://github.com/SagerNet/sing-box/tree/1914b7044e237153661c19205a4f9f9fc525354d) | GPLv3+ |
| SagerNet/sing-tun | [`9c168ffd40c952fbf0193210fa6ca319cae5bded`](https://github.com/SagerNet/sing-tun/tree/9c168ffd40c952fbf0193210fa6ca319cae5bded) | GPLv3+ |
| SagerNet/sing | [`d56611d3a94d82fc838de8057c63672384ca636d`](https://github.com/SagerNet/sing/tree/d56611d3a94d82fc838de8057c63672384ca636d) | GPLv3+ |
| SagerNet/sing-wireguard | [`f65efc98dbd876c2a14def52a47a6ee46c27ce12`](https://github.com/SagerNet/sing-wireguard/tree/f65efc98dbd876c2a14def52a47a6ee46c27ce12) | GPLv3, части wireguard-go MIT |
| SagerNet/quic-go | [`80da2e178c54bc3ec65196f008ad7c0536605d98`](https://github.com/SagerNet/quic-go/tree/80da2e178c54bc3ec65196f008ad7c0536605d98) | MIT |
| CluvexStudio/Aether | [`7c37ea50b6c6e729772a449b53c22b53cbc03511`](https://github.com/CluvexStudio/Aether/tree/7c37ea50b6c6e729772a449b53c22b53cbc03511) | AGPLv3 |
| WireGuard/wireguard-go | [`b3bc704ef0ee21a36298601a9e1e5ff90377ac52`](https://github.com/WireGuard/wireguard-go/tree/b3bc704ef0ee21a36298601a9e1e5ff90377ac52) | MIT |
| MetaCubeX/utls | [`89a07ad380e263f7c3b406a3f7beb2a70dea263c`](https://github.com/MetaCubeX/utls/tree/89a07ad380e263f7c3b406a3f7beb2a70dea263c) | BSD-3-Clause |
| quic-go/quic-go | [`cc8ae60d615b5721eeb095894ec7463274a0c4d6`](https://github.com/quic-go/quic-go/tree/cc8ae60d615b5721eeb095894ec7463274a0c4d6) | MIT |
| Leadaxe/sing-box-lx v1.15.0-lx.1-rc.5 | [`5e138c3857f355c22a08f6bc0ecca673ba01df87`](https://github.com/Leadaxe/sing-box-lx/tree/5e138c3857f355c22a08f6bc0ecca673ba01df87) | GPLv3+ |

## Совместимость и безопасность

* NF использует sing-box Extended 1.14.6 и github.com/shtorm-7/sing v0.9.7-extended-1.2.2. Изменение SagerNet/sing 4600cb2a55 добавляет ConnRelay и NotifyClose, включая платформенные реализации. Прямая замена затрагивает интерфейсы, handshake и обе стороны копирования. S38 сохраняет хук завершения NF и отдельно отслеживает отсутствие прогресса после FIN. При обновлении sing потребуется исключить дублирование. В b73a4000db исправлена паника при пустом наборе адресов. Нужна отдельная проверка достижимости в Extended.
* Текущий SagerNet/sing-box зависит от новой реализации sing-wireguard и другого снимка sing-tun. У NF локальные wireguard-nf и sing-tun-nf. В sing-tun изменились механизмы закрытия, настройки пропускной способности и поставка wintun.dll. Нельзя автоматически подменять сборку Windows. Ветка LX использует подмодули, включая отдельную ревизию gVisor.
* У WireGuard/wireguard-go b3bc704ef0 несмотря на заголовок коммита про IPv4, diff исправляет переполнение при сложении длины payload IPv6 и заголовка. В NF device/receive.go уже расширяет длину до int перед сложением и проверяет границу. Дублирование не требуется. Изменение состояния handshake из 2631ce99a0 отдельно от работ с ресурсами. Аутентификация не меняется.
* NF использует SagerNet/quic-go v0.61.0-sing-box-mod.15, LX указывает mod.16, SagerNet/sing-box уже использует снимок 0.66 на 80da2e178c. Последний исправляет потери HTTP/3 datagram из-за очереди приёма. Также изменены возможности кодека и raw I/O (65dfae751c). В quic-go/quic-go есть ограничение переполняющихся таймаутов (626c00ef9d) и изменение интерфейса OOBCapablePacketConn. Нужны отдельные проверки транспорта и лимитов до смены версии.
* HEAD MetaCubeX/utls совпадает с базой 89a07ad3 в PROVENANCE. NF сохраняет локальные изменения utls-lx. У LX подмодуль на 5b1d579d, совпадение строки v1.9.0-alpha.1 в go.mod не гарантирует идентичности кода.

Это выборочная сверка исходников и последних коммитов. Она не подтверждает отсутствие уязвимостей и не заменяет аудит всех транзитивных зависимостей. Версии production не менялись.
