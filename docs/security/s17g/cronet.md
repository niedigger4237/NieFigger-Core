# S17G — подтверждённая поставка Cronet

## Цепочка поставки

| Слой | Версия или ревизия |
| --- | --- |
| Ревизия проверенных APK Hub | Hub 00f4de4493939e8b00581e1930f16c87cc82ced9, NF Core 9eb032cc63125a0affbd937f269d2e1ef2ad78d5 |
| sing-box extended | v1.14.6-extended-2.7.4, ec8956ae07d2c0103b19d56b02f0c798e802a68b |
| cronet-go и all | ccefd17767e7b91299e0d54a6b1bb0468cf9173f |
| Модули lib | 2767273ce7abe85a7a09a81f89eaabfdd356028d, сообщение сборки и parent указывают на e265295f7be0bc2209ec36078028667e6b9c217e |
| NaiveProxy fork | SagerNet/naiveproxy, gitlink 467414d80e1158e1a98dbd8b5b315ea860ec30f8 |
| Chromium | CHROMIUM_VERSION 154.0.8037.49, официальный Chromium tag baseline ba187acfd59909f7d8d4fe0b5e9faa3a71ff0e92 |
| BoringSSL и QUICHE | DEPS fork закрепляет ac39ea6853833c1f18fd23614091d11855e71752 и 80bf9559d3a4c08dde4b85abc46d190a88ffef64 соответственно |
| Toolchain сборки Cronet | Clang llvmorg-24-init-3796-g20e97c4b, subrevision 27. Android NDK в DEPS 2@30.0.16138531. NDK r28 в workflow используется для компиляции CGO test harness. |
| Toolchain NF Core | Go 1.26.12 и NDK 28.0.13004108, standalone API 24, Hub minSdk 29 |

CI поставщика указан для входного коммита e265295f. Модули lib содержат собранные байты, экспортируемые как Go module ZIP, а не произвольный файл из GitHub Releases. Поставка Android CGO использует libcronet.a. Workflow-запись, gitlink, хеши Go-модулей и точное совпадение Git-блобов устанавливают связь с опубликованным бинарником. Воспроизводимая пересборка и подписанная attestation/SBOM для каждого ABI не получены. Это оставляет неопределённость для конкретных backport-патчей даже при точном совпадении строки версии. [Build CI](https://github.com/SagerNet/cronet-go/actions/runs/45773778583) · [Workflow поставщика](https://github.com/SagerNet/cronet-go/blob/e265295f7be0bc2209ec36078028667e6b9c217e/.github/workflows/naive-build.yml) · [NaiveProxy DEPS](https://github.com/SagerNet/naiveproxy/blob/467414d80e1158e1a98dbd8b5b315ea860ec30f8/src/DEPS)

GN выбирает cronet_static и is_cronet_build, отключает ThinLTO, reporting, UI/toolkit-опции, сохраняет QUIC proxy support; Android default_min_sdk_version=23 на уровне архива. CGO wrapper привязывает статический архив, JNI появляется в Hub GoMobile через libgojni.so. В шести ELF Hub есть соответствующий Go-модуль архива для своего ABI. В восьми проверенных Android/Windows бинарниках WP Toolkit Lite и обычного Probe модулей Cronet нет; стандартные Linux/Windows CI-профили ядра тоже исключают Naive. Альтернативные Linux Docker и Windows purego-профили включают его. В Windows lib поставляется DLL, Android использует статическую линковку. Подтверждение состава альтернативных Linux/Windows профилей здесь основано на go list и модуле поставщика.

Файл cronet-artifacts.json содержит размер, Git blob ID и SHA-256 всех 37 архивов и динамических библиотек найденного набора. SHA-256 получены из файлов Go cache или исходных Git-блобов, а не из строки версии.

## CVE и вывод

Официальная Chrome Android Version History подтверждает .49, .57, .58, .59, .92, .93, .94, .126 и .127. Теги Chromium .57, .92 и .127 соответствуют 73c14f62, 334b65d2 и 4ed32028. Chrome CNA указывает .57 для записей **CVE-2026-95327, CVE-2026-95354, CVE-2026-95374, CVE-2026-95382** и .92 для **CVE-2026-102320**. Это пять кандидатов Networking/Network, Verifier, Auth и CORS, а не пять подтверждённых уязвимостей Cronet. Доступные commit logs не дали однозначного соответствия исправляющих коммитов и доказательства присутствия или исправления каждой записи в fork. В Android-архивах подтверждены сетевые, TLS и QUIC объекты. Проверка членов архива и определённых символов различает движки и метаданные Perfetto. Графические и JS-записи исключаются из рассматриваемых Android-архивов только для обособленных подсистем с этой проверкой. Совпадений этих пяти кандидатов в срезе CISA KEV 2026.12.18 нет.

Триаж NVD по строке ветки M154 даёт 152 записи: **5 потенциально применимых, 28 с отсутствующим компонентом в проверенных Android-архивах, 119 с недостаточными данными**. Подтверждённая достижимость или доказанный backport конкретной CVE отсутствуют в имеющихся доказательствах. Диапазоны относятся к Chrome desktop/Android в формулировке первоисточника и не переносятся автоматически на Cronet. [Chrome .57](https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_0856730748.html) · [Chrome .92](https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_01807488085.html) · [Chrome Android Version History](https://versionhistory.googleapis.com/v1/chrome/platforms/android/channels/stable/versions?filter=version%3E%3D154.0.8037.49%2Cversion%3C155) · [CISA KEV](https://github.com/cisagov/kev-data)

Актуальный на момент проверки cronet-go main c5c3f24f3da995d6f61816de346988056ae41cf8 сохраняет тот же NaiveProxy gitlink. Наиболее поздний опубликованный GitHub Release поставщика возвращает v150.0.7871.63-2. Подтверждённого совместимого бинарного патча M154 выше .49 в проверенных источниках нет. Рекомендуемое действие — получить от поставщика файл происхождения для каждого ABI (gitlinks, GN args, Clang/NDK, upstream cherry-picks, хеш архива), подтвердить пять записей и только затем сравнить ABI, TLS/HTTP2/3, QUIC, регистрацию JNI, отмену, pooling и Android alignment с текущим пакетом. Cronet не менялся. Автоматические проверки Go не снимают этот остаточный риск.
