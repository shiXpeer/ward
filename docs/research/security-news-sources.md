# Источники новостей для Ward

Проверено 2 декабря 2026 года. Исходный аудит кандидатов сохранён ниже.

После аудита 119 непустых RSS/Atom/RDF подключены в `configs/security-news.json`.
Пустые ленты, HTML-страницы и JSON API не выдаются за готовые новостные источники.
Источники могут временно не отвечать или не содержать свежих подходящих записей;
актуальные ошибки видны в логах publisher.

## Результат проверки

Проверены **202 адреса**, включая альтернативные URL одного издателя:

- **121** корректных RSS/Atom/RDF; из них **2** пустые.
- **7** JSON-endpoint, требующих отдельных адаптеров.
- **17** адресов отдают HTML, а не ленту.
- **49** HTTP-ошибок, **5** сетевых ошибок/таймаутов.
- **3** ответа больше исследовательского лимита 2 MiB.

Это не 202 независимых редакции: несколько издателей имеют несколько лент,
а часть строк — проверенные нерабочие адреса. Доступность проверена с этой машины;
403/таймаут не означает, что источник недоступен из любой сети.

Метод: HTTPS GET, User-Agent Ward-source-research, до 10 параллельных запросов,
таймаут сокета 18 секунд, максимум 2 MiB ответа, разбор XML/JSON. Авторизация и
персональные запросы не использовались. Сырые результаты, редиректы, форматы и
количество записей: [security-news-sources.json](security-news-sources.json).
Успешный разбор RSS не подтверждает свежесть всех материалов, права на перепечатку
или совместимость со всеми ограничениями текущего импортера Ward.

## Что подключать первым

Для обычного пользователя нужна смесь понятных новостей и первоисточников,
а не поток всех CVE подряд. Рекомендации ниже — моя оценка полезности для Ward.

| Задача | Приоритетные источники | Почему |
| --- | --- | --- |
| Атаки, утечки, вымогатели | BleepingComputer, The Record, KrebsOnSecurity, SecurityWeek, DataBreaches.net, CyberScoop | Редакционные истории и расследования; подтверждение инцидента всё равно проверять у пострадавшей организации |
| Официальные предупреждения | CISA, CERT-EU, CERT-FR, CERT Polska, UK NCSC, CERT/CC, JPCERT/JVN | Условия применимости, рекомендации, ссылки на производителей |
| macOS и приложения Mac | Objective-See, Apple Security Research, Moonlock, Microsoft Security Blog, Sophos | Исследования вредоносов и платформы; Apple developer releases — именно релизы, не полная замена security advisories |
| Реальные техники атак | Cisco Talos, Unit 42, Google Project Zero, SentinelLabs, Securelist, The DFIR Report, Huntress | Технические подтверждения, цепочки атак, наблюдения и IOC |
| Linux, серверы, контейнеры | Ubuntu USN, Debian DSA, Red Hat, FreeBSD, Wiz, Sysdig, Datadog Security Labs, Docker | Пакеты, облака, контейнеры и условия эксплуатации |
| Зависимости и supply chain | GitHub Security, GitLab Releases, Trail of Bits, Endor Labs, ReversingLabs, StepSecurity, OpenSSF, RustSec | Пакеты, вредоносные зависимости, CI/CD и исправления |
| Приоритизация и утечки | CISA KEV, FIRST EPSS, OSV, GitHub Advisories, HIBP public breaches, CIRCL | Структурированное обогащение; это не редакционная новостная лента |

Все 119 непустых XML-лент теперь включены в конфигурацию. Вместо ограничения
в 8 лент используются 8 параллельных работников, таймауты и общий бюджет загрузки;
конфигурационный защитный предел — 256 источников. Публикация остаётся ограниченной
100 уникальными карточками и 256 KiB для совместимости с текущими клиентами.

## Проверенные первоисточники и особенности

- [CERT-EU](https://cert.europa.eu/publications/) отдельно публикует advisories,
  guidance и threat intelligence: это разные типы контента, их не стоит смешивать в один статус «уязвимость».
- [Objective-See](https://objective-see.org/blog.html) явно публикует RSS и разборы
  macOS-вредоносов. Для Ward это полезнее общей ленты всех продуктов Apple.
- [Google Threat Intelligence](https://cloud.google.com/blog/topics/threat-intelligence)
  — текущий раздел исследований Mandiant/Google; проверенный URL с `/rss/` вернул HTML.
  Не выдавать его за рабочий feed. Нужен официальный feed/adaptor.
- [Apple Security Research](https://security.apple.com/blog/) — исследования платформы.
  Лента developer releases содержит релизы, но не доказывает, что пользователь затронут CVE.
- [PortSwigger Research](https://portswigger.net/research) содержит официальный RSS
  и технические исследования веб-уязвимостей.
- [HIBP API](https://haveibeenpwned.com/API/v3) имеет публичные сведения о самих
  утечках и отдельные API для проверки аккаунтов. Здесь запрашивался только общий
  каталог утечек, без почты пользователя. Требуется атрибуция; проверки аккаунтов
  не следует включать неявно вместе с новостями.
- [FIRST EPSS](https://www.first.org/epss/) оценивает вероятность эксплуатации;
  это сигнал приоритета, а не подтверждение атаки на устройство.
- [OSV](https://osv.dev/) и [GitHub Advisory Database](https://github.com/advisories)
  полезны для точных диапазонов версий и ссылок, но сами по себе не заменяют новости.

## Ограничения текущего импортера и дальнейшее подключение

В `internal/beacon/news/news.go` поддерживаются RSS, Atom и RDF, параллельная
ограниченная загрузка и объединение дублей. JSON API требуют отдельного bounded
adapter. Сам факт HTTP 200 не означает пригодность адреса для импортера: нужны
разрешённые HTTPS-ссылки, заголовок, описание и дата свежей публикации.

Перед массовым подключением:

1. Каталог источников хранить на бэкенде; приложение получает подписанную публикацию.
2. Ограниченная параллельность, общий бюджет обновления, ETag/Last-Modified,
   отдельное здоровье каждого источника, backoff и сохранение последней успешной версии.
3. Проверка host allowlist для feed, редиректов, ссылок и изображений; не ослаблять TLS/подписи.
4. Объединять один инцидент по CVE/GHSA/каноническим ссылкам, сохраняя несколько
   независимых источников. Ограничивать долю статей одного издателя.
5. Удалять рекламные записи, вакансии, подкасты и нерелевантные общие релизы;
   сохранять тип «атака/утечка/уязвимость/исследование» и фактическую дату.
6. Предпочитать собственный короткий пересказ и ссылку на оригинал. Изображения
   подключать по разрешённым хостам и условиям издателя; RSS/og:image сам по себе
   не является разрешением на повторную публикацию всей статьи или картинки.
7. Статья не становится автоматически исполняемой проверкой. Команды, IOC и
   применимость переводятся в отдельно проверенные и подписанные диагностические правила.

Две пустые ленты нужно перепроверить перед подключением. Дата первой записи в сыром
JSON не всегда самая новая: некоторые feeds отсортированы от старых к новым.
Признак image_metadata — только наличие соответствующей разметки, не гарантия обложки.

## Полный каталог успешно разобранных лент

### Редакции, расследования и новости

| Источник | Feed | Формат | Записей | Разметка картинок |
| --- | --- | --- | ---: | --- |
| BleepingComputer | [лента](https://www.bleepingcomputer.com/feed/) | rss | 15 | нет |
| The Record | [лента](https://therecord.media/feed) | rss | 5 | есть |
| CyberScoop | [лента](https://cyberscoop.com/feed/) | rss | 10 | нет |
| SecurityWeek | [лента](https://www.securityweek.com/feed/) | rss | 10 | нет |
| The Hacker News | [лента](https://feeds.feedburner.com/TheHackersNews) | rss | 50 | есть |
| Dark Reading | [лента](https://www.darkreading.com/rss.xml) | rss | 50 | есть |
| Help Net Security | [лента](https://www.helpnetsecurity.com/feed/) | rss | 10 | нет |
| Infosecurity Magazine | [лента](https://www.infosecurity-magazine.com/rss/news/) | rss | 250 | нет |
| Security Affairs | [лента](https://securityaffairs.com/feed) | rss | 10 | есть |
| KrebsOnSecurity | [лента](https://krebsonsecurity.com/feed/) | rss | 10 | есть |
| Schneier on Security | [лента](https://www.schneier.com/blog/atom.xml) | feed | 10 | нет |
| DataBreaches.net | [лента](https://databreaches.net/feed/) | rss | 10 | нет |
| The Register Security | [лента](https://www.theregister.com/security/headlines.atom) | rss | 50 | есть |
| Ars Technica Security | [лента](https://arstechnica.com/security/feed/) | rss | 20 | есть |
| WIRED Security | [лента](https://www.wired.com/feed/category/security/latest/rss) | rss | 20 | есть |
| Cybernews | [лента](https://cybernews.com/feed/) | rss | 50 | есть |
| Cybersecurity Dive | [лента](https://www.cybersecuritydive.com/feeds/news/) | rss | 10 | есть |
| Graham Cluley | [лента](https://grahamcluley.com/feed/) | rss | 20 | нет |
| Risky Business | [лента](https://risky.biz/feeds/risky-business-news/) | rss | 100 | есть |
| SANS Internet Storm Center | [лента](https://isc.sans.edu/rssfeed.xml) | rss | 10 | нет |
| Heise Security | [лента](https://www.heise.de/security/rss/news-atom.xml) | feed | 20 | есть |
| The DFIR Report | [лента](https://thedfirreport.com/feed/) | rss | 10 | нет |
| Troy Hunt | [лента](https://www.troyhunt.com/rss/) | rss | 15 | есть |
| WeLiveSecurity | [лента](https://www.welivesecurity.com/en/rss/feed/) | rss | 100 | нет |
| Malwarebytes | [лента](https://www.malwarebytes.com/blog/feed/index.xml) | rss | 20 | есть |

### CERT и государственные предупреждения

| Источник | Feed | Формат | Записей | Разметка картинок |
| --- | --- | --- | ---: | --- |
| CISA Advisories | [лента](https://www.cisa.gov/cybersecurity-advisories/all.xml) | rss | 30 | нет |
| CERT-EU Advisories | [лента](https://cert.europa.eu/publications/security-advisories-rss) | rss | 10 | нет |
| CERT-EU Threat Intelligence | [лента](https://cert.europa.eu/publications/threat-intelligence-rss) | rss | 10 | нет |
| CERT-FR Alerts | [лента](https://www.cert.ssi.gouv.fr/alerte/feed/) | rss | 40 | нет |
| CERT-FR Advisories | [лента](https://www.cert.ssi.gouv.fr/avis/feed/) | rss | 40 | нет |
| CERT-FR CTI | [лента](https://www.cert.ssi.gouv.fr/cti/feed/) | rss | 40 | нет |
| JPCERT/CC | [лента](https://blogs.jpcert.or.jp/en/atom.xml) | feed | 15 | есть |
| JVN | [лента](https://jvn.jp/en/rss/jvn.rdf) | RDF | 20 | нет |
| CERT/CC Vulnerability Notes | [лента](https://www.kb.cert.org/vulfeed/) | feed | 15 | нет |
| UK NCSC Reports | [лента](https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml) | rss | 20 | нет |
| Canadian Centre for Cyber Security | [лента](https://www.cyber.gc.ca/webservice/en/rss/alerts) | feed | 50 | нет |
| CERT-Bund | [лента](https://wid.cert-bund.de/content/public/securityAdvisory/rss) | rss | 250 | нет |
| CERT-SE | [лента](https://www.cert.se/feed.rss) | rss | 10 | нет |
| CERT-UA | [лента](https://cert.gov.ua/api/articles/rss) | rss | 9 | нет |
| CERT Polska EN feed | [лента](https://cert.pl/en/rss.xml) | rss | 100 | нет |
| CERT Polska PL feed | [лента](https://cert.pl/rss.xml) | rss | 100 | нет |
| CERT Croatia | [лента](https://www.cert.hr/feed/) | rss | 10 | есть |

### Производители и threat research

| Источник | Feed | Формат | Записей | Разметка картинок |
| --- | --- | --- | ---: | --- |
| Microsoft Security Blog | [лента](https://www.microsoft.com/en-us/security/blog/feed/) | rss | 10 | есть |
| Apple Security Research | [лента](https://security.apple.com/blog/feed.rss) | rss | 14 | нет |
| Apple Releases | [лента](https://developer.apple.com/news/releases/rss/releases.rss) | rss | 273 | нет |
| Google Security Blog | [лента](https://security.googleblog.com/feeds/posts/default) | feed | 25 | есть |
| Google Project Zero | [лента](https://googleprojectzero.blogspot.com/feeds/posts/default) | feed | 10 | есть |
| Chrome Releases | [лента](https://chromereleases.googleblog.com/feeds/posts/default) | feed | 25 | нет |
| Mozilla Security | [лента](https://blog.mozilla.org/security/feed/) | rss | 10 | есть |
| Cisco Talos | [лента](https://blog.talosintelligence.com/rss/) | rss | 15 | есть |
| Cisco PSIRT | [лента](https://tools.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml) | rss | 50 | нет |
| Palo Alto Unit 42 | [лента](https://unit42.paloaltonetworks.com/feed/) | rss | 15 | есть |
| Palo Alto Advisories | [лента](https://security.paloaltonetworks.com/rss.xml) | rss | 25 | нет |
| Fortinet PSIRT | [лента](https://filestore.fortinet.com/fortiguard/rss/ir.xml) | rss | 50 | нет |
| Check Point Research | [лента](https://research.checkpoint.com/feed/) | rss | 15 | есть |
| Securelist | [лента](https://securelist.com/feed/) | rss | 10 | есть |
| SentinelLabs | [лента](https://www.sentinelone.com/labs/feed/) | rss | 10 | есть |
| CrowdStrike | [лента](https://www.crowdstrike.com/en-us/blog/feed/) | rss | 10 | нет |
| Rapid7 | [лента](https://www.rapid7.com/blog/rss/) | rss | 20 | есть |
| Tenable Research | [лента](https://www.tenable.com/blog/feed) | rss | 10 | есть |
| Qualys | [лента](https://blog.qualys.com/feed) | rss | 10 | есть |
| WatchTowr Labs | [лента](https://labs.watchtowr.com/rss/) | rss | 15 | есть |
| Wiz Research | [лента](https://www.wiz.io/feed/rss.xml) | rss | 738 | есть |
| Orca Security | [лента](https://orca.security/resources/blog/feed/) | rss | 10 | есть |
| Sysdig | [лента](https://www.sysdig.com/blog/rss.xml) | rss | 100 | есть |
| Datadog Security Labs | [лента](https://securitylabs.datadoghq.com/rss/feed.xml) | rss | 30 | нет |
| AWS Security | [лента](https://aws.amazon.com/blogs/security/feed/) | rss | 20 | есть |
| Cloudflare | [лента](https://blog.cloudflare.com/tag/security/rss/) | rss | 20 | есть |
| Okta Security | [лента](https://sec.okta.com/rss.xml) | rss | 95 | нет |
| 1Password Blog | [лента](https://blog.1password.com/index.xml) | rss | 100 | есть |
| JetBrains Security | [лента](https://blog.jetbrains.com/security/feed/) | rss | 12 | есть |
| Docker Blog | [лента](https://www.docker.com/blog/feed/) | rss | 10 | есть |
| GitHub Security | [лента](https://github.blog/security/feed/) | rss | 10 | есть |
| GitLab Security | [лента](https://about.gitlab.com/security-releases.xml) | feed | 115 | нет |
| Ivanti | [лента](https://www.ivanti.com/blog/rss) | rss | 19 | нет |
| Sophos Blog | [лента](https://www.sophos.com/en-us/blog/feed) | rss | 9 | нет |
| Proofpoint Blog | [лента](https://www.proofpoint.com/us/blog.xml) | rss | 10 | нет |

### ОС и дистрибутивы

| Источник | Feed | Формат | Записей | Разметка картинок |
| --- | --- | --- | ---: | --- |
| Ubuntu Security Notices | [лента](https://ubuntu.com/security/notices/rss.xml) | rss | 10 | нет |
| Debian Security | [лента](https://www.debian.org/security/dsa-long) | RDF | 30 | нет |
| Red Hat Security | [лента](https://www.redhat.com/en/rss/blog/channel/security) | rss | 10 | нет |
| FreeBSD Security | [лента](https://www.freebsd.org/security/feed.xml) | rss | 80 | нет |

### Исследовательские команды и supply chain

| Источник | Feed | Формат | Записей | Разметка картинок |
| --- | --- | --- | ---: | --- |
| Trail of Bits | [лента](https://blog.trailofbits.com/feed/) | rss | 20 | есть |
| Bishop Fox | [лента](https://bishopfox.com/blog/rss.xml) | rss | 50 | нет |
| PortSwigger Research | [лента](https://portswigger.net/research/rss) | rss | 40 | есть |
| ProjectDiscovery | [лента](https://blog.projectdiscovery.io/rss/) | rss | 20 | нет |
| Sonar Research | [лента](https://www.sonarsource.com/blog/rss.xml) | rss | 20 | есть |
| Snyk | [лента](https://snyk.io/blog/feed/) | rss | 50 | есть |
| JFrog Security | [лента](https://jfrog.com/blog/tag/security/feed/) | rss | 10 | есть |
| ReversingLabs | [лента](https://www.reversinglabs.com/blog/rss.xml) | rss | 50 | есть |
| StepSecurity | [лента](https://www.stepsecurity.io/blog/rss.xml) | rss | 100 | есть |
| Ox Security | [лента](https://www.ox.security/blog/feed/) | rss | 0 | нет |
| Horizon3.ai | [лента](https://horizon3.ai/feed/) | rss | 10 | нет |
| Huntress | [лента](https://www.huntress.com/blog/rss.xml) | rss | 773 | есть |
| SpecterOps | [лента](https://specterops.io/feed/) | rss | 50 | есть |
| Assetnote | [лента](https://www.assetnote.io/resources/research/rss.xml) | rss | 78 | есть |
| Outflank | [лента](https://www.outflank.nl/blog/feed/) | rss | 10 | есть |
| Black Hills Information Security | [лента](https://www.blackhillsinfosec.com/feed/) | rss | 10 | есть |
| Objective-See | [лента](https://objective-see.org/rss.xml) | rss | 137 | нет |
| Moonlock | [лента](https://moonlock.com/feed) | rss | 9 | нет |
| Citizen Lab | [лента](https://citizenlab.ca/feed/) | rss | 10 | нет |
| Amnesty Security Lab | [лента](https://securitylab.amnesty.org/feed/) | rss | 12 | нет |
| EFF Deeplinks | [лента](https://www.eff.org/rss/updates.xml) | rss | 50 | есть |
| Citizen Lab Publications | [лента](https://citizenlab.ca/category/research/feed/) | rss | 10 | есть |
| Google Online Security | [лента](https://blog.google/technology/safety-security/rss/) | rss | 20 | есть |
| OpenSSF | [лента](https://openssf.org/feed/) | rss | 10 | есть |
| RustSec | [лента](https://rustsec.org/feed.xml) | feed | 29 | нет |
| GitHub Security Lab Research | [лента](https://securitylab.github.com/feed.xml) | feed | 0 | нет |
| TrustedSec Feed | [лента](https://trustedsec.com/feed.rss) | rss | 10 | нет |
| Endor Labs Research | [лента](https://www.endorlabs.com/learn/rss.xml) | rss | 100 | есть |
| Intrinsec | [лента](https://www.intrinsec.com/feed/) | rss | 10 | нет |
| Group-IB | [лента](https://www.group-ib.com/blog/feed/) | rss | 375 | есть |
| Positive Security | [лента](https://positive.security/blog/rss.xml) | rss | 15 | есть |
| Censys | [лента](https://censys.com/feed/) | rss | 10 | есть |
| GreyNoise | [лента](https://www.greynoise.io/blog/rss.xml) | rss | 100 | есть |
| Red Canary | [лента](https://redcanary.com/blog/feed/) | rss | 10 | нет |
| Recorded Future Research | [лента](https://www.recordedfuture.com/feed) | rss | 50 | есть |
| Sublime Security | [лента](https://sublime.security/blog/rss.xml) | rss | 100 | есть |
| Quarkslab | [лента](https://blog.quarkslab.com/feeds/all.rss.xml) | feed | 15 | есть |
| OpenSec | [лента](https://opensec.in/blog/feed.xml) | rss | 3 | нет |

### Структурированные данные

| Источник | Feed | Формат | Записей | Разметка картинок |
| --- | --- | --- | ---: | --- |
| Vulnerability-Lookup recent | [лента](https://vulnerability.circl.lu/recent/all.atom) | feed | 10 | нет |
| CERT/CC VINCE | [лента](https://kb.cert.org/vuls/atomfeed/) | feed | 15 | нет |

## JSON и API

| Источник | Адрес | Результат |
| --- | --- | --- |
| Go Vulnerabilities | [endpoint](https://vuln.go.dev/index/vulns.json) | JSON разобран; нужен API-адаптер |
| CISA KEV | [endpoint](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | JSON разобран; нужен API-адаптер |
| FIRST EPSS | [endpoint](https://api.first.org/data/v1/epss?limit=1) | JSON разобран; нужен API-адаптер |
| HIBP public breaches | [endpoint](https://haveibeenpwned.com/api/v3/breaches) | JSON разобран; нужен API-адаптер |
| NVD CVE API | [endpoint](https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1) | JSON разобран; нужен API-адаптер |
| GitHub Reviewed Advisories | [endpoint](https://api.github.com/advisories?per_page=1) | JSON разобран; нужен API-адаптер |
| CIRCL API latest | [endpoint](https://vulnerability.circl.lu/api/last) | JSON разобран; нужен API-адаптер |

## Адреса, которым нужен другой URL, адаптер или повторная проверка

Ошибки ниже относятся к конкретному URL и моменту проверки, не ко всему издателю.

| Источник | Проверенный адрес | Что получилось |
| --- | --- | --- |
| SC Media | [адрес](https://www.scworld.com/feed) | HTML вместо feed |
| CERT Polska | [адрес](https://cert.pl/en/posts/index.xml) | HTTP-ошибка 404 |
| CERT Polska PL | [адрес](https://cert.pl/posts/index.xml) | HTTP-ошибка 404 |
| Australian Cyber Security Centre | [адрес](https://www.cyber.gov.au/rss.xml) | Сетевая ошибка/таймаут |
| CERT-NZ | [адрес](https://www.cert.govt.nz/rss/) | HTTP-ошибка 404 |
| CERT.at | [адрес](https://www.cert.at/en/rss/all) | HTTP-ошибка 404 |
| ENISA | [адрес](https://www.enisa.europa.eu/rss.xml) | HTTP-ошибка 404 |
| Microsoft MSRC | [адрес](https://msrc.microsoft.com/blog/feed/) | HTML вместо feed |
| Google Threat Intelligence | [адрес](https://cloud.google.com/blog/topics/threat-intelligence/rss/) | HTML вместо feed |
| FortiGuard Labs | [адрес](https://www.fortinet.com/blog/threat-research.feed) | HTTP-ошибка 404 |
| Sophos Research | [адрес](https://news.sophos.com/en-us/feed/) | HTTP-ошибка 404 |
| Trend Micro Research | [адрес](https://www.trendmicro.com/en_us/research.html/rss.xml) | HTTP-ошибка 403 |
| Elastic Security Labs | [адрес](https://www.elastic.co/security-labs/rss/feed.xml) | Больше 2 MiB |
| Proofpoint Threat Insight | [адрес](https://www.proofpoint.com/us/threat-insight/rss.xml) | HTTP-ошибка 404 |
| Aqua Nautilus | [адрес](https://www.aquasec.com/blog/feed/) | HTTP-ошибка 404 |
| Atlassian Security | [адрес](https://confluence.atlassian.com/security/rss.xml) | HTTP-ошибка 404 |
| VMware/Broadcom Advisories | [адрес](https://www.vmware.com/security/advisories.xml) | HTTP-ошибка 404 |
| Zoom Security | [адрес](https://explore.zoom.us/en/trust/security/security-bulletin/feed/) | HTML вместо feed |
| Ubuntu Blog Security | [адрес](https://ubuntu.com/blog/topics/security/feed) | HTTP-ошибка 404 |
| SUSE Security | [адрес](https://www.suse.com/support/update/announcement/rss/) | HTTP-ошибка 404 |
| Alpine Security | [адрес](https://security.alpinelinux.org/updates.xml) | HTTP-ошибка 404 |
| OpenBSD Errata | [адрес](https://www.openbsd.org/errata.html) | Сетевая ошибка/таймаут |
| NCC Group | [адрес](https://www.nccgroup.com/us/research-blog/feed/) | HTTP-ошибка 404 |
| GitHub Security Lab | [адрес](https://securitylab.github.com/research/feed.xml) | HTTP-ошибка 404 |
| Semgrep | [адрес](https://semgrep.dev/blog/feed.xml) | HTML вместо feed |
| Socket | [адрес](https://socket.dev/blog/rss.xml) | HTTP-ошибка 404 |
| Endor Labs | [адрес](https://www.endorlabs.com/rss.xml) | HTTP-ошибка 404 |
| Phylum | [адрес](https://blog.phylum.io/rss/) | Сетевая ошибка/таймаут |
| Huntress Researchers | [адрес](https://www.huntress.com/blog/tag/threat-intelligence/rss.xml) | HTTP-ошибка 404 |
| Hunting for Malice | [адрес](https://www.huntress.com/blog/tag/tradecraft/rss.xml) | HTTP-ошибка 404 |
| TrustedSec | [адрес](https://trustedsec.com/blog/rss.xml) | HTTP-ошибка 404 |
| MDSec | [адрес](https://www.mdsec.co.uk/feed/) | Сетевая ошибка/таймаут |
| Synacktiv | [адрес](https://www.synacktiv.com/en/feed/last-blog-articles) | HTTP-ошибка 404 |
| HackerOne | [адрес](https://www.hackerone.com/blog.rss) | HTTP-ошибка 404 |
| Bugcrowd | [адрес](https://www.bugcrowd.com/blog/feed/) | HTML вместо feed |
| ZDI | [адрес](https://www.zerodayinitiative.com/blog?format=rss) | Больше 2 MiB |
| Intego Mac Security | [адрес](https://www.intego.com/mac-security-blog/feed/) | HTTP-ошибка 403 |
| Jamf Threat Labs | [адрес](https://www.jamf.com/blog/rss.xml) | HTTP-ошибка 404 |
| iVerify | [адрес](https://iverify.io/feed) | HTTP-ошибка 404 |
| Openwall oss-security | [адрес](https://www.openwall.com/lists/oss-security/) | HTML вместо feed |
| LWN Security | [адрес](https://lwn.net/headlines/security) | HTTP-ошибка 404 |
| Python Security | [адрес](https://mail.python.org/archives/list/security-announce@python.org/latest) | HTML вместо feed |
| OSV schema and API | [адрес](https://osv.dev/) | HTML вместо feed |
| CVE List V5 | [адрес](https://github.com/CVEProject/cvelistV5) | HTML вместо feed |
| Vulnerability-Lookup | [адрес](https://vulnerability.circl.lu/recent/atom) | HTTP-ошибка 404 |
| CISA Vulnrichment | [адрес](https://github.com/cisagov/vulnrichment) | HTML вместо feed |
| CERT Austria all | [адрес](https://www.cert.at/en/tagesberichte/rss) | HTTP-ошибка 404 |
| NCSC New Zealand | [адрес](https://www.ncsc.govt.nz/feed) | HTTP-ошибка 404 |
| NCSC Finland | [адрес](https://www.kyberturvallisuuskeskus.fi/en/feed/rss) | HTTP-ошибка 404 |
| CERT Spain INCIBE | [адрес](https://www.incibe.es/incibe-cert/alerta-temprana/avisos-seguridad/feed) | HTML вместо feed |
| MSRC Security Update Guide | [адрес](https://api.msrc.microsoft.com/update-guide/rss) | Больше 2 MiB |
| Microsoft MSRC current blog | [адрес](https://www.microsoft.com/en-us/msrc/blog/feed/) | HTTP-ошибка 404 |
| Aqua Blog | [адрес](https://www.aquasec.com/blog/feed) | HTTP-ошибка 404 |
| NCC Group Research | [адрес](https://research.nccgroup.com/feed/) | HTML вместо feed |
| Synacktiv Publications | [адрес](https://www.synacktiv.com/en/feed) | HTTP-ошибка 403 |
| Jamf Blog Feed | [адрес](https://www.jamf.com/blog/feed/) | HTTP-ошибка 404 |
| Jamf Resources | [адрес](https://www.jamf.com/resources/rss/) | HTTP-ошибка 404 |
| Socket Blog Feed | [адрес](https://socket.dev/blog/feed) | HTTP-ошибка 404 |
| HackerOne Blog | [адрес](https://www.hackerone.com/blog/feed) | HTTP-ошибка 404 |
| Bugcrowd Blog Feed | [адрес](https://www.bugcrowd.com/blog/feed) | HTML вместо feed |
| SEKOIA | [адрес](https://blog.sekoia.io/feed/) | HTTP-ошибка 403 |
| Orange Cyberdefense CERT | [адрес](https://www.cert-orange-cyberdefense.com/feed/) | Сетевая ошибка/таймаут |
| Doyensec | [адрес](https://blog.doyensec.com/feed.xml) | HTTP-ошибка 404 |
| Cure53 | [адрес](https://cure53.de/feed.xml) | HTTP-ошибка 404 |
| Cado Security | [адрес](https://www.cadosecurity.com/blog/rss.xml) | HTML вместо feed |
| ReliaQuest | [адрес](https://www.reliaquest.com/blog/feed/) | HTTP-ошибка 404 |
| WithSecure Labs | [адрес](https://labs.withsecure.com/publications/rss.xml) | HTML вместо feed |
| F-Secure | [адрес](https://www.f-secure.com/en/articles/rss) | HTTP-ошибка 404 |
| ZeroFox | [адрес](https://www.zerofox.com/blog/feed/) | HTTP-ошибка 403 |
| Abnormal Security | [адрес](https://abnormal.ai/blog/rss.xml) | HTTP-ошибка 404 |
| Push Security | [адрес](https://pushsecurity.com/blog/rss.xml) | HTTP-ошибка 404 |
| Socket Security Research | [адрес](https://socket.dev/blog/rss) | HTTP-ошибка 404 |
| Calif | [адрес](https://calif.io/rss.xml) | HTML вместо feed |
| Watchful Eye Mac | [адрес](https://www.virusbulletin.com/rss/vbblog) | HTTP-ошибка 404 |

## Проверка после подключения на Spark

Финальный контейнер `ward-news` собрал 1 384 записи из 119 настроенных лент,
объединил 54 дубля и опубликовал 100 карточек от 45 издателей. 106 лент дали
подходящие записи; у 11 не было подходящих свежих материалов, две временно
не отвечали из сети Spark. Эти состояния отмечены в логах и повторяются при
следующем обновлении; число настроенных источников не означает 119 успешных
ответов в каждом цикле.

Проверена Ed25519-подпись опубликованного манифеста штатным `snapshot.Verify`
с ключом `apps/macos/OfficialFeed.pub`; сохранены 896 объектов базы и карточки
с диагностикой. Дата создания базы и её срок действия при news-only обновлении
остались прежними. В установленном Ward после News → Refresh появились новые
издатели без пересборки клиента. Новости обновляются отдельным контейнером
каждые 30 минут. Git push при выкладке не выполнялся.
