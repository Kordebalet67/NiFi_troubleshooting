# NiFi 2.13.0 — ранбук по траблшутингу

Проверено на Ubuntu VM: NiFi 2.13.0, Java 21, `managed-authorizer`
(парольный админ + клиентские сертификаты).

Связанные документы: [сертификаты](certificates.md) · [скрипт выдачи прав](../scripts/grant.py)

## Оглавление

1. [Окружение](#1-окружение)
2. [Золотые правила](#2-золотые-правила)
3. [Быстрая диагностика](#3-быстрая-диагностика)
4. [Каталог проблем](#4-каталог-проблем)
5. [Сервис и петля рестартов](#5-сервис-и-петля-рестартов)
6. [Права на файлы конфигурации](#6-права-на-файлы-конфигурации)
7. [Схема аутентификации](#7-схема-аутентификации)
8. [Авторизация и политики](#8-авторизация-и-политики)
9. [Расширения NAR и серый тулбар](#9-расширения-nar-и-серый-тулбар)
10. [REST API и SNI](#10-rest-api-и-sni)
11. [Логи](#11-логи)
12. [Ложные следы](#12-ложные-следы)
13. [Приёмка после изменений](#13-приёмка-после-изменений)
- [Приложение A. Хранение CVE](#приложение-a-хранение-cve)

## 1. Окружение

| Параметр | Значение |
|---|---|
| NIFI_HOME | `/opt/nifi/nifi-2.13.0` (симлинк `/opt/nifi/current`) |
| Пользователь сервиса | `nifi` |
| Unit | `/etc/systemd/system/nifi.service` + drop-in `10-java.conf` |
| Java | `/usr/lib/jvm/java-21-openjdk-amd64` |
| UI / API | `https://<IP>:8443/nifi`, `https://<IP>:8443/nifi-api` |
| CA и сертификаты | `/opt/nifi/ca/{certs,private,p12}` |
| Логи | `/opt/nifi/current/logs/{nifi-app,nifi-user,nifi-bootstrap}.log` |

## 2. Золотые правила

1. Только `systemctl start|stop|restart nifi`. Никаких `bin/nifi.sh start` вручную.
2. `status=143` при остановке — норма (SIGTERM), не авария.
3. Команды по файлам NiFi — через `sudo` или от `nifi`: `lib` и `work/nar` имеют режим 770/750.
4. Источник истины об identity — сам NiFi (`current-user`, `nifi-user.log`).
5. Для `curl` использовать **IP**, а не `localhost` ([§10](#10-rest-api-и-sni)).
6. Перед правками бэкапить `users.xml`, `authorizations.xml`, `nifi.properties`, `ca.key`.

## 3. Быстрая диагностика

```bash
sudo systemctl status nifi --no-pager | head -20
sudo ss -tlnp | grep 8443
ps -eo pid,user,etime,cmd | grep -E '[o]rg.apache.nifi'
curl -sk -o /dev/null -w 'UI: %{http_code}\n' https://127.0.0.1:8443/nifi/
sudo tail -n 60 /opt/nifi/current/logs/nifi-app.log
sudo tail -n 30 /opt/nifi/current/logs/nifi-user.log
free -h; df -h /opt
```

## 4. Каталог проблем

| Симптом | Куда идти |
|---|---|
| `Failed to get run command`, счётчик рестартов растёт | [§5](#5-сервис-и-петля-рестартов) |
| `unwritable` / `permission denied` при правке conf | [§6](#6-права-на-файлы-конфигурации) |
| `ERR_BAD_SSL_CLIENT_AUTH_CERT` | [certificates.md §5](certificates.md#5-отклонён-клиентский-сертификат) |
| `Unknown user with identity ...` | [certificates.md §6](certificates.md#6-identity-и-порядок-dn) |
| `Unable to view the user interface` | [§8](#8-авторизация-и-политики) |
| Тулбар серый, процессор не создаётся | [§8](#8-авторизация-и-политики), [§9](#9-расширения-nar-и-серый-тулбар) |
| `Failed to load extension types` | [§9](#9-расширения-nar-и-серый-тулбар) |
| `400 Invalid SNI`, `HTTP_CODE=000`, «токен длиной 369» | [§10](#10-rest-api-и-sni) |
| Вошёл не под тем пользователем | [§7](#7-схема-аутентификации) |

## 5. Сервис и петля рестартов

**Причина:** осиротевший процесс NiFi и протухшие pid-файлы. Bootstrap видит живой
процесс и отказывается выдать команду запуска.

```bash
sudo systemctl stop nifi
sudo systemctl reset-failed nifi
ps -eo pid,user,cmd | grep -E '[o]rg.apache.nifi'
sudo pkill -f 'org.apache.nifi.bootstrap.RunNiFi'
sudo pkill -f 'org.apache.nifi.NiFi'
sleep 10
ls -la /opt/nifi/current/run/ 2>/dev/null
sudo rm -f /opt/nifi/current/run/nifi.pid /opt/nifi/current/run/nifi-bootstrap.pid
sudo systemctl start nifi
```

Критичные директивы unit:

```ini
Type=simple
User=nifi
ExecStart=/opt/nifi/current/bin/nifi.sh run
SuccessExitStatus=143
Restart=on-failure
RestartSec=15
TimeoutStopSec=180
StartLimitIntervalSec=300
StartLimitBurst=5
```

Heap задаётся в `conf/bootstrap.conf` (`java.arg.2=-Xms…`, `java.arg.3=-Xmx…`).
`-Xmx` должен влезать в RAM вместе с ОС.

## 6. Права на файлы конфигурации

`conf/*` принадлежит `nifi:nifi`, обычный пользователь писать не может.

```bash
# редактор через sudo
sudo nano /opt/nifi/current/conf/authorizers.xml

# подготовить у себя и положить на место с правильным владельцем
sudo cp -a /opt/nifi/current/conf/authorizers.xml{,.bak.$(date +%F-%H%M)}
sudo install -o nifi -g nifi -m 640 ~/authorizers.xml /opt/nifi/current/conf/authorizers.xml

# правка свойства без редактора
sudo sed -i 's|^nifi.security.user.authorizer=.*|nifi.security.user.authorizer=managed-authorizer|' \
  /opt/nifi/current/conf/nifi.properties
```

`sudo echo "..." >> file` не работает: редирект выполняет твоя оболочка.
Нужен `sudo tee -a` или `sudo sed -i`.

## 7. Схема аутентификации

Парольный админ и клиентские сертификаты работают одновременно.

```properties
nifi.security.user.login.identity.provider=single-user-provider
nifi.security.user.authorizer=managed-authorizer
nifi.security.allow.anonymous.authentication=false
```

- Пароль есть только у identity из `single-user-provider` (например `kordebalet`).
- Остальные входят по сертификату, их identity — DN.
- Блок `single-user-authorizer` в `authorizers.xml` можно оставить, пока используется
  `single-user-provider`. Уберёшь провайдер — закомментируй блок, иначе `AuthorizerCreationException`.
- `Initial Admin Identity` даёт стартовые права **одному** пользователю.
  `Initial User Identity` только создаёт запись **без прав**.
- `users.xml` и `authorizations.xml` генерируются **только при первом старте**.
  Ошибся в identity → поправь конфиг, удали оба файла, рестарт.

**Две идентичности-близнеца:** `kordebalet` (пароль) и `OU=NIFI, CN=kordebalet` (сертификат) —
разные пользователи с разными правами. Браузер с установленным сертификатом подставляет его
автоматически. Чтобы войти паролем — **Cancel** в окне выбора сертификата или другой профиль браузера.

## 8. Авторизация и политики

| Право | Ресурс / действие | Эффект |
|---|---|---|
| view the UI | `/flow` read | холст вместо `Unable to view the user interface` |
| view the component | `/process-groups/<id>` read | видеть содержимое |
| **modify the component** | `/process-groups/<id>` **write** | **активный тулбар, создание процессоров** |
| operate the component | `/operation/process-groups/<id>` write | старт/стоп |
| view the data | `/data/process-groups/<id>` read | содержимое очередей и provenance |
| access the controller | `/controller` read+write | сервисы, reporting tasks |
| access all policies | `/policies` read+write | управление политиками |
| access users/groups | `/tenants` read+write | пользователи и группы |
| access restricted components | `/restricted-components` write | только ExecuteProcess/ExecuteScript и подобные |

Где выдавать в UI:
- глобальные — **Global Menu → Policies**;
- компонентные — **ПКМ по канвасу или компоненту → Manage Access Policies**;
- состав групп — **Global Menu → Users**.

Правила:
- `Groups []` в логе = пользователь не в группе, политики группы на него не действуют.
- Группы из `Initial Group Identity` создаются **пустыми**, состав наполняется вручную.
- Политики наследуются вниз от родительской PG; явная политика на дочерней перекрывает наследование.
  Deny нет, поэтому `write` на root PG = права на всё дерево.
- Массовая выдача — [скриптом](../scripts/grant.py).

## 9. Расширения NAR и серый тулбар

Две разные причины, различать обязательно.

### A. Не загружены расширения

```bash
sudo ls /opt/nifi/nifi-2.13.0/lib/*.nar | wc -l                    # ожидаем 100+
sudo -u nifi ls /opt/nifi/nifi-2.13.0/work/nar/extensions/ | wc -l
sudo -u nifi ls /opt/nifi/nifi-2.13.0/work/nar/framework/ | wc -l
```

Если в `lib` ноль — исходные `.nar` отсутствуют. Восстановление из дистрибутива:

```bash
cd /tmp
unzip -o /tmp/nifi-2.13.0-bin.zip 'nifi-2.13.0/lib/*.nar'
sudo cp -av /tmp/nifi-2.13.0/lib/*.nar /opt/nifi/nifi-2.13.0/lib/
sudo chown nifi:nifi /opt/nifi/nifi-2.13.0/lib/*.nar
sudo systemctl stop nifi
sudo rm -rf /opt/nifi/nifi-2.13.0/work/nar/*
sudo systemctl start nifi
sleep 60
sudo -u nifi ls /opt/nifi/nifi-2.13.0/work/nar/extensions/ | wc -l
```

Старые версии на `downloads.apache.org` отдают 404 — брать `archive.apache.org/dist/nifi/<ver>/`.

### B. NAR на месте, но тулбар серый

Не хватает `write` на процесс-группу ([§8](#8-авторизация-и-политики)).
После выдачи прав — `Ctrl+Shift+R`: сообщение об ошибке кэшируется в UI.

## 10. REST API и SNI

### 400 Invalid SNI

Jetty сверяет TLS-SNI с серверным сертификатом, имени `localhost` в нём нет.
Для IP-литералов SNI не отправляется, поэтому:

```bash
NIFI=https://127.0.0.1:8443
# либо по имени из серверного сертификата:
curl -sk --resolve "$CN:8443:127.0.0.1" "https://$CN:8443/nifi-api/flow/current-user"
```

### Токен: проверять, что это JWT

```bash
code=$(curl -sk -o /tmp/tok.txt -w '%{http_code}' -X POST "$NIFI/nifi-api/access/token" \
  --data-urlencode 'username=kordebalet' --data-urlencode 'password=PASSWORD')
echo "code=$code"; head -c 20 /tmp/tok.txt; echo      # ждём 201 и eyJ...
TOKEN=$(cat /tmp/tok.txt)
```

- Не смешивать `-w` с телом в одной переменной: HTML ошибки попадёт в `Bearer`,
  curl откажется отправлять запрос → `HTTP_CODE=000`.
- «Токен» длиной ~369 символов, начинающийся с `<html>` — страница ошибки, не JWT.
- Сертификатные пользователи не могут получить токен по паролю (400). Для них:

```bash
curl -sk --cert certs/ivan.crt --key private/ivan.key "$NIFI/nifi-api/flow/current-user"
curl -sk --cert-type P12 --cert ivan.p12:'PASSWORD' "$NIFI/nifi-api/flow/current-user"
```

### Корректные endpoint'ы

```
GET  /nifi-api/flow/current-user
GET  /nifi-api/flow/processor-types
GET  /nifi-api/process-groups/root
GET  /nifi-api/tenants/users
GET  /nifi-api/tenants/user-groups
GET  /nifi-api/policies/{action}/{urlencoded-resource}   # /policies/read/%2Fflow
POST /nifi-api/policies
PUT  /nifi-api/policies/{id}                             # с revision из GET
```

`GET /nifi-api/policies` (список всех политик) не существует.

## 11. Логи

| Файл | Что искать |
|---|---|
| `nifi-app.log` | старт, NAR, `AuthorizerCreationException`, `Unable to locate initial admin` |
| `nifi-user.log` | `Unknown user with identity`, `Identity [...] Groups [...] does not have permission` |
| `nifi-bootstrap.log` | запуск и остановка, `Failed to get run command` |
| `journalctl -u nifi` | падения сервиса, петля рестартов |

```bash
sudo grep -iE 'error|exception|denied|unknown user' /opt/nifi/current/logs/nifi-app.log | tail -30
sudo tail -f /opt/nifi/current/logs/nifi-user.log
```

## 12. Ложные следы

- `chmod 775` на `work` не лечил `Failed to load extension types`: права были в порядке,
  причина — отсутствие `lib/*.nar`.
- `ls` без `sudo` на каталогах 770 даёт `Permission denied` и ложный «0 файлов».
  Проверять `sudo ls` или `sudo -u nifi ls`.
- `access restricted components` не нужна для обычных процессоров.
- `GET /nifi-api/policies` не существует.
- `keytool -printcert` печатает DN в Java-порядке — сверять с тем, что видит NiFi.
- `status=143` и `Active: active … 13ms ago` — не ошибки.

## 13. Приёмка после изменений

```bash
# 1. сервис и порт
sudo systemctl is-active nifi; sudo ss -tlnp | grep 8443

# 2. расширения отдаются
curl -sk -o /tmp/pt.json -w 'processor-types: %{http_code}\n' \
  -H "Authorization: Bearer $TOKEN" "$NIFI/nifi-api/flow/processor-types"
python3 -c 'import json;print("типов:",len(json.load(open("/tmp/pt.json"))["processorTypes"]))'

# 3. права конкретного пользователя
curl -sk --cert certs/ivan.crt --key private/ivan.key \
  "$NIFI/nifi-api/flow/current-user" | python3 -m json.tool | head -40

# 4. негативный тест: чужая PG должна давать 403
```

Чек-лист нового пользователя — [certificates.md §10](certificates.md#10-чек-лист-нового-пользователя).

## Приложение A. Хранение CVE

- Основное хранилище — PostgreSQL + `jsonb`: сырьё 1:1 в `cve_raw`, нормализация — производная проекция.
- Разнотипность карточек не требует Mongo: `jsonb` хранит документы любой формы без приведения.
- Загрузка идемпотентна: `ON CONFLICT ... DO UPDATE ... WHERE last_modified < EXCLUDED.last_modified`.
- Приоритизация (CVE ↔ активы ↔ EPSS ↔ KEV) — join'ы, ради них и берётся SQL.
- CSV — плоские фиды (EPSS) и выгрузки; JSON-файлы — landing-архив;
  ad-hoc аналитика — DuckDB `read_json_auto(..., union_by_name=true)`.
- Mongo оправдан при профиле «достать карточку целиком», отдельном хосте и наличии AVX;
  multi-doc транзакции требуют replica set.
