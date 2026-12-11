# Клиентские сертификаты в NiFi

Связанные документы: [ранбук](runbook.md) · [скрипт выдачи прав](../scripts/grant.py)

## Оглавление

1. [Модель доверия](#1-модель-доверия)
2. [Выпуск CA и сертификатов](#2-выпуск-ca-и-сертификатов)
3. [Проверка перед раздачей](#3-проверка-перед-раздачей)
4. [Добавление CA в truststore](#4-добавление-ca-в-truststore)
5. [Отклонён клиентский сертификат](#5-отклонён-клиентский-сертификат)
6. [Identity и порядок DN](#6-identity-и-порядок-dn)
7. [Импорт сертификата на рабочую машину](#7-импорт-сертификата-на-рабочую-машину)
8. [Раздача и гигиена](#8-раздача-и-гигиена)
9. [Отзыв и ротация](#9-отзыв-и-ротация)
10. [Чек-лист нового пользователя](#10-чек-лист-нового-пользователя)

## 1. Модель доверия

```
свой CA → клиентский сертификат (clientAuth) → CA в truststore NiFi
        → identity = subject DN → пользователь в Users → группа → политики
```

- NiFi не хранит пароли пользователей: аутентификация внешняя (сертификаты, LDAP, OIDC).
- «Роль» в NiFi = группа + набор политик, отдельного понятия «роль» нет.
- Парольный админ (`single-user-provider`) и сертификаты работают одновременно.

> **Безопасность.** В NiFi 1.14.0–2.12.0 запросы с клиентским сертификатом шли без CSRF-защиты
> (CVE-2026-116636). Исправлено в 2.13.0 — не опускаться ниже этой версии.

## 2. Выпуск CA и сертификатов

```bash
sudo mkdir -p /opt/nifi/ca/{certs,private,p12}
sudo chown -R "$USER":"$USER" /opt/nifi/ca
chmod 700 /opt/nifi/ca/private
cd /opt/nifi/ca

# CA — ОДИН РАЗ. Повторный запуск ломает доверие ко всем выданным сертификатам.
[ -f private/ca.key ] || openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
  -keyout private/ca.key -out certs/ca.crt -subj "/O=Org/CN=Org NiFi Client CA"

cat > client.ext <<'EOF'
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOF

for U in ivan olga petr anna sergey maria dmitry; do
  openssl req -newkey rsa:2048 -sha256 -nodes \
    -keyout "private/$U.key" -out "$U.csr" -subj "/OU=NIFI/CN=$U"
  openssl x509 -req -in "$U.csr" -CA certs/ca.crt -CAkey private/ca.key -CAcreateserial \
    -out "certs/$U.crt" -days 365 -sha256 -extfile client.ext
  PASS=$(openssl rand -base64 12)
  openssl pkcs12 -export -in "certs/$U.crt" -inkey "private/$U.key" -certfile certs/ca.crt \
    -name "$U" -out "p12/$U.p12" -passout pass:"$PASS"
  echo "$U : $PASS" >> p12/passwords.txt
done
chmod 600 p12/passwords.txt
rm -f ./*.csr
```

Порядок в `-subj` важен, см. [§6](#6-identity-и-порядок-dn).

## 3. Проверка перед раздачей

```bash
cd /opt/nifi/ca
openssl pkcs12 -info -in p12/ivan.p12 -noout
openssl verify -CAfile certs/ca.crt certs/ivan.crt                  # ждём OK
openssl x509 -in certs/ivan.crt -noout -subject -dates -ext extendedKeyUsage
```

Должно быть `TLS Web Client Authentication` и неистёкший срок.

Сроки по всем сразу:

```bash
for f in certs/*.crt; do printf '%-20s ' "$(basename "$f")"; openssl x509 -in "$f" -noout -enddate; done
```

## 4. Добавление CA в truststore

Пути и пароли подставлять **inline**: переменные из другой shell-сессии не доедут
(иначе `keytool error: FileNotFoundException ./conf/truststore.p12`).

```bash
KT=/usr/lib/jvm/java-21-openjdk-amd64/bin/keytool
grep -E '^nifi.security.(keystore|truststore)' /opt/nifi/current/conf/nifi.properties

sudo "$KT" -importcert -noprompt -alias nifi-client-ca \
  -file /opt/nifi/ca/certs/ca.crt \
  -keystore /opt/nifi/current/conf/truststore.p12 -storetype PKCS12 -storepass 'TRUSTSTORE_PASS'

sudo "$KT" -list -keystore /opt/nifi/current/conf/truststore.p12 \
  -storetype PKCS12 -storepass 'TRUSTSTORE_PASS' | grep -i ca

sudo systemctl restart nifi     # autoreload по умолчанию выключен
```

Существующие записи не удалять: серверный сертификат и предыдущие CA должны остаться.

## 5. Отклонён клиентский сертификат

`ERR_BAD_SSL_CLIENT_AUTH_CERT` = сертификат отправлен, но сервер отверг его на TLS-уровне.

Решающий тест с сервера:

```bash
cd /opt/nifi/ca
curl -vk --cert certs/ivan.crt --key private/ivan.key \
  https://127.0.0.1:8443/nifi-api/flow/current-user
```

| Результат | Вывод |
|---|---|
| JSON с identity | сервер принимает; проблема в `.p12` у пользователя или в выборе сертификата браузером |
| `403 Unknown user` | TLS в порядке, пользователя нет в Users |
| ошибка TLS / `unknown ca` | сертификат не доверенный или без `clientAuth` |

Сравнение с рабочим сертификатом:

```bash
openssl x509 -in certs/ivan.crt -noout -issuer -subject -serial -dates -ext extendedKeyUsage,keyUsage
openssl x509 -in certs/ca.crt   -noout -fingerprint -sha256
```

| Находка | Лечение |
|---|---|
| Issuer / отпечаток CA не совпадает с записью в truststore | добавить актуальный CA новым алиасом ([§4](#4-добавление-ca-в-truststore)) и рестартовать |
| нет `clientAuth` в EKU | перевыпустить с `client.ext` |
| истёк или `notBefore` в будущем | перевыпустить, проверить `date` на ВМ |
| хэши `crt` и `key` не совпадают | пара битая, перевыпустить |

```bash
openssl x509 -in certs/ivan.crt -noout -modulus | openssl sha256
openssl rsa  -in private/ivan.key -noout -modulus | openssl sha256
```

## 6. Identity и порядок DN

Java разворачивает порядок RDN относительно `openssl -subj`:

| `-subj` | Identity в NiFi |
|---|---|
| `/CN=ivan/OU=NIFI` | `OU=NIFI, CN=ivan` |
| `/OU=NIFI/CN=ivan` | `CN=ivan, OU=NIFI` |

Эталон — сам NiFi, а не предположения:

```bash
curl -sk --cert certs/ivan.crt --key private/ivan.key \
  https://127.0.0.1:8443/nifi-api/flow/current-user
sudo grep -i 'unknown user\|does not have permission' /opt/nifi/current/logs/nifi-user.log | tail
```

Пробел после запятой — часть строки, копировать посимвольно.

Опция «короткие имена» (требует пересоздания пользователей и политик):

```properties
nifi.security.identity.mapping.pattern.dn=^.*CN=([^,]+).*$
nifi.security.identity.mapping.value.dn=$1
nifi.security.identity.mapping.transform.dn=NONE
```

## 7. Импорт сертификата на рабочую машину

### Windows + Chrome/Edge

Двойной клик по `.p12` → **Current User** → хранилище **Personal** → пароль.
Проверка: `certmgr.msc` → Личные → Сертификаты (должен быть закрытый ключ).

### macOS

Keychain Access → раздел **login** → перетащить `.p12` → пароль.

### Firefox (любая ОС)

Settings → Privacy & Security → Certificates → View Certificates →
**Your Certificates** → Import.

### Linux + Chrome/Chromium/Brave

```bash
sudo apt install -y libnss3-tools
mkdir -p ~/.pki/nssdb
certutil -N -d sql:"$HOME/.pki/nssdb" --empty-password 2>/dev/null || true
pk12util -i ~/certs/ivan.p12 -d sql:"$HOME/.pki/nssdb"
certutil -L -d sql:"$HOME/.pki/nssdb"
```

Полностью закрыть браузер и открыть заново.

### Linux + Firefox через терминал

Firefox должен быть закрыт, иначе база заблокирована.

```bash
ls -d ~/.mozilla/firefox/*/ ~/snap/firefox/common/.mozilla/firefox/*/ 2>/dev/null
pk12util -i ~/certs/ivan.p12 -d sql:"$HOME/snap/firefox/common/.mozilla/firefox/XXXX.default-release"
```

### Совместимость и доверие

- Старая NSS или Windows не принимает `.p12` от OpenSSL 3 → переупаковать:
  `-certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1`.
- CA в системное доверие (только для `curl`/`wget`; предупреждение браузера о серверном
  сертификате это не убирает):

```bash
sudo cp ca.crt /usr/local/share/ca-certificates/nifi-client-ca.crt
sudo update-ca-certificates
```

- Сертификат «залипает»: сменить идентичность = закрыть все окна браузера или другой профиль.
  Чтобы войти паролем — **Cancel** в окне выбора сертификата.

## 8. Раздача и гигиена

- Файл `.p12` и пароль — **разными каналами**.
- Не раздавать `private/*.key` и особенно `private/ca.key`.
- После импорта файл можно удалить: `shred -u ~/certs/ivan.p12`.
- Пароли — в менеджер паролей, затем `shred -u /opt/nifi/ca/p12/passwords.txt`.
- В репозиторий не коммитить ключи, `.p12`, `passwords.txt` (см. `.gitignore`).

## 9. Отзыв и ротация

| Задача | Действие |
|---|---|
| Отключить человека немедленно | удалить его в **Users** — авторизация исчезает сразу |
| Потерян `.p12` или пароль | переупаковать из `crt` + `key`, перевыпуск не нужен |
| Плановая ротация | клиентские серты 365 дней, CA 10 лет; напоминание в календаре |
| Утерян `ca.key` | подписывать им больше нельзя; выпустить новый CA, добавить в truststore, перевыпустить всех |

```bash
openssl pkcs12 -export -in certs/ivan.crt -inkey private/ivan.key \
  -certfile certs/ca.crt -name ivan -out p12/ivan-new.p12
```

Жёсткий отзыв на уровне TLS — через OCSP (`nifi.security.ocsp.responder.url`), для небольшой
команды избыточен.

## 10. Чек-лист нового пользователя

1. Выпустить сертификат существующим CA (`clientAuth`, 365 дней), CA не трогать.
2. Узнать точный identity: `current-user` или `nifi-user.log`.
3. Создать пользователя в **Users** с этой строкой.
4. Добавить в группу (`nifi-admins` / `nifi-devs` / `nifi-viewers`).
5. Выдать группе политики: `/flow` read + read/write на её PG (+ operate) —
   [скриптом](../scripts/grant.py) или через UI.
6. Передать `.p12` и пароль разными каналами.
7. Импорт в браузер ([§7](#7-импорт-сертификата-на-рабочую-машину)), проверка `current-user`
   и `process-groups/root` → 200.
8. Негативный тест: чужая PG должна давать 403.
