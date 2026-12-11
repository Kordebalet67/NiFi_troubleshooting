## Apache NiFi 2.13.0 — эксплуатация

Инфраструктура: Ubuntu VM, NiFi за systemd, авторизация `managed-authorizer`
(парольный администратор + клиентские сертификаты для команды).

| Документ | О чём |
|---|---|
| [docs/runbook.md](docs/runbook.md) | траблшутинг: сервис и петля рестартов, права на conf, политики, NAR, REST и SNI, логи |
| [docs/certificates.md](docs/certificates.md) | свой CA, выпуск и проверка сертификатов, доверие в truststore, импорт на Linux/Windows/macOS, отзыв и ротация |
| [scripts/grant.py](scripts/grant.py) | выдача набора политик пользователю или группе (`admin` / `developer` / `viewer`) |

### Частые команды

```bash
sudo systemctl status nifi --no-pager
sudo tail -f /opt/nifi/current/logs/nifi-user.log
curl -sk -o /dev/null -w '%{http_code}\n' https://127.0.0.1:8443/nifi/
python3 scripts/grant.py --list
```

### Правила, которые экономят часы

- Управление сервисом только через `systemctl`, без `bin/nifi.sh start`.
- `curl` к API — по IP: обращение по `localhost` даёт `400 Invalid SNI`.
- Identity пользователя брать из `current-user` или `nifi-user.log`, а не из шаблонов.
- Серый тулбар = нет `write` на процесс-группу; `Failed to load extension types` = проверь `lib/*.nar`.
- Секреты (`*.key`, `*.p12`, `passwords.txt`, `nifi.properties`) в репозиторий не попадают.# NiFi_troubleshooting
Description of problems I got during installation and configuring Apache NiFi and how solved them
