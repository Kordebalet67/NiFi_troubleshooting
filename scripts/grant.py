#!/usr/bin/env python3
"""
Выдача политик доступа в Apache NiFi 2.x пользователю или группе.

Примеры:
    python3 scripts/grant.py --list
    python3 scripts/grant.py --target "OU=NIFI, CN=ivan" --role developer
    python3 scripts/grant.py --group nifi-admins --role admin
    python3 scripts/grant.py --target "CN=ivan, OU=NIFI" --role viewer --process-group <uuid>
    python3 scripts/grant.py --group nifi-devs --role developer --dry-run

Пароль админа: переменная окружения NIFI_ADMIN_PASSWORD или интерактивный ввод.
Base URL по умолчанию использует IP: при обращении по имени Jetty может вернуть 400 Invalid SNI.
Подробности: docs/runbook.md, docs/certificates.md
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

ROLES: dict[str, list[tuple[str, str]]] = {
    # ресурс, действие; {pg} подставляется id процесс-группы
    "admin": [
        ("/flow", "read"),
        ("/process-groups/{pg}", "read"),
        ("/process-groups/{pg}", "write"),
        ("/operation/process-groups/{pg}", "write"),
        ("/controller", "read"), ("/controller", "write"),
        ("/policies", "read"), ("/policies", "write"),
        ("/tenants", "read"), ("/tenants", "write"),
        ("/provenance", "read"),
        ("/system", "read"),
        ("/counters", "read"), ("/counters", "write"),
        ("/restricted-components", "write"),
    ],
    "developer": [
        ("/flow", "read"),
        ("/process-groups/{pg}", "read"),
        ("/process-groups/{pg}", "write"),
        ("/operation/process-groups/{pg}", "write"),
        ("/data/process-groups/{pg}", "read"),
        ("/provenance", "read"),
        ("/system", "read"),
    ],
    "viewer": [
        ("/flow", "read"),
        ("/process-groups/{pg}", "read"),
    ],
}

# без этих политик пользователь не сможет работать
CRITICAL = {("/flow", "read"), ("/process-groups/{pg}", "write")}


class NiFiClient:
    def __init__(self, base_url: str, ca_file: str | None = None) -> None:
        self.base = base_url.rstrip("/") + "/nifi-api"
        if ca_file:
            self.ctx = ssl.create_default_context(cafile=ca_file)
        else:
            self.ctx = ssl.create_default_context()
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.token: str | None = None

    def call(self, method: str, path: str, *, body=None, form=None, auth: bool = True):
        headers: dict[str, str] = {}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if auth and self.token:
            headers["Authorization"] = "Bearer " + self.token

        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self.ctx) as resp:
                text = resp.read().decode()
                return resp.status, self._parse(text)
        except urllib.error.HTTPError as exc:
            return exc.code, self._parse(exc.read().decode())
        except urllib.error.URLError as exc:
            return 0, str(exc.reason)

    @staticmethod
    def _parse(text: str):
        text = text.strip()
        if text.startswith("{") or text.startswith("["):
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return text
        return text

    def login(self, username: str, password: str) -> None:
        status, payload = self.call(
            "POST", "/access/token",
            form={"username": username, "password": password}, auth=False,
        )
        if status != 201 or not isinstance(payload, str) or not payload.startswith("eyJ"):
            hint = ""
            if isinstance(payload, str) and "Invalid SNI" in payload:
                hint = "\nПодсказка: обращайся по IP, например --base-url https://127.0.0.1:8443"
            raise SystemExit(f"Не удалось получить токен (HTTP {status}).{hint}\n{str(payload)[:300]}")
        self.token = payload


def resolve_process_group(client: NiFiClient, uuid: str | None) -> str:
    if uuid:
        return uuid
    status, payload = client.call("GET", "/process-groups/root")
    if status != 200:
        raise SystemExit(f"Не удалось получить root process group (HTTP {status}): {payload}")
    return payload["id"]


def resolve_principal(client: NiFiClient, target: str | None, group: str | None):
    """Возвращает (поле, id, читаемое имя)."""
    if group:
        status, payload = client.call("GET", "/tenants/user-groups")
        if status != 200:
            raise SystemExit(f"Не удалось получить группы (HTTP {status}): {payload}")
        for item in payload["userGroups"]:
            if item["component"]["identity"] == group:
                return "userGroups", item["component"]["id"], group
        raise SystemExit(f"Группа не найдена: {group}")

    status, payload = client.call("GET", "/tenants/users")
    if status != 200:
        raise SystemExit(f"Не удалось получить пользователей (HTTP {status}): {payload}")
    for item in payload["users"]:
        if item["component"]["identity"] == target:
            return "users", item["component"]["id"], target
    known = "\n".join("  " + u["component"]["identity"] for u in payload["users"])
    raise SystemExit(f"Пользователь не найден: {target}\nИзвестные identity:\n{known}")


def grant(client: NiFiClient, field: str, principal_id: str,
          resource: str, action: str, dry_run: bool) -> tuple[bool, str]:
    encoded = urllib.parse.quote(resource, safe="")
    status, policy = client.call("GET", f"/policies/{action}/{encoded}")

    if status == 200 and isinstance(policy, dict) and "component" in policy:
        component = policy["component"]
        principals = component.get(field) or []
        if any(p["id"] == principal_id for p in principals):
            return True, "skip (уже есть)"
        if dry_run:
            return True, "PUT (dry-run)"
        principals.append({"id": principal_id})
        component[field] = principals
        status, payload = client.call(
            "PUT", f"/policies/{component['id']}",
            body={"revision": policy["revision"], "component": component},
        )
        ok = status == 200
        return ok, f"PUT {status}" + ("" if ok else f" {str(payload)[:160]}")

    if dry_run:
        return True, "POST (dry-run)"
    status, payload = client.call("POST", "/policies", body={
        "revision": {"version": 0},
        "component": {"resource": resource, "action": action, field: [{"id": principal_id}]},
    })
    ok = status in (200, 201)
    return ok, f"POST {status}" + ("" if ok else f" {str(payload)[:160]}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Выдача политик доступа в Apache NiFi")
    parser.add_argument("--base-url", default=os.environ.get("NIFI_URL", "https://127.0.0.1:8443"))
    parser.add_argument("--admin", default=os.environ.get("NIFI_ADMIN", "kordebalet"),
                        help="парольный администратор (single-user-provider)")
    parser.add_argument("--ca-file", help="CA для проверки TLS; без него проверка отключена")
    parser.add_argument("--target", help="identity пользователя точно как в NiFi")
    parser.add_argument("--group", help="имя группы вместо пользователя")
    parser.add_argument("--role", choices=sorted(ROLES), default="developer")
    parser.add_argument("--process-group", help="UUID процесс-группы; по умолчанию root")
    parser.add_argument("--list", action="store_true", help="показать пользователей и группы")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not args.list and not (args.target or args.group):
        parser.error("нужен --target или --group (либо --list)")

    password = os.environ.get("NIFI_ADMIN_PASSWORD") or getpass.getpass(f"Пароль {args.admin}: ")
    client = NiFiClient(args.base_url, args.ca_file)
    client.login(args.admin, password)

    if args.list:
        for path, key in (("/tenants/users", "users"), ("/tenants/user-groups", "userGroups")):
            status, payload = client.call("GET", path)
            print(f"\n== {key} (HTTP {status}) ==")
            if status == 200:
                for item in payload[key]:
                    print(f"  {item['component']['id']}  {item['component']['identity']}")
        return 0

    field, principal_id, name = resolve_principal(client, args.target, args.group)
    pg = resolve_process_group(client, args.process_group)
    print(f"Получатель: {name} ({field}={principal_id})")
    print(f"Процесс-группа: {pg}")
    print(f"Роль: {args.role}{' [dry-run]' if args.dry_run else ''}\n")

    failures: list[str] = []
    for template, action in ROLES[args.role]:
        resource = template.format(pg=pg)
        ok, note = grant(client, field, principal_id, resource, action, args.dry_run)
        mark = "OK  " if ok else "FAIL"
        print(f"{mark} {action:6} {resource:55} {note}")
        if not ok and (template, action) in CRITICAL:
            failures.append(f"{action} {resource}")

    if failures:
        print("\nКритичные политики не выданы:\n  " + "\n  ".join(failures), file=sys.stderr)
        return 1
    print("\nГотово. В браузере обнови страницу через Ctrl+Shift+R.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
