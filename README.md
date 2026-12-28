# Default Security Server (`dss.sh`)

Скрипт первичной настройки безопасности Linux-сервера по мотивам гайда
[How-To-Secure-A-Linux-Server](https://github.com/imthenachoman/How-To-Secure-A-Linux-Server).

- Форк (v6.5): https://github.com/KOSBI-dev/Default-Security-Server
- Оригинал (v6.4): https://github.com/2Mechanic/Default-Security-Server

> Скрипт меняет системные файлы, пользователей, пароли, SSH, PAM и фаервол.
> Запускайте его только на целевом сервере, предварительно сохранив доступ к
> консоли провайдера (VNC/Serial) и сделав снапшот/бэкап.

## Что делает скрипт

1. Полностью обновляет систему (apt/dnf/yum), без интерактивных окон.
2. Проверяет зависимости и устанавливает нужные пакеты (`sudo`, `google-authenticator`,
   `oathtool`, `ufw`, `fail2ban`, `ipset`, `curl` и т.д.).
3. Создаёт группы `sshusers` и `sudousers`.
4. Создаёт пользователя (по умолчанию `userssh`) и генерирует случайные пароли
   для него и для `root`.
5. Настраивает `sudo` через `/etc/sudoers.d/99-sudousers` с проверкой `visudo`.
6. Добавляет ваш публичный SSH-ключ в `authorized_keys` нового пользователя.
7. Ужесточает `sshd_config`: случайный порт, `PermitRootLogin no`,
   `PasswordAuthentication no`, только ключи (+ 2FA по желанию), современные
   алгоритмы, отключение forwarding/agent/tunnel/GSSAPI/Kerberos, `MaxAuthTries 3`,
   `LoginGraceTime 30`, проверка `sshd -t`/`sshd -T` и автооткат при ошибке.
   Конфликтующие параметры в `sshd_config` и `sshd_config.d/*.conf`
   (включая `Match`-блоки) комментируются.
8. Настраивает PAM для 2FA (Google Authenticator / TOTP) и проверяет код.
9. Применяет SSH: SELinux-порт, переключение с `ssh.socket` на `ssh.service`,
   перезапуск и проверка прослушивания порта.
10. Настраивает фаервол: `firewalld` или `UFW` (открывает SSH-порт; при желании
    порты NetBird), при проблеме с правилом UFW отключает его, чтобы не потерять доступ.
11. Настраивает `fail2ban` (sshd + allports для UFW, journald или файлы логов).
12. Настраивает 2FA для пользователя (до 3 попыток, проверка кода через `oathtool`,
    после успеха убирает `nullok` — 2FA становится обязательной).
13. Опционально устанавливает и запускает NetBird.
14. Выводит итоговые логины/пароли, просит проверить вход в новой сессии и при
    отказе откатывает конфигурацию SSH/PAM из `/root/dss-backup-<timestamp>`.

## Требования

- Linux с `systemd`, OpenSSH server, `useradd`/`groupadd`.
- Debian/Ubuntu (apt) или RHEL-совместимые дистрибутивы (dnf/yum).
- Запуск от `root` (`sudo`).
- Публичный SSH-ключ (строка вида `ssh-ed25519 AAAA... comment`).
- Доступ к консоли провайдера на случай ошибки в SSH/фаерволе.

## Запуск

Скачать и запустить (рекомендуется):

```bash
curl -fsSL https://raw.githubusercontent.com/KOSBI-dev/Default-Security-Server/main/dss.sh -o /tmp/dss.sh
sudo bash /tmp/dss.sh
```

Или через pipe (скрипт сам перезапустится с TTY):

```bash
curl -fsSL https://raw.githubusercontent.com/KOSBI-dev/Default-Security-Server/main/dss.sh | sudo bash
```

Перед запуском полезно прочитать скрипт: `less /tmp/dss.sh`.

## Переменные окружения

Пример: `sudo NEW_SSH_PORT=2222 bash /tmp/dss.sh`

- `NEW_SSH_PORT` — порт SSH (1024–65535); по умолчанию выбирается случайный свободный.
- `PUBKEY` — публичный SSH-ключ (можно также передать первым аргументом).
- `SKIP_UPGRADE=1` — пропустить обновление системы.
- `NETBIRD_OPEN_WEB=1` — дополнительно открыть в фаерволе `80/tcp`, `443/tcp`,
  `3478/udp` (нужно только при self-hosted NetBird; по умолчанию открывается
  только `51820/udp`).
- `DSS_KEEP_SCRIPT=1` — не удалять локальную копию скрипта после завершения.
- `DSS_SCRIPT_URL` — URL скрипта для перезапуска при запуске через pipe.
- `NO_COLOR=1` — отключить цветные заголовки.
- `DEBUG=1` — включить `set -x` (пароли и секреты 2FA в трассировку не попадают).

## Важно после запуска

- **Не закрывайте текущую SSH-сессию**, пока не проверите вход в новом терминале
  на новом порту и не подтвердите, что вход и `sudo` работают.
- Пароли нового пользователя и `root` генерируются случайно и показываются один раз
  в конце (или при аварийном завершении) — сохраните их в менеджере паролей.
- `root` по SSH отключён; пароль `root` заменён (нужен для консоли провайдера / `su -`).
- Если у провайдера есть свой фаервол (Security Group) — откройте там новый SSH-порт
  (и порты NetBird, если используется).
- Бэкапы изменённых конфигов: `/root/dss-backup-<timestamp>/`.
- При ответе `n` на финальный вопрос настройки SSH/PAM откатываются; пользователь,
  группы, `sudo` и пароли остаются новыми.

## Отличия форка v6.5 от оригинала v6.4

- `set -E`: ERR-trap срабатывает и внутри функций; в откате и обработчике выхода
  ERR-trap отключается, чтобы откат не прерывался.
- Проверка логина пользователя (`[a-zA-Z_][a-zA-Z0-9_-]{0,31}`) и публичного SSH-ключа
  (одна строка, не приватный ключ, известный тип ключа).
- `sshd`: добавлены `AllowAgentForwarding no`, `AllowStreamLocalForwarding no`,
  `GatewayPorts no`, `PermitTunnel no`, `PermitUserEnvironment no`, `IgnoreRhosts yes`,
  `HostbasedAuthentication no`, `KerberosAuthentication no`, `GSSAPIAuthentication no`,
  `MaxStartups 10:30:60`, `LoginGraceTime 30`; проверка эффективных значений через `sshd -T`.
- Конфликтующие ключи комментируются в том числе внутри `Match`-блоков (значения из
  `Match` перекрывают глобальные и могли бы отключить 2FA или включить пароли).
- Совместимость со старым OpenSSH: если `KbdInteractiveAuthentication` не поддерживается,
  используется `ChallengeResponseAuthentication`.
- `fail2ban`: запасной `banaction = iptables-allports`, если `ipset` не установился;
  очистка ввода `ignoreip`; при невалидном конфиге старый `jail.local` возвращается,
  а fail2ban не перезапускается с битым конфигом.
- NetBird: установщик скачивается в файл (корректно работает `SKIP_UI_APP=true` и
  обрабатывается ошибка загрузки); по умолчанию открывается только `51820/udp`,
  порты `80/tcp`, `443/tcp`, `3478/udp` — через `NETBIRD_OPEN_WEB=1`.
- Исправлен URL для перезапуска через pipe (теперь указывает на этот репозиторий).
- Временная копия скрипта после перезапуска через pipe удаляется и при ошибке;
  `DSS_KEEP_SCRIPT=1` позволяет оставить локальную копию.
- `DEBUG=1` больше не печатает пароли и секреты 2FA в трассировке `set -x`.
