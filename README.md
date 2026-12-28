# Default Security Server (`dss.sh`)

![version](https://img.shields.io/badge/version-v6.6.2-2ea44f)
![languages](https://img.shields.io/badge/languages-ru%20%7C%20en%20%7C%20zh-blue)
![shell](https://img.shields.io/badge/shell-bash-4eaa25?logo=gnubash&logoColor=white)

Bash script for initial security hardening of a Linux server: system update,
dedicated user, SSH keys, random SSH port, 2FA, firewall, fail2ban and optional
NetBird. Includes a final login check with automatic rollback.

> **Important:** the script modifies system files, users, passwords, SSH, PAM and
> the firewall. Run it only on the target server, and keep access to your
> provider console (VNC/Serial) plus a snapshot/backup in advance.

## Interface language

At start the script asks in English:

```text
DSS — Select language [1-3, Enter = English]
  [1] Русский (ru)
  [2] English (en)
  [3] 中文 (zh)
```

Press Enter for English, or skip the menu with `DSS_LANG=ru|en|zh`.
All messages, prompts and the final report are translated into Russian, English
and Chinese.

## Quick start

Download and run (recommended):

```bash
curl -fsSL https://raw.githubusercontent.com/KOSBI-dev/Default-Security-Server/main/dss.sh -o /tmp/dss.sh
sudo bash /tmp/dss.sh
```

Or via pipe — the script restarts itself with a TTY:

```bash
curl -fsSL https://raw.githubusercontent.com/KOSBI-dev/Default-Security-Server/main/dss.sh | sudo bash
```

It is a good idea to read the script first: `less /tmp/dss.sh`.

## Requirements

| Item | Details |
| --- | --- |
| OS | Linux with `systemd`, `useradd`/`groupadd` |
| Packages | Debian/Ubuntu (`apt`) or RHEL-compatible (`dnf`/`yum`) |
| Privileges | run as `root` (`sudo`) |
| SSH key | public key on one line: `ssh-ed25519 AAAA... comment` |
| Access | provider console (VNC) in case of SSH/firewall issues |

## Environment variables

Example: `sudo DSS_LANG=en NEW_SSH_PORT=2222 bash /tmp/dss.sh`

| Variable | Purpose |
| --- | --- |
| `DSS_LANG` | interface language: `ru`, `en`, `zh` (skips the menu) |
| `NEW_SSH_PORT` | SSH port (1024–65535); random free port by default |
| `PUBKEY` | public SSH key (can also be passed as the first argument) |
| `SKIP_UPGRADE=1` | skip system update |
| `NETBIRD_OPEN_WEB=1` | also open `80/tcp`, `443/tcp`, `3478/udp` (for self-hosted NetBird; `51820/udp` only by default) |
| `DSS_KEEP_SCRIPT=1` | keep the local copy of the script after completion |
| `DSS_SCRIPT_URL` | script URL used for restart when launched via pipe |
| `NO_COLOR=1` | disable colors |
| `DEBUG=1` | enable `set -x` (passwords and 2FA secrets are not traced) |

## What the script does

| # | Step | Action |
| --- | --- | --- |
| 1 | System update | `apt`/`dnf`/`yum`, non-interactive |
| 2 | Checks and packages | dependencies, NTP time, current SSH ports, backups |
| 3 | Groups | `sshusers`, `sudousers` |
| 4 | User and root | new user + random passwords for the user and `root` |
| 5 | sudo | rule in `/etc/sudoers.d` validated with `visudo` |
| 6 | SSH key | key validation and writing to `authorized_keys` |
| 7 | sshd_config | new port, no root/passwords/forwarding, modern algorithms, `sshd -t`/`sshd -T` checks and auto-rollback |
| 8 | PAM / 2FA | `pam_google_authenticator` + `pam_permit`, `common-auth`/`password-auth` disabled |
| 9 | Apply SSH | SELinux port, switch from `ssh.socket`, restart and port check |
| 10 | Firewall | `firewalld` or UFW; UFW is disabled if the SSH rule is missing |
| 11 | fail2ban | `sshd` + `allports` (UFW), journald or log files, config validation |
| 12 | 2FA setup | `google-authenticator`, up to 3 attempts, code verification, `nullok` removed |
| 13 | NetBird | optional installation and connection |

## Important after running

- **Do not close the current SSH session** until you verify login in a new
  terminal on the new port and confirm that login and `sudo` work.
- New user and `root` passwords are generated randomly and shown once at the end
  (or on abnormal exit) — save them in a password manager.
- `root` SSH login is disabled; the `root` password is replaced (needed for the
  provider console / `su -`).
- If your provider has its own firewall (Security Group), open the new SSH port
  there (and NetBird ports if used).
- Backups of changed configs: `/root/dss-backup-<timestamp>/`.
- Answering `n` at the final prompt rolls back SSH/PAM settings; the user,
  groups, `sudo` and passwords stay new.

## Changelog

### v6.6.2

- The initial language prompt is now in English; pressing Enter selects English.
- README is written in English with collapsible Russian and Chinese translations.

### v6.6.1

- Interactive prompts use `read -e` (readline): Backspace, Delete and arrow keys
  work correctly even when the terminal sends `^H` instead of `^?`.

### v6.6

- Language selection at the start: `1) Русский`, `2) English`, `3) 中文`
  (or `DSS_LANG=ru|en|zh`); all messages, prompts and the final report are translated.
- Refreshed terminal UI: colored statuses (`[*]`, `[+]`, `[!]`, `[✗]`), step headers
  with progress `━━━ [03/13] sshd_config ━━━`, aligned summary and access-check block.
- `sshd_config` DSS block comment unified (English).
- Pipe launch checks real `/dev/tty` availability and cleans up the temporary copy
  if no TTY is available.

### v6.5

- `set -E`: ERR trap works inside functions; disabled in rollback/exit handler.
- Username and public SSH key validation (single line, not a private key, known key type).
- `sshd`: `AllowAgentForwarding no`, `AllowStreamLocalForwarding no`, `GatewayPorts no`,
  `PermitTunnel no`, `PermitUserEnvironment no`, `IgnoreRhosts yes`,
  `HostbasedAuthentication no`, `KerberosAuthentication no`, `GSSAPIAuthentication no`,
  `MaxStartups 10:30:60`, `LoginGraceTime 30`, effective values checked via `sshd -T`.
- Conflicting keys are also commented out inside `Match` blocks.
- Compatibility with older OpenSSH (`ChallengeResponseAuthentication` fallback).
- `fail2ban`: fallback `iptables-allports` without `ipset`, `ignoreip` sanitizing,
  restores previous `jail.local` if the new config is invalid.
- NetBird: installer downloaded to a file, `SKIP_UI_APP=true` passed correctly,
  download errors handled; only `51820/udp` opened by default, `80/tcp`, `443/tcp`,
  `3478/udp` via `NETBIRD_OPEN_WEB=1`.
- `DEBUG=1` does not print passwords or 2FA secrets in `set -x` traces.

<details>
<summary>🇷🇺 Русский</summary>

## Default Security Server (`dss.sh`)

Bash-скрипт первичной настройки безопасности Linux-сервера: обновление системы,
отдельный пользователь, SSH-ключи, случайный SSH-порт, 2FA, фаервол, fail2ban и
опционально NetBird. В конце — проверка входа с автоматическим откатом.

> **Важно:** скрипт меняет системные файлы, пользователей, пароли, SSH, PAM и
> фаервол. Запускайте его только на целевом сервере, заранее сохранив доступ к
> консоли провайдера (VNC/Serial) и сделав снапшот или бэкап.

### Язык интерфейса

При запуске скрипт задаёт вопрос на английском:

```text
DSS — Select language [1-3, Enter = English]
  [1] Русский (ru)
  [2] English (en)
  [3] 中文 (zh)
```

Enter выбирает English; можно пропустить меню через `DSS_LANG=ru|en|zh`.
Все сообщения, подсказки и итоговый отчёт переведены на русский, английский и
китайский.

### Быстрый старт

Скачать и запустить (рекомендуется):

```bash
curl -fsSL https://raw.githubusercontent.com/KOSBI-dev/Default-Security-Server/main/dss.sh -o /tmp/dss.sh
sudo bash /tmp/dss.sh
```

Или через pipe — скрипт сам перезапустится с TTY:

```bash
curl -fsSL https://raw.githubusercontent.com/KOSBI-dev/Default-Security-Server/main/dss.sh | sudo bash
```

Перед запуском полезно прочитать скрипт: `less /tmp/dss.sh`.

### Требования

| Что | Подробности |
| --- | --- |
| ОС | Linux с `systemd`, `useradd`/`groupadd` |
| Пакеты | Debian/Ubuntu (`apt`) или RHEL-совместимые (`dnf`/`yum`) |
| Права | запуск от `root` (`sudo`) |
| SSH-ключ | публичный ключ одной строкой: `ssh-ed25519 AAAA... comment` |
| Доступ | консоль провайдера (VNC) на случай ошибки в SSH/фаерволе |

### Переменные окружения

Пример: `sudo DSS_LANG=ru NEW_SSH_PORT=2222 bash /tmp/dss.sh`

| Переменная | Назначение |
| --- | --- |
| `DSS_LANG` | язык интерфейса: `ru`, `en`, `zh` (пропускает меню) |
| `NEW_SSH_PORT` | порт SSH (1024–65535); по умолчанию случайный свободный |
| `PUBKEY` | публичный SSH-ключ (можно передать первым аргументом) |
| `SKIP_UPGRADE=1` | пропустить обновление системы |
| `NETBIRD_OPEN_WEB=1` | дополнительно открыть `80/tcp`, `443/tcp`, `3478/udp` (для self-hosted NetBird; по умолчанию только `51820/udp`) |
| `DSS_KEEP_SCRIPT=1` | не удалять локальную копию скрипта после завершения |
| `DSS_SCRIPT_URL` | URL скрипта для перезапуска при запуске через pipe |
| `NO_COLOR=1` | отключить цвета |
| `DEBUG=1` | включить `set -x` (пароли и секреты 2FA в трассировку не попадают) |

### Что делает скрипт

| # | Шаг | Действие |
| --- | --- | --- |
| 1 | Обновление системы | `apt`/`dnf`/`yum`, без интерактивных окон |
| 2 | Проверки и пакеты | зависимости, время NTP, текущие порты SSH, бэкапы |
| 3 | Группы | `sshusers`, `sudousers` |
| 4 | Пользователь и root | новый пользователь + случайные пароли пользователя и `root` |
| 5 | sudo | правило в `/etc/sudoers.d` с проверкой `visudo` |
| 6 | SSH-ключ | проверка ключа и запись в `authorized_keys` |
| 7 | sshd_config | новый порт, отключение root/паролей/forwarding, современные алгоритмы, проверка `sshd -t`/`sshd -T` и автооткат |
| 8 | PAM / 2FA | `pam_google_authenticator` + `pam_permit`, отключение `common-auth`/`password-auth` |
| 9 | Применение SSH | SELinux-порт, переключение с `ssh.socket`, перезапуск и проверка порта |
| 10 | Фаервол | `firewalld` или UFW; при отсутствии правила SSH UFW отключается |
| 11 | fail2ban | `sshd` + `allports` (UFW), journald или файлы логов, проверка конфига |
| 12 | Настройка 2FA | `google-authenticator`, до 3 попыток, проверка кода, снятие `nullok` |
| 13 | NetBird | опциональная установка и подключение |

### Важно после запуска

- **Не закрывайте текущую SSH-сессию**, пока не проверите вход в новом терминале
  на новом порту и не подтвердите, что вход и `sudo` работают.
- Пароли нового пользователя и `root` генерируются случайно и показываются один
  раз в конце (или при аварийном завершении) — сохраните их в менеджере паролей.
- `root` по SSH отключён; пароль `root` заменён (нужен для консоли провайдера / `su -`).
- Если у провайдера есть свой фаервол (Security Group) — откройте там новый SSH-порт
  (и порты NetBird, если используется).
- Бэкапы изменённых конфигов: `/root/dss-backup-<timestamp>/`.
- При ответе `n` на финальный вопрос настройки SSH/PAM откатываются; пользователь,
  группы, `sudo` и пароли остаются новыми.

### Изменения

- **v6.6.2** — первое сообщение выбора языка на английском, Enter выбирает English;
  README на английском с разворачиваемыми русским и китайским разделами.
- **v6.6.1** — ввод через readline (`read -e`): Backspace/Delete/стрелки работают
  даже если терминал шлёт `^H` вместо `^?`.
- **v6.6** — выбор языка (ru/en/zh), перевод всех сообщений, обновлённый интерфейс
  (цветные статусы, прогресс шагов, итоговый блок), проверка `/dev/tty` при pipe-запуске.
- **v6.5** — `set -E`, проверки логина и SSH-ключа, дополнительные параметры sshd,
  комментарии ключей в `Match`-блоках, совместимость со старым OpenSSH, доработки
  fail2ban и NetBird, защита паролей/2FA от `DEBUG=1`.

</details>

<details>
<summary>🇨🇳 中文</summary>

## Default Security Server (`dss.sh`)

用于 Linux 服务器初始安全加固的 Bash 脚本：系统更新、独立用户、SSH 密钥、随机 SSH
端口、2FA、防火墙、fail2ban 以及可选的 NetBird。最后提供登录检查并支持自动回滚。

> **重要：** 脚本会修改系统文件、用户、密码、SSH、PAM 和防火墙。请仅在目标服务器上
> 运行，并提前确保可以访问服务商控制台（VNC/Serial），并做好快照或备份。

### 界面语言

启动时脚本用英文询问语言：

```text
DSS — Select language [1-3, Enter = English]
  [1] Русский (ru)
  [2] English (en)
  [3] 中文 (zh)
```

按回车选择 English；也可以通过 `DSS_LANG=ru|en|zh` 跳过菜单。
所有消息、提示和最终报告均已翻译为俄语、英语和中文。

### 快速开始

下载并运行（推荐）：

```bash
curl -fsSL https://raw.githubusercontent.com/KOSBI-dev/Default-Security-Server/main/dss.sh -o /tmp/dss.sh
sudo bash /tmp/dss.sh
```

或通过管道运行 — 脚本会自动以 TTY 重新启动：

```bash
curl -fsSL https://raw.githubusercontent.com/KOSBI-dev/Default-Security-Server/main/dss.sh | sudo bash
```

建议先阅读脚本：`less /tmp/dss.sh`。

### 要求

| 项目 | 说明 |
| --- | --- |
| 操作系统 | 带 `systemd`、`useradd`/`groupadd` 的 Linux |
| 软件包 | Debian/Ubuntu（`apt`）或 RHEL 兼容系统（`dnf`/`yum`） |
| 权限 | 以 `root` 身份运行（`sudo`） |
| SSH 密钥 | 单行公钥：`ssh-ed25519 AAAA... comment` |
| 访问 | 服务商控制台（VNC），以防 SSH/防火墙出现问题 |

### 环境变量

示例：`sudo DSS_LANG=zh NEW_SSH_PORT=2222 bash /tmp/dss.sh`

| 变量 | 用途 |
| --- | --- |
| `DSS_LANG` | 界面语言：`ru`、`en`、`zh`（跳过菜单） |
| `NEW_SSH_PORT` | SSH 端口（1024–65535）；默认随机选择空闲端口 |
| `PUBKEY` | SSH 公钥（也可作为第一个参数传入） |
| `SKIP_UPGRADE=1` | 跳过系统更新 |
| `NETBIRD_OPEN_WEB=1` | 额外开放 `80/tcp`、`443/tcp`、`3478/udp`（用于自建 NetBird；默认仅 `51820/udp`） |
| `DSS_KEEP_SCRIPT=1` | 完成后保留脚本的本地副本 |
| `DSS_SCRIPT_URL` | 通过管道启动时用于重启的脚本 URL |
| `NO_COLOR=1` | 禁用彩色输出 |
| `DEBUG=1` | 启用 `set -x`（不会在跟踪中输出密码和 2FA 密钥） |

### 脚本执行内容

| # | 步骤 | 操作 |
| --- | --- | --- |
| 1 | 系统更新 | `apt`/`dnf`/`yum`，非交互式 |
| 2 | 检查与软件包 | 依赖、NTP 时间、当前 SSH 端口、备份 |
| 3 | 用户组 | `sshusers`、`sudousers` |
| 4 | 用户与 root | 新用户 + 用户和 `root` 的随机密码 |
| 5 | sudo | 在 `/etc/sudoers.d` 中写入规则并用 `visudo` 校验 |
| 6 | SSH 密钥 | 校验公钥并写入 `authorized_keys` |
| 7 | sshd_config | 新端口、禁用 root/密码/转发、现代算法、`sshd -t`/`sshd -T` 校验与自动回滚 |
| 8 | PAM / 2FA | `pam_google_authenticator` + `pam_permit`，禁用 `common-auth`/`password-auth` |
| 9 | 应用 SSH | SELinux 端口、从 `ssh.socket` 切换、重启并检查端口 |
| 10 | 防火墙 | `firewalld` 或 UFW；若缺少 SSH 规则则禁用 UFW |
| 11 | fail2ban | `sshd` + `allports`（UFW）、journald 或日志文件、配置校验 |
| 12 | 2FA 设置 | `google-authenticator`，最多 3 次尝试，验证码校验，移除 `nullok` |
| 13 | NetBird | 可选安装与连接 |

### 运行后重要提示

- **不要关闭当前 SSH 会话**，请先在新终端中通过新端口验证登录，并确认登录和 `sudo` 正常。
- 新用户和 `root` 的密码随机生成，只在最后（或异常退出时）显示一次 — 请保存到密码管理器。
- 已禁用 `root` 的 SSH 登录；`root` 密码已更换（用于服务商控制台 / `su -`）。
- 如果服务商有自己的防火墙（安全组），请在那里开放新的 SSH 端口（如使用 NetBird 也需开放其端口）。
- 修改过的配置备份位于：`/root/dss-backup-<timestamp>/`。
- 在最后的提示中回答 `n` 会回滚 SSH/PAM 设置；用户、用户组、`sudo` 和密码保持为新值。

### 更新记录

- **v6.6.2** — 语言选择的首条提示改为英文，回车默认选择 English；README 以英文为主，
  并附带可展开的俄语和中文翻译。
- **v6.6.1** — 交互输入改用 readline（`read -e`）：即使终端发送 `^H` 而不是 `^?`，
  Backspace/Delete/方向键也能正常工作。
- **v6.6** — 启动语言选择（ru/en/zh）、全部消息翻译、界面更新（彩色状态、步骤进度、
  汇总区块）、管道启动时检查 `/dev/tty`。
- **v6.5** — `set -E`、用户名与 SSH 公钥校验、更多 sshd 安全选项、`Match` 块内冲突
  配置注释、旧版 OpenSSH 兼容、fail2ban 与 NetBird 改进、防止 `DEBUG=1` 泄露密码/2FA。

</details>
