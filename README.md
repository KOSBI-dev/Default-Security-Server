# Default Security Server (`dss.sh`)

![version](https://img.shields.io/badge/version-v7.2.3-2ea44f)
![languages](https://img.shields.io/badge/languages-ru%20%7C%20en%20%7C%20zh-blue)
![shell](https://img.shields.io/badge/shell-bash-4eaa25?logo=gnubash&logoColor=white)

<details>
<summary>🇷🇺 Русский</summary>

## Default Security Server (`dss.sh`)

Bash-скрипт первичной настройки безопасности Linux-сервера: обновление системы,
отдельный пользователь, SSH-ключи, случайный SSH-порт, 2FA, фаервол, fail2ban и
опционально NetBird / Cloudflare Tunnel (`cloudflared`) / Tailscale & Headscale / ZeroTier. Включает автопроверку доступа (SSH, 2FA, sudo, root),
логирование, JSON-отчёт, `--dry-run`, полный откат и опциональные автообновления /
sysctl-харденинг. Полный список флагов: `bash /tmp/dss.sh --help`.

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
| 2 | Проверки и пакеты | зависимости, время NTP (обязательно для 2FA), текущие порты SSH, бэкапы |
| 3 | Группы | `sshusers`, `sudousers` |
| 4 | Пользователь и root | новый пользователь + случайные пароли пользователя и `root` |
| 5 | sudo | правило в `/etc/sudoers.d` с проверкой `visudo` |
| 6 | SSH-ключ | проверка одного/нескольких ключей и запись в `authorized_keys` |
| 7 | sshd_config | новый порт, отключение root/паролей/forwarding, современные KEX/cipher/MAC/ключевые алгоритмы, проверка `sshd -t`/`sshd -T` и автооткат |
| 8 | PAM / 2FA | `pam_google_authenticator` + `pam_permit`, отключение `common-auth`/`password-auth` |
| 9 | Применение SSH | SELinux-порт, переключение с `ssh.socket`, перезапуск и проверка порта |
| 10 | Фаервол | `firewalld` или UFW, подтверждение перед изменением существующего фаервола; при отсутствии правила SSH UFW отключается |
| 11 | fail2ban | конфиг DSS в `jail.d/99-dss.local` (не перезаписывает `jail.local`), `sshd` + `allports` + `recidive`, journald или файлы |
| 12 | Настройка 2FA | `google-authenticator` с одним вводом кода, до 3 попыток, снятие `nullok` |
| 13 | NetBird | опциональная установка (скрытый ввод/файл ключа) и подключение |
| 14 | Автообновления | опционально `unattended-upgrades` / `dnf-automatic` |
| 15 | Sysctl-харденинг | опционально через `/etc/sysctl.d/99-dss-hardening.conf` |
| 16 | Cloudflare Tunnel | опционально `cloudflared` из репозитория Cloudflare с GPG, токен через скрытый ввод/файл, hardening systemd-юнит |
| 17 | Tailscale / Headscale | опционально Tailscale из официального репозитория с GPG; auth key через файл/скрытый ввод, передаётся как `--auth-key=file:...`; `--login-server` для Headscale |
| 18 | ZeroTier | опционально `zerotier-one` из официального репозитория с GPG; подключение по 16-hex ID сети из флага/файла/скрытого ввода |
| — | Автопроверка | хеши паролей + PAM/PTY для sudo и root, loopback SSH-тест с временным ключом и TOTP; при успехе ручная проверка не нужна |
| — | Отчёт и откат | лог `/root/dss-<ts>.log`, JSON-отчёт `/root/dss-report-<ts>.json`, `--rollback` по последнему бэкапу |

### Важно после запуска

- **Не закрывайте текущую SSH-сессию**, пока доступ не подтверждён. Если автопроверка
  прошла успешно, открывать новый терминал вручную не нужно; иначе скрипт покажет
  команды для ручной проверки.
- Пароли нового пользователя и `root` генерируются случайно и показываются один
  раз в конце (или при аварийном завершении) — сохраните их в менеджере паролей.
  `--save-creds` также сохраняет их в `/root/dss-credentials-<ts>.txt` (chmod 600).
- `root` по SSH отключён; пароль `root` заменён (нужен для консоли провайдера / `su -`).
- Если у провайдера есть свой фаервол (Security Group) — откройте там новый SSH-порт
  (и порты NetBird, если используется).
- Бэкапы: `/root/dss-backup-<timestamp>/`; лог: `/root/dss-<timestamp>.log`;
  отчёт: `/root/dss-report-<timestamp>.json`.
- Ответ `n` на финальный вопрос или запуск с `--rollback` откатывает
  SSH/PAM/socket, fail2ban, добавленные правила фаервола, SELinux-порт и sysctl;
  пользователь, группы, `sudo` и пароли остаются новыми.

### Изменения

- **v7.2.3** — исправлен ввод кириллицы/многобайтовых символов в запросах: если
  локаль сервера не UTF-8 (`C`/`POSIX`), скрипт перезапускается с доступной
  UTF-8 локалью (`C.UTF-8` и т.п.), иначе readline портил строку при удалении
  русской буквы.
- **v7.2.2** — исправлен `acquire_lock()`: `exec 9>"$LOCK_FILE" 2>/dev/null` навсегда
  перенаправлял stderr всего скрипта в `/dev/null`, из-за чего введённые `y`/`n` не
  отображались; теперь stderr не трогается. Добавлено единое меню выбора
  VPN/tunnel (NetBird, Cloudflare Tunnel, Tailscale / Headscale, ZeroTier) с
  выбором нескольких номеров через пробел/запятую или пропуском по Enter.
- **v7.2.1** — исправлен перевод строки после нажатия Enter на запросах по умолчанию:
  `ask()` теперь явно печатает `\n` после `read -e`.
- **v7.2.0** — опциональные Tailscale/Headscale (шаг 17: `--tailscale`,
  `--tailscale-auth-key-file`, `--tailscale-login-server`, официальный репозиторий с GPG,
  ключ через `--auth-key=file:...`, проверка `tailscaled`, откат) и ZeroTier (шаг 18:
  `--zerotier`, `--zerotier-network`, `--zerotier-network-file`, официальный репозиторий
  с GPG, `zerotier-cli join`, проверка службы, откат); предупреждение о DNS/маршрутах.
- **v7.1.0** — опциональный Cloudflare Tunnel (`cloudflared`), шаг 16:
  `--cloudflare-tunnel`, `--cloudflare-tunnel-token-file`, скрытый ввод токена или
  `CLOUDFLARE_TUNNEL_TOKEN`; установка из официального репозитория с GPG, токен в
  `/etc/cloudflared/token` (640 root:cloudflared), systemd-юнит от пользователя
  `cloudflared` с hardening, проверка службы и очистка при откате.
- **v7.0.0** — CLI-флаги и `--help`, `--dry-run`/`--check`, логирование без секретов,
  `--save-creds`, JSON-отчёт; fail2ban в `jail.d/99-dss.local` + `recidive`;
  префлайт (порты, фаервол, Docker, диск, сеть, контейнер); `flock` и обработка
  сигналов; 2FA с одним вводом кода и обязательным NTP; автопроверка sudo/root/SSH
  в конце; алгоритмы ключей SSH; опциональные автообновления и sysctl; полный
  `--rollback`; несколько SSH-ключей; `--keep-port`/`--keep-passwords`; NetBird
  через скрытый ввод/файл и systemd hardening.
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
端口、2FA、防火墙、fail2ban 以及可选的 NetBird / Cloudflare Tunnel（`cloudflared`）/ Tailscale & Headscale / ZeroTier。包含自动访问验证（SSH、2FA、sudo、
root）、日志、JSON 报告、`--dry-run`、完整回滚以及可选的自动安全更新 / sysctl 加固。
完整 CLI 参数见 `bash /tmp/dss.sh --help`。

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
| 2 | 检查与软件包 | 依赖、NTP 时间（2FA 必需）、当前 SSH 端口、备份 |
| 3 | 用户组 | `sshusers`、`sudousers` |
| 4 | 用户与 root | 新用户 + 用户和 `root` 的随机密码 |
| 5 | sudo | 在 `/etc/sudoers.d` 中写入规则并用 `visudo` 校验 |
| 6 | SSH 密钥 | 校验一个或多个公钥并写入 `authorized_keys` |
| 7 | sshd_config | 新端口、禁用 root/密码/转发、现代 KEX/加密/MAC/密钥算法、`sshd -t`/`sshd -T` 校验与自动回滚 |
| 8 | PAM / 2FA | `pam_google_authenticator` + `pam_permit`，禁用 `common-auth`/`password-auth` |
| 9 | 应用 SSH | SELinux 端口、从 `ssh.socket` 切换、重启并检查端口 |
| 10 | 防火墙 | `firewalld` 或 UFW，修改现有防火墙前会确认；若缺少 SSH 规则则禁用 UFW |
| 11 | fail2ban | DSS 配置写入 `jail.d/99-dss.local`（不覆盖 `jail.local`），`sshd` + `allports` + `recidive` |
| 12 | 2FA 设置 | `google-authenticator` 单次验证码确认，最多 3 次尝试，移除 `nullok` |
| 13 | NetBird | 可选安装（隐藏输入/密钥文件）与连接 |
| 14 | 自动安全更新 | 可选 `unattended-upgrades` / `dnf-automatic` |
| 15 | Sysctl 加固 | 可选 `/etc/sysctl.d/99-dss-hardening.conf` |
| 16 | Cloudflare Tunnel | 可选：通过带 GPG 的 Cloudflare 仓库安装 `cloudflared`，令牌通过隐藏输入/文件传入，带加固的 systemd 单元 |
| 17 | Tailscale / Headscale | 可选：从带 GPG 的官方仓库安装 Tailscale；auth key 通过文件/隐藏输入，以 `--auth-key=file:...` 传入；可用 `--login-server` 连接 Headscale |
| 18 | ZeroTier | 可选：从带 GPG 的官方仓库安装 `zerotier-one`；通过参数/文件/隐藏输入提供 16 位十六进制网络 ID 并加入网络 |
| — | 自动验证 | 密码哈希 + PAM/PTY 检查 sudo/root，使用临时密钥和 TOTP 的 loopback SSH 登录测试；成功后无需手动打开新终端 |
| — | 报告与回滚 | 日志 `/root/dss-<ts>.log`、JSON 报告 `/root/dss-report-<ts>.json`、`--rollback` |

### 运行后重要提示

- **不要关闭当前 SSH 会话**，直到访问得到确认。如果自动检查通过，无需手动打开新终端；
  否则脚本会显示手动验证命令。
- 新用户和 `root` 的密码随机生成，只在最后（或异常退出时）显示一次 — 请保存到密码管理器。
  `--save-creds` 也会将其保存到 `/root/dss-credentials-<ts>.txt`（chmod 600）。
- 已禁用 `root` 的 SSH 登录；`root` 密码已更换（用于服务商控制台 / `su -`）。
- 如果服务商有自己的防火墙（安全组），请在那里开放新的 SSH 端口（如使用 NetBird 也需开放其端口）。
- 备份：`/root/dss-backup-<timestamp>/`；日志：`/root/dss-<timestamp>.log`；
  报告：`/root/dss-report-<timestamp>.json`。
- 在最后提示中回答 `n` 或使用 `--rollback` 会回滚 SSH/PAM/socket、fail2ban、新增防火墙规则、
  SELinux 端口和 sysctl 更改；用户、用户组、`sudo` 和密码保持为新值。

### 更新记录

- **v7.2.3** — 修复提示输入中俄语/多字节字符的问题：如果服务器 locale 不是
  UTF-8（`C`/`POSIX`），脚本会使用可用的 UTF-8 locale（如 `C.UTF-8`）重新启动，
  否则 readline 在删除俄语字母时会破坏整行。
- **v7.2.2** — 修复 `acquire_lock()`：`exec 9>"$LOCK_FILE" 2>/dev/null` 会把整个脚本的
  stderr 永久重定向到 `/dev/null`，导致输入的 `y`/`n` 不显示；现在不再修改 stderr。
  新增统一的 VPN/Tunnel 选择菜单（NetBird、Cloudflare Tunnel、Tailscale / Headscale、
  ZeroTier），可用空格或逗号选择多个编号，回车跳过。
- **v7.2.1** — 修复按回车使用默认值时提示符不换行的问题：`ask()` 在 `read -e`
  之后显式输出换行符。
- **v7.2.0** — 可选 Tailscale/Headscale（第 17 步：`--tailscale`、
  `--tailscale-auth-key-file`、`--tailscale-login-server`，带 GPG 的官方仓库，
  `--auth-key=file:...`，检查 `tailscaled`，支持回滚）与 ZeroTier（第 18 步：
  `--zerotier`、`--zerotier-network`、`--zerotier-network-file`，带 GPG 的官方仓库，
  `zerotier-cli join`，服务检查，支持回滚）；修改前提示 VPN/Tunnel 可能更改 DNS/路由。
- **v7.1.0** — 可选 Cloudflare Tunnel（`cloudflared`）第 16 步：
  `--cloudflare-tunnel`、`--cloudflare-tunnel-token-file`、隐藏输入令牌或
  `CLOUDFLARE_TUNNEL_TOKEN`；从带 GPG 的官方仓库安装，令牌存于
  `/etc/cloudflared/token`（640 root:cloudflared），使用专用用户 `cloudflared` 和加固的
  systemd 单元，检查服务状态并在回滚时清理。
- **v7.0.0** — CLI 参数与 `--help`、`--dry-run`/`--check`、无密钥日志、`--save-creds`、
  JSON 报告；fail2ban 配置移至 `jail.d/99-dss.local` 并增加 `recidive`；预检查
  （端口、防火墙、Docker、磁盘、网络、容器）；`flock` 与信号处理；2FA 单次验证码输入
  且强制 NTP 同步；结束时自动验证 sudo/root/SSH；SSH 密钥算法限制；可选自动更新与
  sysctl 加固；完整 `--rollback`；多个 SSH 密钥；`--keep-port`/`--keep-passwords`；
  NetBird 隐藏输入/文件与 systemd 加固。
- **v6.6.2** — 语言选择的首条提示改为英文，回车默认选择 English；README 以英文为主，
  并附带可展开的俄语和中文翻译。
- **v6.6.1** — 交互输入改用 readline（`read -e`）：即使终端发送 `^H` 而不是 `^?`，
  Backspace/Delete/方向键也能正常工作。
- **v6.6** — 启动语言选择（ru/en/zh）、全部消息翻译、界面更新（彩色状态、步骤进度、
  汇总区块）、管道启动时检查 `/dev/tty`。
- **v6.5** — `set -E`、用户名与 SSH 公钥校验、更多 sshd 安全选项、`Match` 块内冲突
  配置注释、旧版 OpenSSH 兼容、fail2ban 与 NetBird 改进、防止 `DEBUG=1` 泄露密码/2FA。

</details>

Bash script for initial security hardening of a Linux server: system update,
dedicated user, SSH keys, random SSH port, 2FA, firewall, fail2ban and optional
NetBird / Cloudflare Tunnel (`cloudflared`) / Tailscale & Headscale / ZeroTier. Includes automatic end-to-end access
verification (SSH, 2FA, sudo, root), logging, JSON report, dry-run mode, full
rollback and optional security updates / sysctl hardening.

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

Check the environment without making any changes:

```bash
sudo bash /tmp/dss.sh --dry-run --lang en
```

Full CLI reference: `bash /tmp/dss.sh --help`.

## CLI options

| Option | Purpose |
| --- | --- |
| `--lang ru\|en\|zh` | interface language |
| `--user NAME` | new user name (default `userssh`) |
| `--port N` | SSH port (1024–65535) |
| `--key-file PATH` | public SSH key file (can be repeated for multiple keys) |
| `--no-2fa`, `--netbird`, `--netbird-key KEY`, `--netbird-key-file PATH` | feature toggles |
| `--cloudflare-tunnel`, `--cloudflare-tunnel-token-file PATH` | optional Cloudflare Tunnel (`cloudflared`); token can also be entered hidden or via `CLOUDFLARE_TUNNEL_TOKEN` |
| `--tailscale`, `--tailscale-auth-key-file PATH`, `--tailscale-login-server URL` | optional Tailscale or Headscale (auth key via file/hidden input/`TAILSCALE_AUTH_KEY`) |
| `--zerotier`, `--zerotier-network ID`, `--zerotier-network-file PATH` | optional ZeroTier (network ID via flag/file/hidden input/`ZEROTIER_NETWORK_ID`) |
| `--skip-upgrade`, `--auto-updates`, `--sysctl-hardening` | update / hardening toggles |
| `--dry-run`, `--check` | validate environment and show plan without changes |
| `--save-creds`, `--keep-port`, `--keep-passwords`, `--keep-script` | credentials and idempotency |
| `--allow-unsynced-ntp`, `--force-container` | override safety checks |
| `--rollback` | roll back changes from the latest backup |
| `--yes`, `--quiet` | confirmations / verbosity |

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
| 2 | Checks and packages | dependencies, NTP time (mandatory for 2FA), current SSH ports, backups |
| 3 | Groups | `sshusers`, `sudousers` |
| 4 | User and root | new user + random passwords for the user and `root` |
| 5 | sudo | rule in `/etc/sudoers.d` validated with `visudo` |
| 6 | SSH key | single/multiple keys validation and writing to `authorized_keys` |
| 7 | sshd_config | new port, no root/passwords/forwarding, modern KEX/cipher/MAC/key algorithms, `sshd -t`/`sshd -T` checks and auto-rollback |
| 8 | PAM / 2FA | `pam_google_authenticator` + `pam_permit`, `common-auth`/`password-auth` disabled |
| 9 | Apply SSH | SELinux port, switch from `ssh.socket`, restart and port check |
| 10 | Firewall | `firewalld` or UFW, confirmation before changing an existing firewall, UFW is disabled if the SSH rule is missing |
| 11 | fail2ban | DSS config in `jail.d/99-dss.local` (does not overwrite `jail.local`), `sshd` + `allports` + `recidive`, journald or files |
| 12 | 2FA setup | `google-authenticator` with a single code confirmation, up to 3 attempts, `nullok` removed |
| 13 | NetBird | optional installation (hidden key input / key file) and connection |
| 14 | Automatic security updates | optional `unattended-upgrades` / `dnf-automatic` |
| 15 | Sysctl hardening | optional kernel hardening via `/etc/sysctl.d/99-dss-hardening.conf` |
| 16 | Cloudflare Tunnel | optional `cloudflared` from Cloudflare repo with GPG, token via hidden input/file, hardened systemd unit |
| 17 | Tailscale / Headscale | optional Tailscale from official repo with GPG; auth key via file or hidden input, passed as `--auth-key=file:...`; optional `--login-server` for Headscale |
| 18 | ZeroTier | optional `zerotier-one` from official repo with GPG key; network join via 16-hex network ID from flag/file/hidden input |
| — | Auto verification | password hash + PAM/PTY checks for sudo and root, loopback SSH login test with temporary key and TOTP; manual new-terminal check is skipped when everything passes |
| — | Report & rollback | log `/root/dss-<ts>.log`, JSON report `/root/dss-report-<ts>.json`, rollback metadata; `--rollback` restores the latest backup |

## Important after running

- **Do not close the current SSH session** until access is confirmed. When the
  automatic check passes, you do not need to open a new terminal manually;
  otherwise the script prints the manual verification commands.
- New user and `root` passwords are generated randomly and shown once at the end
  (or on abnormal exit) — save them in a password manager. `--save-creds` also
  writes them to `/root/dss-credentials-<ts>.txt` (chmod 600).
- `root` SSH login is disabled; the `root` password is replaced (needed for the
  provider console / `su -`).
- If your provider has its own firewall (Security Group), open the new SSH port
  there (and NetBird ports if used).
- Backups of changed configs: `/root/dss-backup-<timestamp>/`; log:
  `/root/dss-<timestamp>.log`; report: `/root/dss-report-<timestamp>.json`.
- Answering `n` at the final prompt (or running `--rollback`) rolls back
  SSH/PAM/socket, fail2ban, added firewall rules, SELinux port and sysctl changes;
  the user, groups, `sudo` and passwords stay new.

## Changelog

### v7.2.3

- Fixed Cyrillic/multibyte input in prompts: if the server locale is not UTF-8
  (`C`/`POSIX`), Readline mangles the line when deleting a Cyrillic character;
  the script now re-execs itself with an available UTF-8 locale (`C.UTF-8`, etc.).

### v7.2.2

- Fixed `acquire_lock()`: `exec 9>"$LOCK_FILE" 2>/dev/null` permanently redirected
  the whole script's stderr to `/dev/null`, so typed `y`/`n` characters were not
  echoed; stderr is no longer touched.
- Added a single VPN/tunnel selection menu (NetBird, Cloudflare Tunnel,
  Tailscale / Headscale, ZeroTier): pick several numbers separated by spaces or
  commas, or press Enter to skip. The summary line lists the chosen VPN/tunnels.

### v7.2.1

- Fixed prompt line breaks when pressing Enter to accept defaults: `ask()` now
  prints an explicit newline after `read -e` (Readline in non-interactive Bash
  does not emit LF after Enter).

### v7.2.0

- Optional Tailscale / Headscale step 17: `--tailscale`, `--tailscale-auth-key-file`,
  `--tailscale-login-server`; official Tailscale repo with GPG key (Debian/Ubuntu/RHEL-like),
  auth key via file/hidden input/`TAILSCALE_AUTH_KEY`, passed as `--auth-key=file:...`
  (temp file 600, removed after `tailscale up`), `tailscaled` service checks, rollback
  removes created repo files and disables newly installed service.
- Optional ZeroTier step 18: `--zerotier`, `--zerotier-network`,
  `--zerotier-network-file`; official ZeroTier repo with GPG key, network ID validated
  as 16 hex chars and passed via hidden input/file/flag, `zerotier-cli join`,
  service checks, rollback leaves network and removes created repo files.
- VPN/tunnel DNS/routes warning before changes.

### v7.1.0

- Optional Cloudflare Tunnel (`cloudflared`) step 16:
  `--cloudflare-tunnel`, `--cloudflare-tunnel-token-file PATH`, hidden token
  prompt or `CLOUDFLARE_TUNNEL_TOKEN` environment variable.
- Installs `cloudflared` from the official Cloudflare repository with GPG key;
  token is stored in `/etc/cloudflared/token` (640 root:cloudflared) and passed
  via `--token-file`; hardened systemd unit runs as dedicated `cloudflared` user;
  service status is verified and created files/service are cleaned up on rollback.

### v7.0.0

- CLI flags (`--help`, `--lang`, `--user`, `--port`, `--key-file`, `--no-2fa`,
  `--netbird`, `--netbird-key-file`, `--skip-upgrade`, `--auto-updates`,
  `--sysctl-hardening`, `--dry-run`/`--check`, `--save-creds`, `--keep-port`,
  `--keep-passwords`, `--keep-script`, `--allow-unsynced-ntp`,
  `--force-container`, `--rollback`, `--yes`, `--quiet`).
- Logging (`/root/dss-<ts>.log`, secrets redacted), optional credentials file,
  JSON report.
- fail2ban config moved to `/etc/fail2ban/jail.d/99-dss.local` (no more overwriting
  `jail.local`), `recidive` jail, automatic banaction selection.
- Preflight checks: disk space, default route, package manager, container,
  listening ports, firewall status, Docker/Podman warning; confirmation before
  changing an existing firewall; `flock` single-instance lock; INT/TERM/HUP traps.
- 2FA: single code entry (confirmation inside `google-authenticator`), `oathtool`
  dependency removed; NTP synchronization is mandatory for 2FA
  (`--allow-unsynced-ntp` overrides).
- Automatic end-of-run verification: shadow/hash checks, sudo and root password
  checks via PAM/PTY, loopback SSH login test with temporary key and TOTP; manual
  new-terminal step is skipped on success.
- SSH: `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`/`PubkeyAcceptedKeyTypes`,
  `CASignatureAlgorithms` with `ssh -Q` filtering and version detection.
- Optional steps 14/15: automatic security updates and sysctl hardening.
- Full rollback (`--rollback`) using `rollback.meta` from the latest backup.
- NetBird: setup key via hidden input/file, `--setup-key-file` when supported,
  installer syntax check, systemd hardening drop-in.
- Multiple SSH keys via repeated `--key-file`, reject `ssh-dss`, warn on `ssh-rsa`.
- State file `/etc/dss.conf` (600) with `--keep-port` and `--keep-passwords`.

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
