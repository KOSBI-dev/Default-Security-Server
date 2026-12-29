#!/bin/bash
# =============================================================================
# Готовый скрипт по гайду How-To-Secure-A-Linux-Server.
# Запуск ТОЛЬКО на целевом Linux-сервере: sudo bash dss.sh
# Если падает с "command not found" — на сервере выполни: sed -i 's/\r$//' dss.sh
# Репозиторий: https://github.com/KOSBI-dev/Default-Security-Server
# v7.2.13:
#   - архив секретов отдаётся по временной HTTPS-ссылке (self-signed),
#     через 5 минут архив, сервер и временный порт удаляются автоматически
# v7.2.12:
#   - архив секретов /root/dss-secrets-<ts>.tar.gz (пароли, 2FA, VPN-токены,
#     отчёт/лог), в конце скрипт предлагает скачать его на ПК
# v7.2.11:
#   - шаги 16-18 (Cloudflare/Tailscale/ZeroTier) не выводятся, если отключены
#   - 2FA: скрыт авто-код google-authenticator, аварийные коды выводятся
#     только после успешного подтверждения кода пользователем
# v7.2.10:
#   - 2FA: WINDOW_SIZE 3 (-w 3 вместо -w 17)
# v7.2.9:
#   - итоговая сводка: ширина колонки меток рассчитывается по самой длинной
#     метке (значения больше не слипаются), невыбранные VPN/tunnel не выводятся
# v7.2.8:
#   - 2FA: google-authenticator -C генерирует секрет/QR, а OTP-код вводится
#     через собственный _dss_read_line (Backspace/DEL работают корректно)
# v7.2.7:
#   - ask()/ask_secret(): собственный построчный ввод в raw-режиме вместо
#     Readline (read -e): Backspace/DEL корректно удаляют ровно один символ,
#     не-ASCII (русские буквы) игнорируются, вставка ключа остаётся скрытой
# v7.2.6:
#   - 2FA: google-authenticator запускается через script (PTY), поэтому QR-код
#     снова отображается в терминале, а вывод по-прежнему пишется в tee-лог
# v7.2.5:
#   - ввод публичного SSH-ключа скрыт (ask_secret), как у ключа NetBird:
#     вставка длинного ключа больше не дублируется/ломается в Readline
# v7.2.4:
#   - configure_input_filter(): русские буквы (и №«») в запросах ask()/
#     ask_secret() блокируются через Readline-макрос — не вводятся вообще
# v7.2.3:
#   - ensure_utf8_locale(): если локаль не UTF-8 (C/POSIX), readline ломал
#     ввод/удаление кириллицы; скрипт перезапускается с доступной UTF-8 локалью
# v7.2.2:
#   - acquire_lock(): убран 'exec 9>"$LOCK_FILE" 2>/dev/null' — редирект stderr
#     применялся ко всему shell навсегда, readline переставал показывать ввод y/n;
#     теперь stderr не трогается, введённый текст виден
#   - единое меню выбора VPN/tunnel (NetBird, Cloudflare Tunnel, Tailscale /
#     Headscale, ZeroTier): можно выбрать несколько номеров через пробел/запятую
#     или пропустить Enter; в итоговой строке перечислены выбранные VPN/tunnel
# v7.2.1:
#   - ask(): явный перевод строки после read -e, иначе при нажатии Enter
#     (значения по умолчанию) следующий запрос печатался в той же строке
# v7.2.0:
#   - Tailscale / Headscale: --tailscale, --tailscale-auth-key-file,
#     --tailscale-login-server; официальный репозиторий, auth key через файл или
#     скрытый ввод, --auth-key=file:..., проверка tailscaled, откат
#   - ZeroTier: --zerotier, --zerotier-network, --zerotier-network-file;
#     официальный репозиторий, join сети, проверка zerotier-one, откат
#   - предупреждение о возможном изменении DNS/маршрутов при VPN/tunnel
# v7.1.0:
#   - Cloudflare Tunnel (cloudflared): --cloudflare-tunnel, скрытый ввод токена
#     или --cloudflare-tunnel-token-file, официальный репозиторий с GPG,
#     отдельный systemd-юнит с hardening, проверка службы и откат
# v7.0.0:
#   - CLI-флаги (--help, --lang, --user, --port, --key-file, --no-2fa, --netbird,
#     --netbird-key-file, --skip-upgrade, --auto-updates, --sysctl-hardening,
#     --dry-run/--check, --save-creds, --keep-port, --keep-passwords, --keep-script,
#     --allow-unsynced-ntp, --force-container, --rollback, --yes, --quiet)
#   - логирование в /root/dss-<ts>.log без секретов; --save-creds сохраняет
#     пароли в /root/dss-credentials-<ts>.txt (600); JSON-отчёт /root/dss-report-<ts>.json
#   - fail2ban: конфиг в /etc/fail2ban/jail.d/99-dss.local (не перезаписывает jail.local),
#     рецидивисты (recidive), выбор banaction (ipset/iptables/nftables/firewalld)
#   - префлайт: дисковое место, сеть, контейнер, порты, фаервол, Docker/Podman;
#     подтверждение перед изменением существующего фаервола
#   - блокировка от параллельного запуска (flock), обработка INT/TERM/HUP
#   - 2FA: один ввод кода (вариант 2) — подтверждение в google-authenticator,
#     oathtool больше не нужен; при 2FA обязательна синхронизация NTP
#   - автопроверка в конце: пароли sudo/root через PAM/PTY, loopback SSH-тест
#     с временным ключом и TOTP; при успехе ручная проверка не требуется
#   - SSH: HostKeyAlgorithms/PubkeyAcceptedAlgorithms/CASignatureAlgorithms
#   - опциональные шаги 14/15: автообновления безопасности и sysctl-харденинг
#   - --rollback: полный откат по rollback.meta последнего бэкапа
#   - NetBird: скрытый ввод/файл setup key, --setup-key-file, systemd drop-in
# v6.6.2:
#   - первое сообщение выбора языка — на английском, Enter выбирает English
# v6.6.1:
#   - ввод через readline (read -e): Backspace/Delete/стрелки работают
#     корректно, в т.ч. если терминал шлёт ^H вместо ^?
# v6.6:
#   - выбор языка в начале скрипта: 1) Русский 2) English 3) 中文
#     (или сразу: DSS_LANG=ru|en|zh)
#   - все сообщения, подсказки и итоговый отчёт переведены на 3 языка
#   - обновлённый интерфейс: цветные статусы, заголовки шагов с прогрессом,
#     единый итоговый блок, рамка проверки доступа и аккуратные подсказки
#   - комментарий блока DSS в sshd_config теперь на английском
# v6.5:
#   - set -E: ERR-trap срабатывает и внутри функций
#   - проверка логина пользователя и публичного SSH-ключа
#   - sshd: дополнительные параметры безопасности (agent/stream forwarding,
#     tunnel, gatewayports, PermitUserEnvironment, GSSAPI/Kerberos, LoginGraceTime);
#     конфликтующие ключи комментируются в т.ч. внутри Match-блоков
#   - совместимость с OpenSSH без KbdInteractiveAuthentication
#     (используется ChallengeResponseAuthentication)
#   - fail2ban: запасной banaction без ipset, откат невалидного jail.local
#   - NetBird: установщик скачивается в файл (SKIP_UI_APP доходит до sh),
#     по умолчанию открывается только 51820/udp; 80/443/3478 — NETBIRD_OPEN_WEB=1
#   - исправлен URL перезапуска через pipe (DSS_SCRIPT_URL)
#   - DSS_KEEP_SCRIPT=1 — не удалять локальную копию скрипта
#   - временный файл после перезапуска через pipe удаляется и при ошибке
# v6.4:
#   - Шаг 1: полное обновление системы (apt update && apt upgrade -y)
#     ДО любых вопросов и изменений; без интерактивных окон (noninteractive,
#     старые конфиги сохраняются, needrestart не спрашивает)
#   - заголовки шагов выделены зелёным цветом
#   - в итоге — напоминание о перезагрузке, если она нужна после обновления
#   - пропуск обновления: SKIP_UPGRADE=1 sudo bash dss.sh
# v6.3:
#   - NetBird: в фаерволе дополнительно открываются 80/tcp (HTTP),
#     443/tcp (HTTPS), 3478/udp (NetBird STUN) + проверка правил
# v6.2:
#   - 2FA: до 3 попыток, проверка кода через oathtool, после успеха nullok
#     убирается (2FA обязательна); громкое предупреждение, если не настроена
#   - 2FA настраивается ДО NetBird (QR не теряется в выводе установщика)
#   - NetBird: вывод установщика в лог, "Init already exists" не считается
#     ошибкой, проверка службы
#   - проверка синхронизации времени (иначе OTP-коды неверные)
# v6.1:
#   - смена пароля root (генерируется вместе с паролем пользователя)
#   - логин/пароли выводятся даже при падении скрипта
# v6: исправлены критические ошибки v5:
#   - ssh.socket (Ubuntu 22.10+/24.04): переключение на обычную службу
#   - sshd -t / sshd -T перед перезапуском + автоматический откат
#   - HostKey (оба ключа), приоритет над sshd_config.d/*.conf и Match
#   - установка sudo, проверка sudoers через visudo
#   - пароль без openssl (fallback /dev/urandom) + проверка длины
#   - wait_apt без fuser (pgrep + DPkg::Lock::Timeout)
#   - SELinux: semanage port для нового порта
#   - PAM: pam_permit после google_authenticator
#   - fail2ban: journal-backend без rsyslog, проверка конфига
#   - финальная проверка входа с возможностью отката
# =============================================================================

# curl|sudo bash: stdin = pipe, ввод с клавиатуры не работает.
# Копируем скрипт во временный файл и перезапускаем с stdin/stdout на /dev/tty.
if [ -z "${DSS_REEXEC:-}" ]; then
    _bss="${BASH_SOURCE[0]:-}"
    _need_reexec=0
    if [ ! -f "$_bss" ]; then
        _need_reexec=1
    elif [ ! -t 0 ]; then
        _need_reexec=1
    fi
    if [ "$_need_reexec" = 1 ]; then
        for _a in "$@"; do
            case "$_a" in
                -h|--help) _need_reexec=0 ;;
            esac
        done
    fi
    if [ "$_need_reexec" = 1 ]; then
        _tmp="$(mktemp /tmp/dss.XXXXXX.sh)"
        _copied=0
        if [ -f "$_bss" ]; then
            cp "$_bss" "$_tmp" && _copied=1
        else
            for _fd in 255 254 253 63 62 61; do
                if [ -r "/proc/self/fd/$_fd" ] && cat "/proc/self/fd/$_fd" > "$_tmp" 2>/dev/null; then
                    if [ -s "$_tmp" ] && grep -q "How-To-Secure-A-Linux-Server" "$_tmp" 2>/dev/null; then
                        _copied=1
                        break
                    fi
                fi
            done
            if [ "$_copied" != 1 ]; then
                _url="${DSS_SCRIPT_URL:-https://raw.githubusercontent.com/KOSBI-dev/Default-Security-Server/main/dss.sh}"
                if command -v curl >/dev/null 2>&1 && curl -fsSL "$_url" -o "$_tmp"; then
                    if [ -s "$_tmp" ] && grep -q "How-To-Secure-A-Linux-Server" "$_tmp" 2>/dev/null; then
                        _copied=1
                    fi
                fi
            fi
        fi
        if [ "$_copied" != 1 ]; then
            rm -f "$_tmp"
            echo "[!] Не удалось подготовить интерактивный запуск через pipe / Failed to prepare interactive run via pipe / 无法准备通过管道进行交互式运行"
            echo "    Run / Запусти / 请运行:"
            echo "    curl -fsSL <URL> -o /tmp/dss.sh && sudo bash /tmp/dss.sh"
            exit 1
        fi
        chmod 700 "$_tmp"
        export DSS_REEXEC=1
        echo "[*] Перезапуск с TTY / Restarting with TTY / 正在使用 TTY 重新启动..."
        if [ -c /dev/tty ] && (true </dev/tty) 2>/dev/null; then
            exec bash "$_tmp" "$@" </dev/tty >/dev/tty 2>/dev/tty
        elif [ -t 0 ]; then
            exec bash "$_tmp" "$@"
        else
            rm -f "$_tmp"
            echo "[!] No TTY / Нет TTY / 没有 TTY. Run: curl -fsSL <URL> -o /tmp/dss.sh && sudo bash /tmp/dss.sh"
            exit 1
        fi
    fi
fi

# readline корректно работает с многобайтовыми символами (кириллица, CJK)
# только в UTF-8 локали. В C/POSIX после русской буквы Backspace/отрисовка
# ломаются (строка пропадает). Если локаль не UTF-8 — перезапускаем скрипт
# с доступной UTF-8 локалью (C.UTF-8 и т.п.).
ensure_utf8_locale() {
    local _probe="ж" _loc="" _cand=""
    if [ "${#_probe}" -eq 1 ]; then
        return 0
    fi
    if [ "${DSS_UTF8_REEXEC:-0}" = 1 ]; then
        return 0
    fi
    for _loc in C.UTF-8 C.utf8 en_US.UTF-8 en_US.utf8 ru_RU.UTF-8 ru_RU.utf8; do
        if LC_ALL="$_loc" bash -c '_p="ж"; [ "${#_p}" -eq 1 ]' 2>/dev/null; then
            export DSS_UTF8_REEXEC=1
            export LC_ALL="$_loc"
            exec bash "$0" "$@"
        fi
    done
    if command -v locale >/dev/null 2>&1; then
        while IFS= read -r _cand; do
            [ -n "$_cand" ] || continue
            if LC_ALL="$_cand" bash -c '_p="ж"; [ "${#_p}" -eq 1 ]' 2>/dev/null; then
                export DSS_UTF8_REEXEC=1
                export LC_ALL="$_cand"
                exec bash "$0" "$@"
            fi
        done < <(locale -a 2>/dev/null | grep -iE '\.utf-?8$' || true)
    fi
    return 0
}
ensure_utf8_locale "$@"

set -e
set -E
[ -n "${DEBUG:-}" ] && set -x

# =============================================================================
# Глобальные переменные
# =============================================================================
SCRIPT_VERSION="v7.2.13"
LAST_STEP="Preparation"
TS="$(date +%Y%m%d%H%M%S)"
BACKUP_DIR="/root/dss-backup-$TS"
LOG_FILE="/root/dss-$TS.log"
CREDS_FILE="/root/dss-credentials-$TS.txt"
REPORT_FILE="/root/dss-report-$TS.json"
SECRETS_ARCHIVE="/root/dss-secrets-$TS.tar.gz"
SECRETS_ARCHIVE_READY=0
SECRETS_STAGE=""
SECRETS_TAR_TMP=""
STATE_FILE="/etc/dss.conf"
SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_CONFIG_D="/etc/ssh/sshd_config.d"
PAM_SSHD="/etc/pam.d/sshd"
SUDOERS_FILE="/etc/sudoers.d/99-sudousers"
F2B_JAIL_FILE="/etc/fail2ban/jail.d/99-dss.local"
SYSCTL_FILE="/etc/sysctl.d/99-dss-hardening.conf"
TOTAL_STEPS=18

# CLI / режимы
LOG_ENABLED=0
SAVE_CREDS=0
DRY_RUN=0
ASSUME_YES=0
QUIET=0
OPT_USER=""
OPT_2FA=""
OPT_NETBIRD=""
OPT_NETBIRD_KEY=""
OPT_NETBIRD_KEY_FILE=""
OPT_AUTO_UPDATES=""
OPT_SYSCTL=""
OPT_ROLLBACK=0
OPT_ALLOW_UNSYNCED_NTP="${DSS_ALLOW_UNSYNCED_NTP:-0}"
OPT_FORCE_CONTAINER=0
OPT_KEEP_PORT=0
OPT_KEEP_PASSWORDS=0
OPT_CLOUDFLARE=""
OPT_CLOUDFLARE_TOKEN_FILE=""
ENABLE_CLOUDFLARE="n"
CLOUDFLARE_TUNNEL_TOKEN="${CLOUDFLARE_TUNNEL_TOKEN:-}"
CLOUDFLARED_FILES_CREATED=""
CLOUDFLARED_SERVICE_CREATED=0
CLOUDFLARE_INSTALLED=0
OPT_TAILSCALE=""
OPT_TAILSCALE_AUTH_KEY_FILE=""
OPT_TAILSCALE_LOGIN=""
ENABLE_TAILSCALE="n"
TAILSCALE_AUTH_KEY="${TAILSCALE_AUTH_KEY:-}"
TAILSCALE_LOGIN_SERVER=""
TAILSCALE_FILES_CREATED=""
TAILSCALE_NEW=0
TAILSCALE_INSTALLED=0
TAILSCALE_CONNECTED=0
TS_KEY_TMP=""
OPT_ZEROTIER=""
OPT_ZEROTIER_NETWORK=""
OPT_ZEROTIER_NETWORK_FILE=""
ENABLE_ZEROTIER="n"
ZEROTIER_NETWORK_ID="${ZEROTIER_NETWORK_ID:-}"
ZEROTIER_FILES_CREATED=""
ZEROTIER_NEW=0
ZEROTIER_INSTALLED=0
ZEROTIER_JOINED=0
UPDATES_ENABLED=0
SYSCTL_ENABLED=0
PUBKEY_LIST=()
SAVED_PORT=""

# Preflight / rollback tracking
PRE_UFW_ACTIVE=0
PRE_FIREWALLD_ACTIVE=0
PRE_HAS_LISTENERS=0
DOCKER_PRESENT=0
FW_SKIPPED=0
FW_ADDED_UFW_RULES=""
FW_ADDED_FW_PORTS=""
F2B_JAIL_CREATED=0
F2B_JAIL_BACKED_UP=0
SELINUX_PORT_ADDED=0
SYSCTL_CREATED=0
AUTO_UPDATES_FILES_CREATED=""
AUTO_CHECK_OK=0
AUTO_TEST_ACTIVE=0
AUTO_TEST_DIR=""
AUTO_TEST_AK_FILE=""
AUTO_TEST_AK_BACKUP=""
INTERRUPTED=""
LOCK_FILE="/run/dss.lock"
LOCK_DIR=""
LOCK_DIR_CREATED=0
SHOW_HELP=0
CREDS_FILE_SAVED=0
POSITIONAL_ARGS=()

NEW_USER_NAME=""
USER_PASSWORD=""
ROOT_PASSWORD=""
USER_HOME=""
NEW_SSH_PORT="${NEW_SSH_PORT:-}"
CREDS_SHOWN=0          # итоговые данные уже выведены
TFA_OK=0               # 2FA реально настроена и проверена
NEED_REBOOT=0          # после обновления нужна перезагрузка
UPGRADE_STATUS="not_run"

# Порты для NetBird: "порт/протокол:комментарий"
# Клиенту NetBird достаточно исходящих соединений и 51820/udp (WireGuard).
# 80/tcp, 443/tcp и 3478/udp (STUN) нужны только self-hosted серверу NetBird —
# включаются опционально: sudo NETBIRD_OPEN_WEB=1 bash dss.sh
NETBIRD_PORTS=(
    "51820/udp:NetBird"
)
if [ "${NETBIRD_OPEN_WEB:-0}" = "1" ]; then
    NETBIRD_PORTS+=(
        "80/tcp:HTTP"
        "443/tcp:HTTPS"
        "3478/udp:NetBird STUN"
    )
fi
NETBIRD_PORTS_LIST=""
for _r in "${NETBIRD_PORTS[@]}"; do
    NETBIRD_PORTS_LIST="${NETBIRD_PORTS_LIST:+$NETBIRD_PORTS_LIST, }${_r%%:*}"
done
unset _r

SSH_CHANGED=0          # конфиги SSH/PAM уже изменены
SSH_RESTARTED=0        # была попытка перезапуска sshd
SSH_APPLIED_OK=0       # sshd успешно слушает новый порт
SOCKET_UNIT=""         # ssh.socket / sshd.socket, если был активен
SOCKET_SWITCHED=0
SSH_SERVICE=""
SSH_SERVICE_WAS_ENABLED=""
SSHD_BIN=""
OLD_SSH_PORTS=""
ROLLBACK_DONE=0
FIREWALL=""
APT_UPDATED=0

# Ключи sshd, которые задаёт скрипт (в нижнем регистре).
# Их активные копии в sshd_config и sshd_config.d/*.conf комментируются,
# чтобы действовали только значения скрипта. AllowUsers тоже комментируется:
# вместе с AllowGroups он может заблокировать нового пользователя.
SSHD_KEYS="port allowgroups allowusers permitrootlogin passwordauthentication pubkeyauthentication permitemptypasswords hostkey hostkeyalgorithms pubkeyacceptedalgorithms pubkeyacceptedkeytypes casignaturealgorithms kexalgorithms ciphers macs loglevel x11forwarding allowtcpforwarding allowagentforwarding allowstreamlocalforwarding gatewayports permittunnel permituserenvironment ignorerhosts hostbasedauthentication kerberosauthentication gssapiauthentication logingracetime maxstartups maxauthtries clientaliveinterval clientalivecountmax usepam challengeresponseauthentication kbdinteractiveauthentication authenticationmethods"
KEYS_RE="$(echo $SSHD_KEYS | tr ' ' '|')"

# Цвета (вывод в терминал). NO_COLOR=1 — без цвета.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RESET=$'\033[0m'
    C_BOLD=$'\033[1m'
    C_DIM=$'\033[2m'
    C_GREEN=$'\033[1;32m'
    C_CYAN=$'\033[1;36m'
    C_YELLOW=$'\033[1;33m'
    C_RED=$'\033[1;31m'
else
    C_RESET=""
    C_BOLD=""
    C_DIM=""
    C_GREEN=""
    C_CYAN=""
    C_YELLOW=""
    C_RED=""
fi

# Не даём apt/needrestart открывать интерактивные окна
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
export NEEDRESTART_SUSPEND=1

# =============================================================================
# Язык интерфейса и строки (ru / en / zh)
# =============================================================================
declare -A MSG
LANG_CODE="ru"

load_lang() {
    MSG=()
    case "$1" in
    ru)
        MSG[app_title]='DSS %s — Default Security Server'
        MSG[banner_tagline]='Первичная настройка безопасности Linux-сервера'
        MSG[label_host]='Хост'
        MSG[via_socket]=' (через %s)'
        MSG[client_ip_suffix]=', твой IP: %s'

        MSG[step_prepare]='Подготовка'
        MSG[step1]='Обновление системы'
        MSG[step2]='Проверки и пакеты'
        MSG[step3]='Группы'
        MSG[step4]='Пользователь и пароль root'
        MSG[step5]='sudo'
        MSG[step6]='SSH-ключ'
        MSG[step7]='sshd_config'
        MSG[step8]='PAM / 2FA'
        MSG[step9]='Применение SSH'
        MSG[step10]='Фаервол'
        MSG[step11]='fail2ban'
        MSG[step12]='Настройка 2FA'
        MSG[step13]='NetBird'
        MSG[step_summary]='Итог'

        MSG[err_root]='Запускай от root: sudo bash dss.sh'
        MSG[err_usergroup]='Нужен Linux с useradd/groupadd (Debian/Ubuntu/CentOS). Запускай скрипт НА СЕРВЕРЕ, не на своём ПК.'
        MSG[err_systemd]='Нужен systemd (systemctl).'

        MSG[rollback_title]='ОТКАТ: восстанавливаю конфигурацию SSH/PAM из %s'
        MSG[rollback_restored]='восстановлен %s'
        MSG[rollback_socket]='%s снова включён'
        MSG[rollback_service_restarted]='%s перезапущен со старым конфигом'
        MSG[rollback_service_failed]='%s не перезапустился — проверь: journalctl -u %s'
        MSG[rollback_ufw_ports]='UFW: открыты старые порты SSH: %s'
        MSG[rollback_firewalld_ports]='firewalld: открыты старые порты SSH: %s'
        MSG[rollback_done]='Откат завершён. SSH должен работать как раньше (порт: %s).'
        MSG[rollback_kept]='Пользователь, группы, sudo и пароли (включая root) НЕ откатывались.'

        MSG[emergency_title]='СКРИПТ ЗАВЕРШИЛСЯ С ОШИБКОЙ'
        MSG[emergency_save]='Пароли УЖЕ изменены — сохрани их:'
        MSG[label_login]='Логин'
        MSG[label_password]='Пароль'
        MSG[label_root_password]='Пароль root'
        MSG[label_backups]='Бэкапы'
        MSG[error_crashed]='Скрипт упал (код %s). Последний шаг: %s'
        MSG[error_debug_hint]='Запусти с отладкой: DEBUG=1 sudo bash dss.sh'
        MSG[wait_apt_busy]='Ожидаю освобождения apt/dpkg (unattended-upgrades или другой процесс)...'
        MSG[wait_apt_timeout]='apt занят больше 5 минут'
        MSG[no_pkg_manager]='Нет apt/dnf/yum — установи вручную: %s'
        MSG[conflicting_disabled]='отключены конфликтующие параметры в %s'

        MSG[skip_upgrade]='SKIP_UPGRADE задан — обновление пропущено'
        MSG[status_not_run]='не выполнялось'
        MSG[status_skipped]='пропущено (SKIP_UPGRADE)'
        MSG[status_done]='выполнено'
        MSG[status_error]='с ошибкой'
        MSG[status_no_pkg]='нет пакетного менеджера'
        MSG[apt_updating]='apt update && apt upgrade -y (может занять несколько минут)...'
        MSG[apt_list_updated]='Список пакетов обновлён'
        MSG[apt_update_failed]='apt update завершился с ошибкой — продолжаю'
        MSG[system_updated]='Система обновлена'
        MSG[apt_upgrade_failed]='apt upgrade завершился с ошибкой — продолжаю (проверь позже: apt upgrade)'
        MSG[dnf_upgrading]='dnf upgrade -y (может занять несколько минут)...'
        MSG[dnf_failed]='dnf upgrade завершился с ошибкой — продолжаю'
        MSG[yum_updating]='yum update -y (может занять несколько минут)...'
        MSG[yum_failed]='yum update завершился с ошибкой — продолжаю'
        MSG[no_pkg_for_upgrade]='Нет apt/dnf/yum — обнови систему вручную'
        MSG[reboot_needed]='После обновления нужна перезагрузка — сделаешь в конце, ПОСЛЕ проверки входа'

        MSG[err_no_chpasswd]='Не найден chpasswd (пакет passwd / shadow-utils).'
        MSG[err_no_sshd]='Не найден sshd (OpenSSH server). Установи openssh-server.'
        MSG[err_no_ssh_service]='Не найдена служба ssh.service / sshd.service.'
        MSG[ssh_service_info]='Служба SSH: %s'

        MSG[params_heading]='Параметры'
        MSG[prompt_user]='Введите желаемый логин [по умолчанию userssh]: '
        MSG[err_root_login]='Логин не может быть root.'
        MSG[err_invalid_login]='Недопустимый логин: %s'
        MSG[err_invalid_login_hint]='Разрешены латинские буквы, цифры, _ и -, первый символ — буква или _, до 32 символов.'
        MSG[prompt_2fa]='Включать 2FA (OTP по коду из приложения)? (y/n) [y]: '
        MSG[prompt_netbird_key]='Setup key NetBird (Enter — только установить, без netbird up): '
        MSG[err_port_range]='NEW_SSH_PORT должен быть числом 1024–65535'
        MSG[err_port_busy]='Порт %s уже занят другим процессом'
        MSG[err_no_free_port]='Не удалось подобрать свободный порт'
        MSG[summary_selected]='Пользователь: %s, порт SSH: %s, 2FA: %s, VPN/Tunnel: %s'
        MSG[netbird_ports_open]='Для NetBird будут открыты: %s'
        MSG[netbird_ports_note]='(80/tcp, 443/tcp, 3478/udp не открываются; для self-hosted сервера: NETBIRD_OPEN_WEB=1)'
        MSG[root_password_will_change]='Пароль root будет заменён на случайный'

        MSG[backups_dir]='Бэкапы будут в %s'
        MSG[installing_sudo]='sudo не найден — устанавливаю...'
        MSG[sudo_install_failed]='sudo не установился. Без него после запрета root по SSH нельзя получить root. Выход (ничего не изменено).'
        MSG[sudo_present]='sudo есть'
        MSG[installing_ga]='Устанавливаю Google Authenticator PAM...'
        MSG[ga_install_failed]='google-authenticator не установился. Запусти снова без 2FA или установи пакет вручную. Выход (ничего не изменено).'
        MSG[ga_module_missing]='Не найден модуль pam_google_authenticator.so. Выход (ничего не изменено).'
        MSG[ga_present]='google-authenticator и PAM-модуль есть'
        MSG[ntp_synced]='Время синхронизировано (NTP)'
        MSG[ntp_not_synced]='Время НЕ синхронизировано (timedatectl). Коды 2FA могут не подходить.'
        MSG[old_ssh_ports]='Текущий порт(ы) SSH: %s'

        MSG[groups_ready]='Группы sshusers, sudousers готовы'

        MSG[err_passwords_gen]='Не удалось сгенерировать пароли (нет openssl и /dev/urandom?). Выход (ничего не изменено).'
        MSG[user_exists_updating]='Пользователь %s уже есть, добавляю в группы и задаю новый пароль...'
        MSG[user_groups_updated]='Группы обновлены, пароль сменён (новый — в конце вывода)'
        MSG[creating_user]='Создаю пользователя %s со случайным паролем...'
        MSG[user_created]='Пользователь создан, пароль установлен'
        MSG[changing_root_password]='Меняю пароль root...'
        MSG[root_password_changed]='Пароль root сменён (новый — в конце вывода)'
        MSG[root_password_status_warn]='Пароль root установлен, но статус: %s. Проверь: passwd -S root'
        MSG[unknown]='неизвестно'
        MSG[shadow_backed_up]='Старый /etc/shadow сохранён в %s'

        MSG[sudoers_includedir_added]='В /etc/sudoers добавлен #includedir /etc/sudoers.d'
        MSG[visudo_rejected]='visudo отверг правило sudoers. Выход.'
        MSG[visudo_error]='visudo -c: ошибка в sudoers! Удаляю %s.'
        MSG[sudo_works_for_user]='sudo для %s работает'
        MSG[sudo_check_warn]='Внимание: sudo -l не показывает прав для %s — проверь вручную'

        MSG[prompt_pubkey]='Вставь публичный SSH-ключ (одна строка, cat ~/.ssh/id_ed25519.pub):'
        MSG[pubkey_empty]='Публичный ключ не введён. Выход.'
        MSG[pubkey_multiline]='Ключ должен быть одной строкой. Выход.'
        MSG[pubkey_private]='Это похоже на приватный ключ! Нужен ПУБЛИЧНЫЙ ключ (~/.ssh/id_ed25519.pub). Выход.'
        MSG[pubkey_unknown_type]='Неизвестный тип публичного ключа: %s.'
        MSG[pubkey_expected_format]='Ожидается строка вида ssh-ed25519 AAAA... comment. Выход.'
        MSG[pubkey_invalid]='Это не публичный SSH-ключ (нужна строка вида ssh-ed25519 AAAA... comment). Выход.'
        MSG[pubkey_valid]='Ключ валиден: %s'
        MSG[pubkey_already_present]='Ключ уже есть в authorized_keys'
        MSG[pubkey_written]='Ключ записан в %s'

        MSG[no_host_keys]='Нет хост-ключей ed25519/rsa в /etc/ssh. Откат.'
        MSG[writing_sshd_block]='Пишу блок настроек в начало %s (первое значение в sshd имеет приоритет)...'
        MSG[sshd_syntax_check]='Проверка синтаксиса: sshd -t'
        MSG[sshd_syntax_error]='sshd -t нашёл ошибку в конфиге. Откат.'
        MSG[sshd_syntax_ok]='Синтаксис sshd_config в порядке'
        MSG[sshd_effective_check]='Проверка эффективных значений: sshd -T'
        MSG[sshd_effective_error]='sshd -T завершился с ошибкой:'
        MSG[sshd_effective_port_mismatch]='Эффективный порт(ы) sshd: %s, ожидался %s. Откат.'
        MSG[sshd_effective_mismatch]='Эффективное значение не %s (что-то перекрывает настройки). Откат.'
        MSG[sshd_effective_ok]='Эффективный конфиг: Port %s, пароли и root запрещены'
        MSG[sshd_effective_2fa_ok]='Эффективный конфиг: требуется ключ + keyboard-interactive (OTP)'

        MSG[no_pam_sshd]='Нет %s — 2FA через PAM невозможна. Откат.'
        MSG[common_auth_disabled]='@include common-auth отключён'
        MSG[password_auth_disabled]='auth substack password-auth отключён'
        MSG[pam_2fa_temp]='PAM: ключ + OTP (временно nullok — уберётся после настройки 2FA на шаге 12)'
        MSG[pam_2fa_off]='2FA выключена — PAM не трогаю (вход только по ключу)'

        MSG[selinux_registering]='SELinux: %s — регистрирую порт %s как ssh_port_t...'
        MSG[selinux_port_ok]='SELinux: порт %s разрешён для sshd'
        MSG[selinux_enforcing_fail]='SELinux Enforcing, а порт зарегистрировать не удалось — sshd не сможет его открыть. Откат.'
        MSG[selinux_permissive_warn]='SELinux Permissive: порт не зарегистрирован (сделай: semanage port -a -t ssh_port_t -p tcp %s)'
        MSG[socket_switch]='SSH работает через %s (socket activation).'
        MSG[socket_switch2]='Переключаю на обычную службу %s, чтобы порт брался из sshd_config...'
        MSG[socket_switched]='%s отключён, %s включён'
        MSG[restarting_ssh]='Перезапускаю %s...'
        MSG[ssh_service_failed_start]='%s не запустился:'
        MSG[sshd_listening]='sshd слушает порт %s'
        MSG[ss_not_available]='Утилиты ss нет — порт не проверить, но %s активен'
        MSG[ssh_service_inactive]='%s не активен. Откат.'
        MSG[sshd_not_listening]='sshd НЕ слушает порт %s. Откат.'

        MSG[firewalld_active]='Активен firewalld — использую его (UFW рядом с firewalld ставить нельзя)'
        MSG[firewalld_opened]='firewalld: открыт %s (%s)'
        MSG[firewalld_ssh_opened]='firewalld: открыт %s/tcp (SSH)'
        MSG[installing_ufw]='Устанавливаю UFW...'
        MSG[ufw_opening_netbird]='UFW: открываю порты для NetBird...'
        MSG[ufw_already_active]='UFW уже включён'
        MSG[ufw_enabled]='UFW включён'
        MSG[ufw_ssh_rule_ok]='UFW: правило %s/tcp (SSH) активно'
        MSG[ufw_ssh_rule_missing]='UFW: правило для %s/tcp не найдено — выключаю UFW, чтобы не потерять доступ'
        MSG[ufw_rule_ok]='UFW: правило %s (%s) активно'
        MSG[ufw_rule_missing]='UFW: правило %s (%s) не найдено — проверь: ufw status'
        MSG[ufw_install_failed]='UFW не установился; открой порт %s/tcp вручную'
        MSG[also_open_netbird]='Также открой для NetBird: %s'

        MSG[installing_fail2ban]='Устанавливаю fail2ban...'
        MSG[ipset_fallback]='ipset не установлен — использую iptables-allports'
        MSG[rsyslog_missing]='rsyslog не найден — fail2ban будет читать journald'
        MSG[client_ip_ignore]='IP текущей SSH-сессии добавлен в ignoreip: %s'
        MSG[client_ip_unknown]='IP SSH-сессии не определён — добавь свой IP вручную ниже, иначе можешь забанить сам себя'
        MSG[ignoreip_set]='ignoreip: %s'
        MSG[prompt_ignoreip]='Доп. IP для ignoreip (через пробел, Enter — пропустить): '
        MSG[f2b_valid]='Конфиг fail2ban валиден'
        MSG[f2b_running]='fail2ban работает (banaction: %s, режим: %s)'
        MSG[f2b_not_running]='fail2ban НЕ запустился. Смотри: journalctl -u fail2ban -n 30'
        MSG[f2b_errors]='fail2ban-client -t нашёл ошибки:'
        MSG[f2b_restored_old]='Возвращён прежний /etc/fail2ban/jail.local (fail2ban не перезапускался)'
        MSG[f2b_removed_invalid]='Удалён невалидный /etc/fail2ban/jail.local'
        MSG[f2b_not_installed]='fail2ban не установлен; установи вручную и настрой jail для порта %s'

        MSG[try_2fa]='Попытка %s/3. Отсканируй QR в приложении (Google Authenticator, Aegis и т.п.)'
        MSG[try_2fa_save]='и СОХРАНИ аварийные коды (emergency scratch codes).'
        MSG[prompt_otp_code]='Код из приложения (6 цифр, -1 — пропустить): '
        MSG[ga_error]='google-authenticator завершился с ошибкой'
        MSG[ga_file_missing]='Файл %s не создан'
        MSG[otp_ok]='Код подтверждён'
        MSG[scratch_codes_title]='АВАРИЙНЫЕ КОДЫ (emergency scratch codes) — сохрани их:'
        MSG[tfa_mandatory]='2FA обязательна (nullok убран из %s)'
        MSG[tfa_nullok_remove_failed]='Не удалось убрать nullok — проверь %s вручную'
        MSG[tfa_not_configured_title]='2FA НЕ НАСТРОЕНА — сейчас вход ТОЛЬКО ПО КЛЮЧУ'
        MSG[tfa_fix_manually]='Исправь вручную:'
        MSG[tfa_fix_cmd1]='sudo -H -u %s google-authenticator -t -d -f -r 3 -R 30 -w 3'
        MSG[tfa_fix_cmd2]='sudo sed -i -E "s/(pam_google_authenticator\\.so)[[:space:]]+nullok/\\1/" %s'

        MSG[curl_missing_netbird]='curl не найден; установи NetBird вручную: curl -fsSL https://pkgs.netbird.io/install.sh | sh'
        MSG[netbird_already_installed]='NetBird уже установлен: %s'
        MSG[netbird_installing]='Устанавливаю NetBird (вывод установщика скрыт)...'
        MSG[netbird_installed]='NetBird установлен'
        MSG[netbird_installer_error]='Установщик NetBird вернул ошибку. Последние строки лога:'
        MSG[netbird_download_failed]='Не удалось скачать установщик NetBird (pkgs.netbird.io)'
        MSG[netbird_init_exists]='(служба netbird уже была создана пакетом — это нормально)'
        MSG[netbird_service_running]='Служба netbird работает'
        MSG[netbird_service_not_running]='Служба netbird не запущена: journalctl -u netbird -n 30'
        MSG[netbird_connected]='NetBird подключён'
        MSG[netbird_up_failed]='netbird up не удался. После скрипта: netbird up --setup-key <KEY>'
        MSG[netbird_no_key]='Setup key не задан. Подключение: netbird up --setup-key <KEY>'

        MSG[sum_title]='СОХРАНИ ЭТИ ДАННЫЕ (менеджер паролей)'
        MSG[sum_root_disabled]='Root по SSH отключён.'
        MSG[label_ssh_port]='Порт SSH'
        MSG[label_password_sudo]='Пароль (для sudo)'
        MSG[label_root_login]='Логин root'
        MSG[label_root_password_console]='Пароль root (консоль провайдера / su -)'
        MSG[sum_connect]='Подключение'
        MSG[sum_access]='Вход'
        MSG[sum_2fa_label]='2FA'
        MSG[sum_mode_key_otp]='ключ + код 2FA (OTP)'
        MSG[sum_mode_key_only]='только ключ'
        MSG[sum_2fa_on]='ВКЛЮЧЕНА и обязательна'
        MSG[sum_2fa_not_set]='НЕ НАСТРОЕНА (см. предупреждение выше!)'
        MSG[sum_2fa_off]='выключена'
        MSG[sum_firewall]='Фаервол'
        MSG[sum_not_configured]='не настроен'
        MSG[sum_netbird]='NetBird'
        MSG[sum_installed]='установлен'
        MSG[sum_no]='нет'
        MSG[sum_netbird_ports]='Порты NetBird'
        MSG[sum_run_netbird]='выполни: netbird up --setup-key <KEY>'
        MSG[sum_os_update]='Обновление ОС'
        MSG[sum_reboot_needed]='Нужна перезагрузка: sudo reboot (ТОЛЬКО после проверки входа!)'
        MSG[sum_provider_fw]='Если у провайдера есть свой фаервол (Security Group) — открой там:'

        MSG[final_title]='ПРОВЕРКА ДОСТУПА — НЕ ЗАКРЫВАЙ ЭТУ СЕССИЮ!'
        MSG[final_open_new]='Открой НОВЫЙ терминал и выполни:'
        MSG[final_ssh_cmd]='ssh -p %s %s@<IP_СЕРВЕРА>'
        MSG[final_expect_code]='Должен появиться запрос: Verification code:'
        MSG[final_then_sudo]='Затем там же: sudo -v   (ввести пароль пользователя выше)'
        MSG[final_check_root]='И проверь root: su -    (ввести пароль root выше)'
        MSG[final_prompt]='Вход и sudo работают? (y — да, n — откатить настройки SSH) [y]: '
        MSG[final_rollback_done]='SSH возвращён к исходному состоянию. Разберись с причиной и запусти скрипт снова.'
        MSG[final_passwords_remain]='Пароли пользователя и root остались НОВЫМИ (см. выше).'
        MSG[final_confirmed]='Отлично, доступ подтверждён.'
        MSG[final_can_reboot]='Теперь можно перезагрузить сервер: sudo reboot'
        MSG[final_all_done]='Всё готово. Хост: %s.'
        MSG[final_script_done]='Скрипт %s завершён.'
        MSG[secrets_archive_created]='Архив с секретами создан: %s (chmod 600)'
        MSG[secrets_archive_failed]='Не удалось создать архив с секретами'
        MSG[secrets_link_ready]='Ссылка на архив с секретами (действует 5 минут):'
        MSG[secrets_link_selfsigned]='Сертификат самоподписанный — браузер попросит подтвердить исключение.'
        MSG[secrets_link_expires]='Архив, сервер и порт будут удалены через 5 минут.'
        MSG[secrets_link_failed]='Не удалось запустить временную ссылку для архива: %s'
        MSG[script_removed]='Локальная копия скрипта удалена.'
        MSG[help_text]='DSS — скрипт начальной настройки безопасности Linux-сервера\n\nИспользование: sudo bash dss.sh [опции]\n\nОпции:\n  -h, --help                 показать эту справку\n  --lang ru|en|zh            язык интерфейса\n  --user NAME                имя нового пользователя (по умолчанию userssh)\n  --port N                   порт SSH (1024-65535)\n  --key-file PATH            файл с публичным SSH-ключом (можно несколько раз)\n  --no-2fa                   не включать 2FA\n  --netbird                  установить NetBird\n  --netbird-key KEY          setup key NetBird\n  --netbird-key-file PATH    файл с setup key NetBird\n  --cloudflare-tunnel        установить Cloudflare Tunnel (cloudflared)\n  --cloudflare-tunnel-token-file PATH  файл с токеном Cloudflare Tunnel\n  --tailscale                установить Tailscale (или подключить к Headscale)\n  --tailscale-auth-key-file PATH  файл с auth key Tailscale\n  --tailscale-login-server URL    URL control-сервера Headscale\n  --zerotier                 установить ZeroTier\n  --zerotier-network ID      ID сети ZeroTier (16 hex-символов)\n  --zerotier-network-file PATH    файл с ID сети ZeroTier\n  --skip-upgrade             пропустить обновление системы\n  --auto-updates             включить автообновления безопасности\n  --sysctl-hardening         включить sysctl-харденинг\n  --dry-run, --check         проверить окружение и показать план без изменений\n  --save-creds               сохранить пароли в /root/dss-credentials-<ts>.txt\n  --keep-port                использовать сохранённый порт из /etc/dss.conf\n  --keep-passwords           не менять существующие пароли пользователя и root\n  --keep-script              не удалять локальную копию скрипта\n  --allow-unsynced-ntp       разрешить 2FA без синхронизации NTP\n  --force-container          разрешить запуск в контейнере\n  --rollback                 откатить изменения из последнего бэкапа\n  --yes                      не задавать подтверждающих вопросов\n  --quiet                    меньше информационного вывода\n\nПеременные окружения: DSS_LANG, NEW_SSH_PORT, PUBKEY, SKIP_UPGRADE, NETBIRD_OPEN_WEB, DSS_KEEP_SCRIPT, DEBUG, NO_COLOR'
        MSG[cli_unknown]='Неизвестная опция: %s (см. --help)'
        MSG[cli_missing_arg]='Для опции %s нужно значение'
        MSG[cli_lang_invalid]='Неподдерживаемый язык: %s'
        MSG[cli_key_file_missing]='Файл ключа не найден: %s'
        MSG[err_locked]='Скрипт DSS уже запущен (блокировка: %s)'
        MSG[err_rollback_meta]='Не найдены данные для отката в %s'
        MSG[rollback_from]='Откат из бэкапа %s'
        MSG[rollback_confirm]='Откатить изменения из %s? (y/n) [n]: '
        MSG[rollback_cancelled]='Откат отменён.'
        MSG[rollback_f2b_removed]='Удалён/восстановлен конфиг fail2ban DSS'
        MSG[rollback_fw_removed]='Удалено правило фаервола: %s'
        MSG[rollback_ufw_disabled]='UFW выключен (до запуска был неактивен)'
        MSG[rollback_selinux_removed]='SELinux: порт %s снят'
        MSG[rollback_sysctl_removed]='Удалён файл sysctl-харденинга'
        MSG[dry_run_title]='DRY RUN — изменения НЕ вносятся'
        MSG[dry_run_plan]='Планируемая конфигурация:'
        MSG[dry_run_steps]='Будут выполнены шаги:'
        MSG[dry_run_key_none]='SSH-ключ: не указан (будет запрошен интерактивно)'
        MSG[dry_run_done]='Проверка завершена, ничего не изменено.'
        MSG[dry_run_failed]='Проверка нашла проблемы.'
        MSG[preflight_title]='Предварительные проверки'
        MSG[preflight_ports]='Прослушиваемые порты:'
        MSG[preflight_no_ss]='Утилита ss не найдена — порты не показаны'
        MSG[preflight_fw]='Фаервол: %s'
        MSG[preflight_ssh_ports]='Текущие порты SSH: %s'
        MSG[fw_status_none]='не активен'
        MSG[fw_status_ufw]='UFW активен'
        MSG[fw_status_firewalld]='firewalld активен'
        MSG[preflight_docker_warn]='Обнаружен Docker/Podman: опубликованные порты контейнеров могут обходить UFW!'
        MSG[preflight_docker_hint]='Проверьте цепочку DOCKER-USER и правила фаервола после настройки.'
        MSG[preflight_container]='Обнаружено контейнерное окружение: %s'
        MSG[prompt_container_continue]='Продолжить в контейнере? (y/n) [n]: '
        MSG[container_abort]='Запуск в контейнере отменён.'
        MSG[preflight_disk]='Свободно на /: %s МБ'
        MSG[preflight_disk_low]='Мало места на /: %s МБ (рекомендуется минимум 1024 МБ)'
        MSG[preflight_no_pkg]='Не найден пакетный менеджер apt/dnf/yum'
        MSG[preflight_no_route]='Не найден маршрут по умолчанию — установка пакетов может не сработать'
        MSG[preflight_ok]='Предварительные проверки пройдены'
        MSG[fw_confirm_existing]='Обнаружен активный фаервол или сервисы. Продолжить изменение настроек фаервола? (y/n) [y]: '
        MSG[fw_skipped_by_user]='Изменение фаервола пропущено — откройте порт %s/tcp вручную!'
        MSG[prompt_auto_updates]='Включить автообновления безопасности? (y/n) [n]: '
        MSG[prompt_sysctl]='Применить sysctl-харденинг ядра? (y/n) [n]: '
        MSG[step14]='Автообновления безопасности'
        MSG[step15]='Sysctl-харденинг'
        MSG[au_disabled]='Автообновления отключены (включаются флагом --auto-updates)'
        MSG[au_installing]='Устанавливаю unattended-upgrades...'
        MSG[au_configured_deb]='unattended-upgrades настроен и включён'
        MSG[au_configured_rpm]='dnf-automatic настроен и включён'
        MSG[au_unsupported]='Автообновления не поддерживаются в этой системе'
        MSG[au_failed]='Не удалось настроить автообновления'
        MSG[sysctl_disabled]='Sysctl-харденинг отключён (включается флагом --sysctl-hardening)'
        MSG[sysctl_container_skip]='Обнаружен контейнер — sysctl-харденинг пропущен'
        MSG[sysctl_applying]='Применяю sysctl-харденинг...'
        MSG[sysctl_applied]='Sysctl-харденинг применён (%s)'
        MSG[sysctl_partial]='Некоторые параметры sysctl не применились (см. %s)'
        MSG[ntp_enabling]='Включаю синхронизацию времени (NTP)...'
        MSG[ntp_installing]='Устанавливаю службу синхронизации времени...'
        MSG[ntp_waiting]='Ожидаю синхронизацию NTP...'
        MSG[ntp_sync_failed]='Время НЕ синхронизировано, а 2FA требует точного времени. Используйте --allow-unsynced-ntp для обхода.'
        MSG[ntp_unsynced_override]='Время НЕ синхронизировано — продолжаю из-за --allow-unsynced-ntp'
        MSG[passwords_kept]='Пароли оставлены без изменений (--keep-passwords)'
        MSG[user_new_needs_password]='Пользователя %s ещё нет — для него будет сгенерирован пароль'
        MSG[root_password_kept]='Пароль root оставлен без изменений'
        MSG[user_password_kept]='Пароль пользователя оставлен без изменений'
        MSG[value_unchanged]='без изменений'
        MSG[state_saved]='Состояние сохранено в %s'
        MSG[port_from_state]='Использую сохранённый порт SSH: %s'
        MSG[port_state_busy]='Сохранённый порт %s занят — выберу новый'
        MSG[pubkey_weak_rsa]='Внимание: ключ ssh-rsa устарел и слабый; рекомендуется ssh-ed25519'
        MSG[pubkey_dss_rejected]='Ключи ssh-dss не поддерживаются. Используйте ssh-ed25519.'
        MSG[pubkeys_loaded_file]='Загружено ключей из %s: %s'
        MSG[pubkey_multiple_ok]='Проверено ключей: %s'
        MSG[ga_confirm_skipped]='Подтверждение кода пропущено (введено -1) — попытка не засчитана'
        MSG[ga_not_confirmed]='Код 2FA не подтверждён — попытка не засчитана'
        MSG[auto_verify_title]='Автопроверка доступа'
        MSG[auto_shadow_bad]='Неверный статус записи %s в /etc/shadow: %s'
        MSG[auto_pass_hash_ok]='Хеш пароля проверен: %s'
        MSG[auto_pass_hash_fail]='Хеш пароля НЕ совпал: %s'
        MSG[auto_sudo_ok]='Пароль sudo проверен для %s'
        MSG[auto_sudo_fail]='Проверка пароля sudo НЕ прошла для %s'
        MSG[auto_root_ok]='Пароль root проверен (su)'
        MSG[auto_root_fail]='Проверка пароля root НЕ прошла'
        MSG[auto_ssh_ok]='SSH-вход проверен автоматически (порт %s, пользователь %s)'
        MSG[auto_ssh_fail]='Автоматическая проверка SSH-входа НЕ прошла'
        MSG[auto_ssh_skip]='Автопроверка SSH пропущена: %s'
        MSG[auto_ssh_reason_tools]='нет ssh/ssh-keygen'
        MSG[auto_ssh_reason_2fa]='не удалось сгенерировать TOTP-код'
        MSG[auto_ssh_reason_connect]='не удалось подключиться к 127.0.0.1:%s'
        MSG[auto_pty_skip]='PTY-проверка пропущена (%s)'
        MSG[auto_pty_reason]='нет script/runuser/su'
        MSG[auto_all_ok]='Все проверки доступа пройдены автоматически'
        MSG[auto_partial]='Автопроверка неполная — рекомендуется ручная проверка'
        MSG[final_auto_ok]='Доступ подтверждён автоматически — открывать новую сессию не нужно.'
        MSG[totp_fail]='Не удалось сгенерировать TOTP-код'
        MSG[auto_test_key_add_fail]='Не удалось добавить временный ключ для автопроверки'
        MSG[signal_interrupted]='Прервано сигналом %s'
        MSG[log_file_info]='Лог-файл: %s'
        MSG[creds_saved]='Пароли сохранены в %s (chmod 600)'
        MSG[creds_save_failed]='Не удалось сохранить файл с паролями'
        MSG[report_saved]='Отчёт сохранён: %s'
        MSG[netbird_key_file_missing]='Файл setup key NetBird не найден: %s'
        MSG[netbird_key_loaded_file]='Setup key NetBird загружен из %s'
        MSG[netbird_installer_bad]='Скачанный установщик NetBird не прошёл проверку синтаксиса'
        MSG[netbird_systemd_hardened]='Для службы netbird применён systemd-харденинг'
        MSG[f2b_nft_fallback]='Использую nftables-allports для fail2ban'
        MSG[f2b_jail_written]='Конфиг fail2ban записан в %s'
        MSG[step16]='Cloudflare Tunnel'
        MSG[prompt_cloudflare_token]='Токен Cloudflare Tunnel (Enter — только установить): '
        MSG[cf_disabled]='Cloudflare Tunnel отключён (включается флагом --cloudflare-tunnel)'
        MSG[cf_downloading]='Настраиваю репозиторий Cloudflare...'
        MSG[cf_installing]='Устанавливаю cloudflared...'
        MSG[cf_installed]='cloudflared установлен: %s'
        MSG[cf_install_failed]='Не удалось установить cloudflared'
        MSG[cf_repo_failed]='Не удалось настроить репозиторий Cloudflare'
        MSG[cf_no_token]='Токен не задан — установлен только cloudflared. Подключение: cloudflared service install <TOKEN>'
        MSG[cf_token_invalid]='Неверный формат токена Cloudflare Tunnel'
        MSG[cf_token_file_missing]='Файл токена Cloudflare Tunnel не найден: %s'
        MSG[cf_token_loaded_file]='Токен Cloudflare Tunnel загружен из %s'
        MSG[cf_configured]='Служба Cloudflare Tunnel настроена'
        MSG[cf_running]='Служба cloudflared работает'
        MSG[cf_not_running]='Служба cloudflared НЕ запущена: journalctl -u cloudflared -n 30'
        MSG[sum_cloudflare]='Cloudflare Tunnel'
        MSG[rollback_file_removed]='Удалён созданный файл: %s'
        MSG[step17]='Tailscale / Headscale'
        MSG[step18]='ZeroTier'
        MSG[prompt_tailscale_authkey]='Auth key Tailscale (Enter — только установить): '
        MSG[prompt_tailscale_login]='URL control-сервера Headscale (Enter — облако Tailscale): '
        MSG[prompt_zerotier_network]='ID сети ZeroTier (16 hex-символов, Enter — только установить): '
        MSG[ts_disabled]='Tailscale отключён (включается флагом --tailscale)'
        MSG[ts_preparing_repo]='Настраиваю репозиторий Tailscale...'
        MSG[ts_installing]='Устанавливаю Tailscale...'
        MSG[ts_installed]='Tailscale установлен: %s'
        MSG[ts_install_failed]='Не удалось установить Tailscale'
        MSG[ts_repo_failed]='Не удалось настроить репозиторий Tailscale'
        MSG[ts_no_key]='Auth key не задан — Tailscale установлен без подключения. Подключение: tailscale up (или tailscale up --login-server URL)'
        MSG[ts_connected]='Tailscale подключён'
        MSG[ts_up_failed]='tailscale up завершился с ошибкой (проверь auth key / login server)'
        MSG[ts_service_running]='Служба tailscaled работает'
        MSG[ts_service_not_running]='Служба tailscaled НЕ запущена: journalctl -u tailscaled -n 30'
        MSG[ts_authkey_file_missing]='Файл auth key Tailscale не найден: %s'
        MSG[ts_authkey_loaded_file]='Auth key Tailscale загружен из %s'
        MSG[ts_authkey_invalid]='Неверный формат auth key Tailscale'
        MSG[ts_login_invalid]='Неверный URL control-сервера Headscale: %s'
        MSG[zt_disabled]='ZeroTier отключён (включается флагом --zerotier)'
        MSG[zt_preparing_repo]='Настраиваю репозиторий ZeroTier...'
        MSG[zt_installing]='Устанавливаю ZeroTier...'
        MSG[zt_installed]='ZeroTier установлен: %s'
        MSG[zt_install_failed]='Не удалось установить ZeroTier'
        MSG[zt_repo_failed]='Не удалось настроить репозиторий ZeroTier'
        MSG[zt_no_network]='ID сети не задан — ZeroTier установлен без подключения. Подключение: zerotier-cli join <NETWORK_ID>'
        MSG[zt_network_invalid]='ID сети ZeroTier должен состоять из 16 hex-символов'
        MSG[zt_network_file_missing]='Файл с ID сети ZeroTier не найден: %s'
        MSG[zt_network_loaded_file]='ID сети ZeroTier загружен из %s'
        MSG[zt_joined]='Запрос на подключение к сети ZeroTier отправлен: %s'
        MSG[zt_join_failed]='Не удалось подключиться к сети ZeroTier %s'
        MSG[zt_service_running]='Служба zerotier-one работает'
        MSG[zt_service_not_running]='Служба zerotier-one НЕ запущена: journalctl -u zerotier-one -n 30'
        MSG[sum_tailscale]='Tailscale'
        MSG[sum_zerotier]='ZeroTier'
        MSG[vpn_dns_warn]='VPN/tunnel может изменить DNS и маршруты — не закрывай консоль провайдера до проверки доступа'
        MSG[vpn_menu_title]='Выберите VPN/tunnel для установки (можно несколько номеров через пробел или запятую; Enter — пропустить):'
        MSG[vpn_menu_netbird]='NetBird'
        MSG[vpn_menu_cloudflare]='Cloudflare Tunnel (cloudflared)'
        MSG[vpn_menu_tailscale]='Tailscale / Headscale'
        MSG[vpn_menu_zerotier]='ZeroTier'
        MSG[prompt_vpn_select]='Номера для установки [Enter — пропустить]: '
        MSG[vpn_select_invalid]='Неверный выбор: %s (используй номера 1-4 через пробел)'
        ;;
    en)
        MSG[app_title]='DSS %s — Default Security Server'
        MSG[banner_tagline]='Linux server initial security hardening'
        MSG[label_host]='Host'
        MSG[via_socket]=' (via %s)'
        MSG[client_ip_suffix]=', your IP: %s'

        MSG[step_prepare]='Preparation'
        MSG[step1]='System update'
        MSG[step2]='Checks and packages'
        MSG[step3]='Groups'
        MSG[step4]='User and root password'
        MSG[step5]='sudo'
        MSG[step6]='SSH key'
        MSG[step7]='sshd_config'
        MSG[step8]='PAM / 2FA'
        MSG[step9]='Apply SSH'
        MSG[step10]='Firewall'
        MSG[step11]='fail2ban'
        MSG[step12]='2FA setup'
        MSG[step13]='NetBird'
        MSG[step_summary]='Summary'

        MSG[err_root]='Run as root: sudo bash dss.sh'
        MSG[err_usergroup]='Linux with useradd/groupadd required (Debian/Ubuntu/CentOS). Run this script ON THE SERVER, not on your PC.'
        MSG[err_systemd]='systemd (systemctl) is required.'

        MSG[rollback_title]='ROLLBACK: restoring SSH/PAM configuration from %s'
        MSG[rollback_restored]='restored %s'
        MSG[rollback_socket]='%s enabled again'
        MSG[rollback_service_restarted]='%s restarted with old config'
        MSG[rollback_service_failed]='%s failed to restart — check: journalctl -u %s'
        MSG[rollback_ufw_ports]='UFW: old SSH ports opened: %s'
        MSG[rollback_firewalld_ports]='firewalld: old SSH ports opened: %s'
        MSG[rollback_done]='Rollback complete. SSH should work as before (port: %s).'
        MSG[rollback_kept]='User, groups, sudo and passwords (including root) were NOT rolled back.'

        MSG[emergency_title]='SCRIPT EXITED WITH AN ERROR'
        MSG[emergency_save]='Passwords have ALREADY been changed — save them:'
        MSG[label_login]='Login'
        MSG[label_password]='Password'
        MSG[label_root_password]='Root password'
        MSG[label_backups]='Backups'
        MSG[error_crashed]='Script failed (code %s). Last step: %s'
        MSG[error_debug_hint]='Run with debug: DEBUG=1 sudo bash dss.sh'
        MSG[wait_apt_busy]='Waiting for apt/dpkg lock (unattended-upgrades or another process)...'
        MSG[wait_apt_timeout]='apt is busy for more than 5 minutes'
        MSG[no_pkg_manager]='No apt/dnf/yum — install manually: %s'
        MSG[conflicting_disabled]='conflicting options disabled in %s'

        MSG[skip_upgrade]='SKIP_UPGRADE set — update skipped'
        MSG[status_not_run]='not run'
        MSG[status_skipped]='skipped (SKIP_UPGRADE)'
        MSG[status_done]='done'
        MSG[status_error]='failed'
        MSG[status_no_pkg]='no package manager'
        MSG[apt_updating]='apt update && apt upgrade -y (may take a few minutes)...'
        MSG[apt_list_updated]='Package list updated'
        MSG[apt_update_failed]='apt update failed — continuing'
        MSG[system_updated]='System updated'
        MSG[apt_upgrade_failed]='apt upgrade failed — continuing (check later: apt upgrade)'
        MSG[dnf_upgrading]='dnf upgrade -y (may take a few minutes)...'
        MSG[dnf_failed]='dnf upgrade failed — continuing'
        MSG[yum_updating]='yum update -y (may take a few minutes)...'
        MSG[yum_failed]='yum update failed — continuing'
        MSG[no_pkg_for_upgrade]='No apt/dnf/yum — update the system manually'
        MSG[reboot_needed]='Reboot required after update — do it at the end, AFTER verifying login'

        MSG[err_no_chpasswd]='chpasswd not found (passwd / shadow-utils package).'
        MSG[err_no_sshd]='sshd (OpenSSH server) not found. Install openssh-server.'
        MSG[err_no_ssh_service]='ssh.service / sshd.service not found.'
        MSG[ssh_service_info]='SSH service: %s'

        MSG[params_heading]='Parameters'
        MSG[prompt_user]='Desired login [default userssh]: '
        MSG[err_root_login]='Login cannot be root.'
        MSG[err_invalid_login]='Invalid login: %s'
        MSG[err_invalid_login_hint]='Allowed: Latin letters, digits, _ and -, first char a letter or _, up to 32 chars.'
        MSG[prompt_2fa]='Enable 2FA (OTP code from an app)? (y/n) [y]: '
        MSG[prompt_netbird_key]='NetBird setup key (Enter — install only, no netbird up): '
        MSG[err_port_range]='NEW_SSH_PORT must be a number 1024–65535'
        MSG[err_port_busy]='Port %s is already in use'
        MSG[err_no_free_port]='Could not find a free port'
        MSG[summary_selected]='User: %s, SSH port: %s, 2FA: %s, VPN/Tunnel: %s'
        MSG[netbird_ports_open]='Ports to open for NetBird: %s'
        MSG[netbird_ports_note]='(80/tcp, 443/tcp, 3478/udp are NOT opened; for self-hosted server: NETBIRD_OPEN_WEB=1)'
        MSG[root_password_will_change]='Root password will be replaced with a random one'

        MSG[backups_dir]='Backups will be stored in %s'
        MSG[installing_sudo]='sudo not found — installing...'
        MSG[sudo_install_failed]='sudo failed to install. Without it you cannot get root after disabling root SSH login. Exiting (nothing changed).'
        MSG[sudo_present]='sudo is available'
        MSG[installing_ga]='Installing Google Authenticator PAM...'
        MSG[ga_install_failed]='google-authenticator failed to install. Re-run without 2FA or install it manually. Exiting (nothing changed).'
        MSG[ga_module_missing]='pam_google_authenticator.so module not found. Exiting (nothing changed).'
        MSG[ga_present]='google-authenticator and PAM module are present'
        MSG[ntp_synced]='Time is synchronized (NTP)'
        MSG[ntp_not_synced]='Time is NOT synchronized (timedatectl). 2FA codes may not work.'
        MSG[old_ssh_ports]='Current SSH port(s): %s'

        MSG[groups_ready]='Groups sshusers, sudousers are ready'

        MSG[err_passwords_gen]='Failed to generate passwords (no openssl and /dev/urandom?). Exiting (nothing changed).'
        MSG[user_exists_updating]='User %s already exists — adding to groups and setting a new password...'
        MSG[user_groups_updated]='Groups updated, password changed (new one at the end)'
        MSG[creating_user]='Creating user %s with a random password...'
        MSG[user_created]='User created, password set'
        MSG[changing_root_password]='Changing root password...'
        MSG[root_password_changed]='Root password changed (new one at the end)'
        MSG[root_password_status_warn]='Root password set, but status is: %s. Check: passwd -S root'
        MSG[unknown]='unknown'
        MSG[shadow_backed_up]='Old /etc/shadow saved to %s'

        MSG[sudoers_includedir_added]='Added #includedir /etc/sudoers.d to /etc/sudoers'
        MSG[visudo_rejected]='visudo rejected the sudoers rule. Exiting.'
        MSG[visudo_error]='visudo -c: sudoers error! Removing %s.'
        MSG[sudo_works_for_user]='sudo works for %s'
        MSG[sudo_check_warn]='Warning: sudo -l shows no rights for %s — check manually'

        MSG[prompt_pubkey]='Paste your public SSH key (single line, cat ~/.ssh/id_ed25519.pub):'
        MSG[pubkey_empty]='No public key entered. Exiting.'
        MSG[pubkey_multiline]='Key must be a single line. Exiting.'
        MSG[pubkey_private]='This looks like a PRIVATE key! A PUBLIC key is required (~/.ssh/id_ed25519.pub). Exiting.'
        MSG[pubkey_unknown_type]='Unknown public key type: %s.'
        MSG[pubkey_expected_format]='Expected a line like ssh-ed25519 AAAA... comment. Exiting.'
        MSG[pubkey_invalid]='Not a public SSH key (expected ssh-ed25519 AAAA... comment). Exiting.'
        MSG[pubkey_valid]='Key is valid: %s'
        MSG[pubkey_already_present]='Key already present in authorized_keys'
        MSG[pubkey_written]='Key written to %s'

        MSG[no_host_keys]='No ed25519/rsa host keys in /etc/ssh. Rolling back.'
        MSG[writing_sshd_block]='Writing settings block to the top of %s (first value in sshd wins)...'
        MSG[sshd_syntax_check]='Checking syntax: sshd -t'
        MSG[sshd_syntax_error]='sshd -t found a config error. Rolling back.'
        MSG[sshd_syntax_ok]='sshd_config syntax is OK'
        MSG[sshd_effective_check]='Checking effective values: sshd -T'
        MSG[sshd_effective_error]='sshd -T failed:'
        MSG[sshd_effective_port_mismatch]='Effective sshd port(s): %s, expected %s. Rolling back.'
        MSG[sshd_effective_mismatch]='Effective value is not %s (something overrides settings). Rolling back.'
        MSG[sshd_effective_ok]='Effective config: Port %s, passwords and root login disabled'
        MSG[sshd_effective_2fa_ok]='Effective config: key + keyboard-interactive (OTP) required'

        MSG[no_pam_sshd]='No %s — 2FA via PAM is impossible. Rolling back.'
        MSG[common_auth_disabled]='@include common-auth disabled'
        MSG[password_auth_disabled]='auth substack password-auth disabled'
        MSG[pam_2fa_temp]='PAM: key + OTP (temporarily nullok — removed after 2FA setup in step 12)'
        MSG[pam_2fa_off]='2FA is disabled — PAM untouched (key-only login)'

        MSG[selinux_registering]='SELinux: %s — registering port %s as ssh_port_t...'
        MSG[selinux_port_ok]='SELinux: port %s allowed for sshd'
        MSG[selinux_enforcing_fail]='SELinux is Enforcing and port registration failed — sshd cannot bind it. Rolling back.'
        MSG[selinux_permissive_warn]='SELinux Permissive: port not registered (run: semanage port -a -t ssh_port_t -p tcp %s)'
        MSG[socket_switch]='SSH runs via %s (socket activation).'
        MSG[socket_switch2]='Switching to regular %s service so the port comes from sshd_config...'
        MSG[socket_switched]='%s disabled, %s enabled'
        MSG[restarting_ssh]='Restarting %s...'
        MSG[ssh_service_failed_start]='%s failed to start:'
        MSG[sshd_listening]='sshd is listening on port %s'
        MSG[ss_not_available]='ss utility not found — cannot verify port, but %s is active'
        MSG[ssh_service_inactive]='%s is not active. Rolling back.'
        MSG[sshd_not_listening]='sshd is NOT listening on port %s. Rolling back.'

        MSG[firewalld_active]='firewalld is active — using it (do not install UFW alongside firewalld)'
        MSG[firewalld_opened]='firewalld: opened %s (%s)'
        MSG[firewalld_ssh_opened]='firewalld: opened %s/tcp (SSH)'
        MSG[installing_ufw]='Installing UFW...'
        MSG[ufw_opening_netbird]='UFW: opening ports for NetBird...'
        MSG[ufw_already_active]='UFW is already active'
        MSG[ufw_enabled]='UFW enabled'
        MSG[ufw_ssh_rule_ok]='UFW: rule %s/tcp (SSH) is active'
        MSG[ufw_ssh_rule_missing]='UFW: rule for %s/tcp not found — disabling UFW to avoid lockout'
        MSG[ufw_rule_ok]='UFW: rule %s (%s) is active'
        MSG[ufw_rule_missing]='UFW: rule %s (%s) not found — check: ufw status'
        MSG[ufw_install_failed]='UFW failed to install; open port %s/tcp manually'
        MSG[also_open_netbird]='Also open for NetBird: %s'

        MSG[installing_fail2ban]='Installing fail2ban...'
        MSG[ipset_fallback]='ipset not installed — using iptables-allports'
        MSG[rsyslog_missing]='rsyslog not found — fail2ban will read journald'
        MSG[client_ip_ignore]='Current SSH session IP added to ignoreip: %s'
        MSG[client_ip_unknown]='SSH session IP not detected — add your IP manually below or you may ban yourself'
        MSG[ignoreip_set]='ignoreip: %s'
        MSG[prompt_ignoreip]='Extra IPs for ignoreip (space-separated, Enter — skip): '
        MSG[f2b_valid]='fail2ban config is valid'
        MSG[f2b_running]='fail2ban is running (banaction: %s, mode: %s)'
        MSG[f2b_not_running]='fail2ban did NOT start. Check: journalctl -u fail2ban -n 30'
        MSG[f2b_errors]='fail2ban-client -t found errors:'
        MSG[f2b_restored_old]='Restored previous /etc/fail2ban/jail.local (fail2ban not restarted)'
        MSG[f2b_removed_invalid]='Removed invalid /etc/fail2ban/jail.local'
        MSG[f2b_not_installed]='fail2ban is not installed; install it manually and configure a jail for port %s'

        MSG[try_2fa]='Attempt %s/3. Scan the QR code in your app (Google Authenticator, Aegis, etc.)'
        MSG[try_2fa_save]='and SAVE the emergency scratch codes.'
        MSG[prompt_otp_code]='Code from app (6 digits, -1 — skip): '
        MSG[ga_error]='google-authenticator exited with an error'
        MSG[ga_file_missing]='File %s was not created'
        MSG[otp_ok]='Code confirmed'
        MSG[scratch_codes_title]='EMERGENCY SCRATCH CODES — save these:'
        MSG[tfa_mandatory]='2FA is mandatory (nullok removed from %s)'
        MSG[tfa_nullok_remove_failed]='Failed to remove nullok — check %s manually'
        MSG[tfa_not_configured_title]='2FA IS NOT CONFIGURED — login is KEY-ONLY now'
        MSG[tfa_fix_manually]='Fix manually:'
        MSG[tfa_fix_cmd1]='sudo -H -u %s google-authenticator -t -d -f -r 3 -R 30 -w 3'
        MSG[tfa_fix_cmd2]='sudo sed -i -E "s/(pam_google_authenticator\\.so)[[:space:]]+nullok/\\1/" %s'

        MSG[curl_missing_netbird]='curl not found; install NetBird manually: curl -fsSL https://pkgs.netbird.io/install.sh | sh'
        MSG[netbird_already_installed]='NetBird is already installed: %s'
        MSG[netbird_installing]='Installing NetBird (installer output hidden)...'
        MSG[netbird_installed]='NetBird installed'
        MSG[netbird_installer_error]='NetBird installer returned an error. Last log lines:'
        MSG[netbird_download_failed]='Failed to download NetBird installer (pkgs.netbird.io)'
        MSG[netbird_init_exists]='(netbird service was already created by the package — that is normal)'
        MSG[netbird_service_running]='netbird service is running'
        MSG[netbird_service_not_running]='netbird service is not running: journalctl -u netbird -n 30'
        MSG[netbird_connected]='NetBird connected'
        MSG[netbird_up_failed]='netbird up failed. After the script run: netbird up --setup-key <KEY>'
        MSG[netbird_no_key]='Setup key not set. Connect with: netbird up --setup-key <KEY>'

        MSG[sum_title]='SAVE THIS DATA (password manager)'
        MSG[sum_root_disabled]='Root SSH login is disabled.'
        MSG[label_ssh_port]='SSH port'
        MSG[label_password_sudo]='Password (for sudo)'
        MSG[label_root_login]='Root login'
        MSG[label_root_password_console]='Root password (provider console / su -)'
        MSG[sum_connect]='Connect'
        MSG[sum_access]='Login mode'
        MSG[sum_2fa_label]='2FA'
        MSG[sum_mode_key_otp]='key + 2FA code (OTP)'
        MSG[sum_mode_key_only]='key only'
        MSG[sum_2fa_on]='ENABLED and mandatory'
        MSG[sum_2fa_not_set]='NOT CONFIGURED (see warning above!)'
        MSG[sum_2fa_off]='disabled'
        MSG[sum_firewall]='Firewall'
        MSG[sum_not_configured]='not configured'
        MSG[sum_netbird]='NetBird'
        MSG[sum_installed]='installed'
        MSG[sum_no]='no'
        MSG[sum_netbird_ports]='NetBird ports'
        MSG[sum_run_netbird]='run: netbird up --setup-key <KEY>'
        MSG[sum_os_update]='OS update'
        MSG[sum_reboot_needed]='Reboot required: sudo reboot (ONLY after verifying login!)'
        MSG[sum_provider_fw]='If your provider has its own firewall (Security Group), open:'

        MSG[final_title]='ACCESS CHECK — DO NOT CLOSE THIS SESSION!'
        MSG[final_open_new]='Open a NEW terminal and run:'
        MSG[final_ssh_cmd]='ssh -p %s %s@<SERVER_IP>'
        MSG[final_expect_code]='You should see the prompt: Verification code:'
        MSG[final_then_sudo]='Then there: sudo -v   (enter the user password above)'
        MSG[final_check_root]='And check root: su -    (enter the root password above)'
        MSG[final_prompt]='Login and sudo work? (y — yes, n — roll back SSH settings) [y]: '
        MSG[final_rollback_done]='SSH returned to its original state. Investigate and run the script again.'
        MSG[final_passwords_remain]='User and root passwords remain NEW (see above).'
        MSG[final_confirmed]='Great, access confirmed.'
        MSG[final_can_reboot]='You can now reboot the server: sudo reboot'
        MSG[final_all_done]='All done. Host: %s.'
        MSG[final_script_done]='Script %s finished.'
        MSG[secrets_archive_created]='Secrets archive created: %s (chmod 600)'
        MSG[secrets_archive_failed]='Failed to create secrets archive'
        MSG[secrets_link_ready]='Secrets archive link (valid for 5 minutes):'
        MSG[secrets_link_selfsigned]='Self-signed certificate — the browser will ask you to accept the warning.'
        MSG[secrets_link_expires]='The archive, server, and port will be removed in 5 minutes.'
        MSG[secrets_link_failed]='Failed to start temporary download link for archive: %s'
        MSG[script_removed]='Local copy of the script removed.'
        MSG[help_text]='DSS — Linux server initial security hardening script\n\nUsage: sudo bash dss.sh [options]\n\nOptions:\n  -h, --help                 show this help\n  --lang ru|en|zh            interface language\n  --user NAME                new user name (default userssh)\n  --port N                   SSH port (1024-65535)\n  --key-file PATH            public SSH key file (can be repeated)\n  --no-2fa                   do not enable 2FA\n  --netbird                  install NetBird\n  --netbird-key KEY          NetBird setup key\n  --netbird-key-file PATH    file with NetBird setup key\n  --cloudflare-tunnel        install Cloudflare Tunnel (cloudflared)\n  --cloudflare-tunnel-token-file PATH  file with Cloudflare Tunnel token\n  --tailscale                install Tailscale (or connect to Headscale)\n  --tailscale-auth-key-file PATH  file with Tailscale auth key\n  --tailscale-login-server URL    Headscale/control server URL\n  --zerotier                 install ZeroTier\n  --zerotier-network ID      ZeroTier network ID (16 hex chars)\n  --zerotier-network-file PATH    file with ZeroTier network ID\n  --skip-upgrade             skip system update\n  --auto-updates             enable automatic security updates\n  --sysctl-hardening         enable sysctl hardening\n  --dry-run, --check         check environment and show plan without changes\n  --save-creds               save passwords to /root/dss-credentials-<ts>.txt\n  --keep-port                use saved SSH port from /etc/dss.conf\n  --keep-passwords           do not change existing user and root passwords\n  --keep-script              do not delete local copy of the script\n  --allow-unsynced-ntp       allow 2FA without NTP synchronization\n  --force-container          allow running inside a container\n  --rollback                 roll back changes from the latest backup\n  --yes                      do not ask confirmation questions\n  --quiet                    less informational output\n\nEnvironment variables: DSS_LANG, NEW_SSH_PORT, PUBKEY, SKIP_UPGRADE, NETBIRD_OPEN_WEB, DSS_KEEP_SCRIPT, DEBUG, NO_COLOR'
        MSG[cli_unknown]='Unknown option: %s (see --help)'
        MSG[cli_missing_arg]='Option %s requires a value'
        MSG[cli_lang_invalid]='Unsupported language: %s'
        MSG[cli_key_file_missing]='Key file not found: %s'
        MSG[err_locked]='Another DSS instance is already running (lock: %s)'
        MSG[err_rollback_meta]='Rollback metadata not found in %s'
        MSG[rollback_from]='Rollback from backup %s'
        MSG[rollback_confirm]='Roll back changes from %s? (y/n) [n]: '
        MSG[rollback_cancelled]='Rollback cancelled.'
        MSG[rollback_f2b_removed]='fail2ban DSS config removed/restored'
        MSG[rollback_fw_removed]='Firewall rule removed: %s'
        MSG[rollback_ufw_disabled]='UFW disabled (was inactive before)'
        MSG[rollback_selinux_removed]='SELinux: port %s unregistered'
        MSG[rollback_sysctl_removed]='sysctl hardening file removed'
        MSG[dry_run_title]='DRY RUN — no changes will be made'
        MSG[dry_run_plan]='Planned configuration:'
        MSG[dry_run_steps]='Steps that would be executed:'
        MSG[dry_run_key_none]='SSH key: not provided (would be prompted)'
        MSG[dry_run_done]='Dry run finished. No changes were made.'
        MSG[dry_run_failed]='Dry run found problems.'
        MSG[preflight_title]='Preflight checks'
        MSG[preflight_ports]='Listening ports:'
        MSG[preflight_no_ss]='ss utility not found — listening ports not shown'
        MSG[preflight_fw]='Firewall: %s'
        MSG[preflight_ssh_ports]='Current SSH ports: %s'
        MSG[fw_status_none]='none active'
        MSG[fw_status_ufw]='UFW active'
        MSG[fw_status_firewalld]='firewalld active'
        MSG[preflight_docker_warn]='Docker/Podman detected: container-published ports may bypass UFW!'
        MSG[preflight_docker_hint]='Check the DOCKER-USER chain and firewall rules after setup.'
        MSG[preflight_container]='Container environment detected: %s'
        MSG[prompt_container_continue]='Continue inside a container? (y/n) [n]: '
        MSG[container_abort]='Container run aborted.'
        MSG[preflight_disk]='Free space on /: %s MB'
        MSG[preflight_disk_low]='Low disk space on /: %s MB (minimum recommended 1024 MB)'
        MSG[preflight_no_pkg]='No apt/dnf/yum package manager found'
        MSG[preflight_no_route]='Default route not found — package installation may fail'
        MSG[preflight_ok]='Preflight checks passed'
        MSG[fw_confirm_existing]='Existing firewall or listening services detected. Continue changing firewall settings? (y/n) [y]: '
        MSG[fw_skipped_by_user]='Firewall changes skipped — open port %s/tcp manually!'
        MSG[prompt_auto_updates]='Enable automatic security updates? (y/n) [n]: '
        MSG[prompt_sysctl]='Apply sysctl kernel hardening? (y/n) [n]: '
        MSG[step14]='Automatic security updates'
        MSG[step15]='Sysctl hardening'
        MSG[au_disabled]='Automatic updates disabled (enable with --auto-updates)'
        MSG[au_installing]='Installing unattended-upgrades...'
        MSG[au_configured_deb]='unattended-upgrades configured and enabled'
        MSG[au_configured_rpm]='dnf-automatic configured and enabled'
        MSG[au_unsupported]='Automatic updates are not supported on this system'
        MSG[au_failed]='Failed to configure automatic updates'
        MSG[sysctl_disabled]='Sysctl hardening disabled (enable with --sysctl-hardening)'
        MSG[sysctl_container_skip]='Container detected — sysctl hardening skipped'
        MSG[sysctl_applying]='Applying sysctl hardening...'
        MSG[sysctl_applied]='sysctl hardening applied (%s)'
        MSG[sysctl_partial]='Some sysctl settings failed to apply (see %s)'
        MSG[ntp_enabling]='Enabling time synchronization (NTP)...'
        MSG[ntp_installing]='Installing a time synchronization service...'
        MSG[ntp_waiting]='Waiting for NTP synchronization...'
        MSG[ntp_sync_failed]='Time is NOT synchronized and 2FA requires accurate time. Use --allow-unsynced-ntp to override.'
        MSG[ntp_unsynced_override]='Time is NOT synchronized — continuing due to --allow-unsynced-ntp'
        MSG[passwords_kept]='Passwords left unchanged (--keep-passwords)'
        MSG[user_new_needs_password]='User %s does not exist yet — a password will be generated'
        MSG[root_password_kept]='Root password left unchanged'
        MSG[user_password_kept]='User password left unchanged'
        MSG[value_unchanged]='unchanged'
        MSG[state_saved]='State saved to %s'
        MSG[port_from_state]='Using saved SSH port: %s'
        MSG[port_state_busy]='Saved port %s is busy — choosing a new one'
        MSG[pubkey_weak_rsa]='Warning: ssh-rsa is legacy/weak; ssh-ed25519 is recommended'
        MSG[pubkey_dss_rejected]='ssh-dss keys are not supported. Use ssh-ed25519.'
        MSG[pubkeys_loaded_file]='Loaded keys from %s: %s'
        MSG[pubkey_multiple_ok]='Keys validated: %s'
        MSG[ga_confirm_skipped]='Code confirmation skipped (entered -1) — attempt not counted'
        MSG[ga_not_confirmed]='2FA code was not confirmed — attempt not counted'
        MSG[auto_verify_title]='Automatic access verification'
        MSG[auto_shadow_bad]='Invalid /etc/shadow status for %s: %s'
        MSG[auto_pass_hash_ok]='Password hash verified: %s'
        MSG[auto_pass_hash_fail]='Password hash mismatch: %s'
        MSG[auto_sudo_ok]='sudo password verified for %s'
        MSG[auto_sudo_fail]='sudo password check FAILED for %s'
        MSG[auto_root_ok]='root password verified (su)'
        MSG[auto_root_fail]='root password check FAILED'
        MSG[auto_ssh_ok]='SSH login verified automatically (port %s, user %s)'
        MSG[auto_ssh_fail]='Automatic SSH login check FAILED'
        MSG[auto_ssh_skip]='Automatic SSH check skipped: %s'
        MSG[auto_ssh_reason_tools]='ssh/ssh-keygen not found'
        MSG[auto_ssh_reason_2fa]='failed to generate TOTP code'
        MSG[auto_ssh_reason_connect]='failed to connect to 127.0.0.1:%s'
        MSG[auto_pty_skip]='PTY check skipped (%s)'
        MSG[auto_pty_reason]='script/runuser/su not found'
        MSG[auto_all_ok]='All access checks passed automatically'
        MSG[auto_partial]='Automatic check incomplete — manual verification recommended'
        MSG[final_auto_ok]='Access confirmed automatically — no need to open a new session.'
        MSG[totp_fail]='Failed to generate TOTP code'
        MSG[auto_test_key_add_fail]='Failed to add temporary key for auto-check'
        MSG[signal_interrupted]='Interrupted by signal %s'
        MSG[log_file_info]='Log file: %s'
        MSG[creds_saved]='Credentials saved to %s (chmod 600)'
        MSG[creds_save_failed]='Failed to save credentials file'
        MSG[report_saved]='Report saved: %s'
        MSG[netbird_key_file_missing]='NetBird setup key file not found: %s'
        MSG[netbird_key_loaded_file]='NetBird setup key loaded from %s'
        MSG[netbird_installer_bad]='Downloaded NetBird installer failed syntax check'
        MSG[netbird_systemd_hardened]='systemd hardening applied to netbird service'
        MSG[f2b_nft_fallback]='Using nftables-allports for fail2ban'
        MSG[f2b_jail_written]='fail2ban config written to %s'
        MSG[step16]='Cloudflare Tunnel'
        MSG[prompt_cloudflare_token]='Cloudflare Tunnel token (Enter — install only): '
        MSG[cf_disabled]='Cloudflare Tunnel disabled (enable with --cloudflare-tunnel)'
        MSG[cf_downloading]='Configuring Cloudflare package repository...'
        MSG[cf_installing]='Installing cloudflared...'
        MSG[cf_installed]='cloudflared installed: %s'
        MSG[cf_install_failed]='Failed to install cloudflared'
        MSG[cf_repo_failed]='Failed to configure Cloudflare package repository'
        MSG[cf_no_token]='Token not provided — cloudflared installed only. Connect with: cloudflared service install <TOKEN>'
        MSG[cf_token_invalid]='Invalid Cloudflare Tunnel token format'
        MSG[cf_token_file_missing]='Cloudflare Tunnel token file not found: %s'
        MSG[cf_token_loaded_file]='Cloudflare Tunnel token loaded from %s'
        MSG[cf_configured]='Cloudflare Tunnel service configured'
        MSG[cf_running]='cloudflared service is running'
        MSG[cf_not_running]='cloudflared service is NOT running: journalctl -u cloudflared -n 30'
        MSG[sum_cloudflare]='Cloudflare Tunnel'
        MSG[rollback_file_removed]='Removed created file: %s'
        MSG[step17]='Tailscale / Headscale'
        MSG[step18]='ZeroTier'
        MSG[prompt_tailscale_authkey]='Tailscale auth key (Enter — install only): '
        MSG[prompt_tailscale_login]='Headscale/control server URL (Enter — Tailscale cloud): '
        MSG[prompt_zerotier_network]='ZeroTier network ID (16 hex chars, Enter — install only): '
        MSG[ts_disabled]='Tailscale disabled (enable with --tailscale)'
        MSG[ts_preparing_repo]='Configuring Tailscale package repository...'
        MSG[ts_installing]='Installing Tailscale...'
        MSG[ts_installed]='Tailscale installed: %s'
        MSG[ts_install_failed]='Failed to install Tailscale'
        MSG[ts_repo_failed]='Failed to configure Tailscale package repository'
        MSG[ts_no_key]='Auth key not provided — Tailscale installed only. Connect with: tailscale up (or tailscale up --login-server URL)'
        MSG[ts_connected]='Tailscale connected'
        MSG[ts_up_failed]='tailscale up failed (check auth key / login server)'
        MSG[ts_service_running]='tailscaled service is running'
        MSG[ts_service_not_running]='tailscaled service is NOT running: journalctl -u tailscaled -n 30'
        MSG[ts_authkey_file_missing]='Tailscale auth key file not found: %s'
        MSG[ts_authkey_loaded_file]='Tailscale auth key loaded from %s'
        MSG[ts_authkey_invalid]='Invalid Tailscale auth key format'
        MSG[ts_login_invalid]='Invalid Headscale/control server URL: %s'
        MSG[zt_disabled]='ZeroTier disabled (enable with --zerotier)'
        MSG[zt_preparing_repo]='Configuring ZeroTier package repository...'
        MSG[zt_installing]='Installing ZeroTier...'
        MSG[zt_installed]='ZeroTier installed: %s'
        MSG[zt_install_failed]='Failed to install ZeroTier'
        MSG[zt_repo_failed]='Failed to configure ZeroTier package repository'
        MSG[zt_no_network]='Network ID not provided — ZeroTier installed only. Join with: zerotier-cli join <NETWORK_ID>'
        MSG[zt_network_invalid]='ZeroTier network ID must be 16 hex characters'
        MSG[zt_network_file_missing]='ZeroTier network ID file not found: %s'
        MSG[zt_network_loaded_file]='ZeroTier network ID loaded from %s'
        MSG[zt_joined]='ZeroTier join requested for network %s'
        MSG[zt_join_failed]='ZeroTier join failed for network %s'
        MSG[zt_service_running]='zerotier-one service is running'
        MSG[zt_service_not_running]='zerotier-one service is NOT running: journalctl -u zerotier-one -n 30'
        MSG[sum_tailscale]='Tailscale'
        MSG[sum_zerotier]='ZeroTier'
        MSG[vpn_dns_warn]='VPN/tunnel software may change DNS and routes — keep provider console access until verified'
        MSG[vpn_menu_title]='Select VPN/tunnel to install (several numbers separated by space or comma; Enter — skip):'
        MSG[vpn_menu_netbird]='NetBird'
        MSG[vpn_menu_cloudflare]='Cloudflare Tunnel (cloudflared)'
        MSG[vpn_menu_tailscale]='Tailscale / Headscale'
        MSG[vpn_menu_zerotier]='ZeroTier'
        MSG[prompt_vpn_select]='Numbers to install [Enter — skip]: '
        MSG[vpn_select_invalid]='Invalid selection: %s (use numbers 1-4 separated by spaces)'
        ;;
    zh)
        MSG[app_title]='DSS %s — 默认安全服务器'
        MSG[banner_tagline]='Linux 服务器初始安全加固'
        MSG[label_host]='主机'
        MSG[via_socket]='（通过 %s）'
        MSG[client_ip_suffix]='，你的 IP：%s'

        MSG[step_prepare]='准备'
        MSG[step1]='系统更新'
        MSG[step2]='检查与软件包'
        MSG[step3]='用户组'
        MSG[step4]='用户与 root 密码'
        MSG[step5]='sudo'
        MSG[step6]='SSH 密钥'
        MSG[step7]='sshd_config'
        MSG[step8]='PAM / 2FA'
        MSG[step9]='应用 SSH'
        MSG[step10]='防火墙'
        MSG[step11]='fail2ban'
        MSG[step12]='2FA 设置'
        MSG[step13]='NetBird'
        MSG[step_summary]='总结'

        MSG[err_root]='请以 root 身份运行：sudo bash dss.sh'
        MSG[err_usergroup]='需要带 useradd/groupadd 的 Linux（Debian/Ubuntu/CentOS）。请在服务器上运行本脚本，不要在自己的电脑上运行。'
        MSG[err_systemd]='需要 systemd（systemctl）。'

        MSG[rollback_title]='回滚：正在从 %s 恢复 SSH/PAM 配置'
        MSG[rollback_restored]='已恢复 %s'
        MSG[rollback_socket]='已重新启用 %s'
        MSG[rollback_service_restarted]='%s 已使用旧配置重新启动'
        MSG[rollback_service_failed]='%s 重新启动失败 — 请检查：journalctl -u %s'
        MSG[rollback_ufw_ports]='UFW：已开放旧的 SSH 端口：%s'
        MSG[rollback_firewalld_ports]='firewalld：已开放旧的 SSH 端口：%s'
        MSG[rollback_done]='回滚完成。SSH 应像之前一样工作（端口：%s）。'
        MSG[rollback_kept]='用户、用户组、sudo 和密码（包括 root）未回滚。'

        MSG[emergency_title]='脚本因错误而终止'
        MSG[emergency_save]='密码已被修改 — 请立即保存：'
        MSG[label_login]='用户名'
        MSG[label_password]='密码'
        MSG[label_root_password]='root 密码'
        MSG[label_backups]='备份'
        MSG[error_crashed]='脚本失败（代码 %s）。最后步骤：%s'
        MSG[error_debug_hint]='使用调试模式运行：DEBUG=1 sudo bash dss.sh'
        MSG[wait_apt_busy]='正在等待 apt/dpkg 锁释放（unattended-upgrades 或其他进程）...'
        MSG[wait_apt_timeout]='apt 已被占用超过 5 分钟'
        MSG[no_pkg_manager]='没有 apt/dnf/yum — 请手动安装：%s'
        MSG[conflicting_disabled]='已在 %s 中禁用冲突的选项'

        MSG[skip_upgrade]='已设置 SKIP_UPGRADE — 跳过更新'
        MSG[status_not_run]='未执行'
        MSG[status_skipped]='已跳过（SKIP_UPGRADE）'
        MSG[status_done]='已完成'
        MSG[status_error]='失败'
        MSG[status_no_pkg]='没有包管理器'
        MSG[apt_updating]='apt update && apt upgrade -y（可能需要几分钟）...'
        MSG[apt_list_updated]='软件包列表已更新'
        MSG[apt_update_failed]='apt update 失败 — 继续执行'
        MSG[system_updated]='系统已更新'
        MSG[apt_upgrade_failed]='apt upgrade 失败 — 继续执行（稍后请检查：apt upgrade）'
        MSG[dnf_upgrading]='dnf upgrade -y（可能需要几分钟）...'
        MSG[dnf_failed]='dnf upgrade 失败 — 继续执行'
        MSG[yum_updating]='yum update -y（可能需要几分钟）...'
        MSG[yum_failed]='yum update 失败 — 继续执行'
        MSG[no_pkg_for_upgrade]='没有 apt/dnf/yum — 请手动更新系统'
        MSG[reboot_needed]='更新后需要重启 — 请在最后、确认登录成功后再执行'

        MSG[err_no_chpasswd]='未找到 chpasswd（passwd / shadow-utils 软件包）。'
        MSG[err_no_sshd]='未找到 sshd（OpenSSH 服务器）。请安装 openssh-server。'
        MSG[err_no_ssh_service]='未找到 ssh.service / sshd.service 服务。'
        MSG[ssh_service_info]='SSH 服务：%s'

        MSG[params_heading]='参数'
        MSG[prompt_user]='请输入用户名 [默认 userssh]：'
        MSG[err_root_login]='用户名不能是 root。'
        MSG[err_invalid_login]='无效的用户名：%s'
        MSG[err_invalid_login_hint]='仅允许拉丁字母、数字、_ 和 -，首字符必须是字母或 _，最长 32 个字符。'
        MSG[prompt_2fa]='是否启用 2FA（应用生成的 OTP 验证码）？(y/n) [y]：'
        MSG[prompt_netbird_key]='NetBird Setup Key（回车 — 仅安装，不执行 netbird up）：'
        MSG[err_port_range]='NEW_SSH_PORT 必须是 1024–65535 之间的数字'
        MSG[err_port_busy]='端口 %s 已被其他进程占用'
        MSG[err_no_free_port]='无法找到空闲端口'
        MSG[summary_selected]='用户：%s，SSH 端口：%s，2FA：%s，VPN/Tunnel：%s'
        MSG[netbird_ports_open]='将为 NetBird 开放：%s'
        MSG[netbird_ports_note]='（不开放 80/tcp、443/tcp、3478/udp；自建服务器请设置：NETBIRD_OPEN_WEB=1）'
        MSG[root_password_will_change]='root 密码将被替换为随机密码'

        MSG[backups_dir]='备份将保存在 %s'
        MSG[installing_sudo]='未找到 sudo — 正在安装...'
        MSG[sudo_install_failed]='sudo 安装失败。禁用 root 通过 SSH 登录后，没有它就无法获取 root 权限。退出（未做任何更改）。'
        MSG[sudo_present]='sudo 可用'
        MSG[installing_ga]='正在安装 Google Authenticator PAM...'
        MSG[ga_install_failed]='google-authenticator 安装失败。请禁用 2FA 后重新运行，或手动安装该软件包。退出（未做任何更改）。'
        MSG[ga_module_missing]='未找到 pam_google_authenticator.so 模块。退出（未做任何更改）。'
        MSG[ga_present]='google-authenticator 和 PAM 模块均已就绪'
        MSG[ntp_synced]='时间已同步（NTP）'
        MSG[ntp_not_synced]='时间未同步（timedatectl）。2FA 验证码可能无效。'
        MSG[old_ssh_ports]='当前 SSH 端口：%s'

        MSG[groups_ready]='用户组 sshusers、sudousers 已就绪'

        MSG[err_passwords_gen]='无法生成密码（缺少 openssl 和 /dev/urandom？）。退出（未做任何更改）。'
        MSG[user_exists_updating]='用户 %s 已存在 — 正在加入用户组并设置新密码...'
        MSG[user_groups_updated]='用户组已更新，密码已修改（新密码见输出末尾）'
        MSG[creating_user]='正在创建用户 %s 并设置随机密码...'
        MSG[user_created]='用户已创建，密码已设置'
        MSG[changing_root_password]='正在修改 root 密码...'
        MSG[root_password_changed]='root 密码已修改（新密码见输出末尾）'
        MSG[root_password_status_warn]='root 密码已设置，但状态为：%s。请检查：passwd -S root'
        MSG[unknown]='未知'
        MSG[shadow_backed_up]='旧的 /etc/shadow 已保存到 %s'

        MSG[sudoers_includedir_added]='已在 /etc/sudoers 中添加 #includedir /etc/sudoers.d'
        MSG[visudo_rejected]='visudo 拒绝了 sudoers 规则。退出。'
        MSG[visudo_error]='visudo -c：sudoers 有误！正在删除 %s。'
        MSG[sudo_works_for_user]='%s 的 sudo 权限正常'
        MSG[sudo_check_warn]='警告：sudo -l 未显示 %s 的权限 — 请手动检查'

        MSG[prompt_pubkey]='请粘贴 SSH 公钥（单行，cat ~/.ssh/id_ed25519.pub）：'
        MSG[pubkey_empty]='未输入公钥。退出。'
        MSG[pubkey_multiline]='密钥必须是单行。退出。'
        MSG[pubkey_private]='这看起来是私钥！需要公钥（~/.ssh/id_ed25519.pub）。退出。'
        MSG[pubkey_unknown_type]='未知的公钥类型：%s。'
        MSG[pubkey_expected_format]='应为类似 ssh-ed25519 AAAA... comment 的单行。退出。'
        MSG[pubkey_invalid]='不是有效的 SSH 公钥（应为 ssh-ed25519 AAAA... comment 格式）。退出。'
        MSG[pubkey_valid]='密钥有效：%s'
        MSG[pubkey_already_present]='该密钥已存在于 authorized_keys 中'
        MSG[pubkey_written]='密钥已写入 %s'

        MSG[no_host_keys]='/etc/ssh 中没有 ed25519/rsa 主机密钥。正在回滚。'
        MSG[writing_sshd_block]='正在将配置块写入 %s 顶部（sshd 中靠前的值优先生效）...'
        MSG[sshd_syntax_check]='正在检查语法：sshd -t'
        MSG[sshd_syntax_error]='sshd -t 发现配置错误。正在回滚。'
        MSG[sshd_syntax_ok]='sshd_config 语法正常'
        MSG[sshd_effective_check]='正在检查生效值：sshd -T'
        MSG[sshd_effective_error]='sshd -T 执行失败：'
        MSG[sshd_effective_port_mismatch]='sshd 实际生效端口：%s，预期：%s。正在回滚。'
        MSG[sshd_effective_mismatch]='生效值不是 %s（有其他配置覆盖了设置）。正在回滚。'
        MSG[sshd_effective_ok]='生效配置：端口 %s，已禁用密码登录和 root 登录'
        MSG[sshd_effective_2fa_ok]='生效配置：需要密钥 + keyboard-interactive (OTP)'

        MSG[no_pam_sshd]='缺少 %s — 无法通过 PAM 实现 2FA。正在回滚。'
        MSG[common_auth_disabled]='已禁用 @include common-auth'
        MSG[password_auth_disabled]='已禁用 auth substack password-auth'
        MSG[pam_2fa_temp]='PAM：密钥 + OTP（暂时 nullok — 第 12 步配置完 2FA 后移除）'
        MSG[pam_2fa_off]='2FA 已禁用 — 不修改 PAM（仅允许密钥登录）'

        MSG[selinux_registering]='SELinux：%s — 正在将端口 %s 注册为 ssh_port_t...'
        MSG[selinux_port_ok]='SELinux：端口 %s 已允许 sshd 使用'
        MSG[selinux_enforcing_fail]='SELinux 为 Enforcing 且端口注册失败 — sshd 无法绑定该端口。正在回滚。'
        MSG[selinux_permissive_warn]='SELinux Permissive：端口未注册（请执行：semanage port -a -t ssh_port_t -p tcp %s）'
        MSG[socket_switch]='SSH 正通过 %s（套接字激活）运行。'
        MSG[socket_switch2]='正在切换到普通服务 %s，使端口取自 sshd_config...'
        MSG[socket_switched]='已禁用 %s，已启用 %s'
        MSG[restarting_ssh]='正在重新启动 %s...'
        MSG[ssh_service_failed_start]='%s 启动失败：'
        MSG[sshd_listening]='sshd 正在监听端口 %s'
        MSG[ss_not_available]='未找到 ss 工具 — 无法检查端口，但 %s 处于活动状态'
        MSG[ssh_service_inactive]='%s 未处于活动状态。正在回滚。'
        MSG[sshd_not_listening]='sshd 未监听端口 %s。正在回滚。'

        MSG[firewalld_active]='firewalld 处于活动状态 — 使用它（不要与 UFW 同时安装）'
        MSG[firewalld_opened]='firewalld：已开放 %s（%s）'
        MSG[firewalld_ssh_opened]='firewalld：已开放 %s/tcp（SSH）'
        MSG[installing_ufw]='正在安装 UFW...'
        MSG[ufw_opening_netbird]='UFW：正在为 NetBird 开放端口...'
        MSG[ufw_already_active]='UFW 已启用'
        MSG[ufw_enabled]='UFW 已启用'
        MSG[ufw_ssh_rule_ok]='UFW：规则 %s/tcp（SSH）已生效'
        MSG[ufw_ssh_rule_missing]='UFW：未找到 %s/tcp 的规则 — 正在禁用 UFW 以免失去访问'
        MSG[ufw_rule_ok]='UFW：规则 %s（%s）已生效'
        MSG[ufw_rule_missing]='UFW：未找到规则 %s（%s）— 请检查：ufw status'
        MSG[ufw_install_failed]='UFW 安装失败；请手动开放端口 %s/tcp'
        MSG[also_open_netbird]='同时为 NetBird 开放：%s'

        MSG[installing_fail2ban]='正在安装 fail2ban...'
        MSG[ipset_fallback]='ipset 未安装 — 使用 iptables-allports'
        MSG[rsyslog_missing]='未找到 rsyslog — fail2ban 将读取 journald'
        MSG[client_ip_ignore]='当前 SSH 会话 IP 已加入 ignoreip：%s'
        MSG[client_ip_unknown]='未能识别 SSH 会话 IP — 请在下方手动添加你的 IP，否则可能封禁自己'
        MSG[ignoreip_set]='ignoreip: %s'
        MSG[prompt_ignoreip]='额外的 ignoreip IP（空格分隔，回车跳过）：'
        MSG[f2b_valid]='fail2ban 配置有效'
        MSG[f2b_running]='fail2ban 正在运行（banaction：%s，模式：%s）'
        MSG[f2b_not_running]='fail2ban 未启动。请查看：journalctl -u fail2ban -n 30'
        MSG[f2b_errors]='fail2ban-client -t 发现错误：'
        MSG[f2b_restored_old]='已恢复之前的 /etc/fail2ban/jail.local（未重启 fail2ban）'
        MSG[f2b_removed_invalid]='已删除无效的 /etc/fail2ban/jail.local'
        MSG[f2b_not_installed]='fail2ban 未安装；请手动安装并为端口 %s 配置 jail'

        MSG[try_2fa]='第 %s/3 次尝试。请在应用中扫描二维码（Google Authenticator、Aegis 等）'
        MSG[try_2fa_save]='并妥善保存紧急备用码（emergency scratch codes）。'
        MSG[prompt_otp_code]='应用中的验证码（6 位数字，-1 — 跳过）：'
        MSG[ga_error]='google-authenticator 执行出错'
        MSG[ga_file_missing]='文件 %s 未创建'
        MSG[otp_ok]='验证码已确认'
        MSG[scratch_codes_title]='紧急备用码（emergency scratch codes）— 请妥善保存：'
        MSG[tfa_mandatory]='2FA 已设为强制（已从 %s 移除 nullok）'
        MSG[tfa_nullok_remove_failed]='未能移除 nullok — 请手动检查 %s'
        MSG[tfa_not_configured_title]='2FA 未配置 — 当前仅允许密钥登录'
        MSG[tfa_fix_manually]='请手动修复：'
        MSG[tfa_fix_cmd1]='sudo -H -u %s google-authenticator -t -d -f -r 3 -R 30 -w 3'
        MSG[tfa_fix_cmd2]='sudo sed -i -E "s/(pam_google_authenticator\\.so)[[:space:]]+nullok/\\1/" %s'

        MSG[curl_missing_netbird]='未找到 curl；请手动安装 NetBird：curl -fsSL https://pkgs.netbird.io/install.sh | sh'
        MSG[netbird_already_installed]='NetBird 已安装：%s'
        MSG[netbird_installing]='正在安装 NetBird（安装程序输出已隐藏）...'
        MSG[netbird_installed]='NetBird 已安装'
        MSG[netbird_installer_error]='NetBird 安装程序返回错误。日志最后几行：'
        MSG[netbird_download_failed]='无法下载 NetBird 安装程序（pkgs.netbird.io）'
        MSG[netbird_init_exists]='（netbird 服务已由软件包创建 — 这是正常的）'
        MSG[netbird_service_running]='netbird 服务正在运行'
        MSG[netbird_service_not_running]='netbird 服务未运行：journalctl -u netbird -n 30'
        MSG[netbird_connected]='NetBird 已连接'
        MSG[netbird_up_failed]='netbird up 失败。脚本结束后运行：netbird up --setup-key <KEY>'
        MSG[netbird_no_key]='未设置 Setup Key。连接命令：netbird up --setup-key <KEY>'

        MSG[sum_title]='请保存以下信息（密码管理器）'
        MSG[sum_root_disabled]='已禁用 root 通过 SSH 登录。'
        MSG[label_ssh_port]='SSH 端口'
        MSG[label_password_sudo]='密码（用于 sudo）'
        MSG[label_root_login]='root 用户名'
        MSG[label_root_password_console]='root 密码（服务商控制台 / su -）'
        MSG[sum_connect]='连接方式'
        MSG[sum_access]='登录方式'
        MSG[sum_2fa_label]='2FA'
        MSG[sum_mode_key_otp]='密钥 + 2FA 验证码（OTP）'
        MSG[sum_mode_key_only]='仅密钥'
        MSG[sum_2fa_on]='已启用且强制'
        MSG[sum_2fa_not_set]='未配置（请查看上方警告！）'
        MSG[sum_2fa_off]='已禁用'
        MSG[sum_firewall]='防火墙'
        MSG[sum_not_configured]='未配置'
        MSG[sum_netbird]='NetBird'
        MSG[sum_installed]='已安装'
        MSG[sum_no]='无'
        MSG[sum_netbird_ports]='NetBird 端口'
        MSG[sum_run_netbird]='请执行：netbird up --setup-key <KEY>'
        MSG[sum_os_update]='系统更新'
        MSG[sum_reboot_needed]='需要重启：sudo reboot（仅在确认登录成功后！）'
        MSG[sum_provider_fw]='如果服务商有自己的防火墙（安全组），请开放：'

        MSG[final_title]='访问检查 — 不要关闭当前会话！'
        MSG[final_open_new]='请打开一个 NEW 终端并运行：'
        MSG[final_ssh_cmd]='ssh -p %s %s@<服务器IP>'
        MSG[final_expect_code]='应出现提示：Verification code:'
        MSG[final_then_sudo]='然后在其中执行：sudo -v   （输入上面的用户密码）'
        MSG[final_check_root]='并检查 root：su -    （输入上面的 root 密码）'
        MSG[final_prompt]='登录和 sudo 正常吗？（y — 是，n — 回滚 SSH 设置）[y]：'
        MSG[final_rollback_done]='SSH 已恢复到原始状态。请查明原因后重新运行脚本。'
        MSG[final_passwords_remain]='用户和 root 密码仍为 NEW（见上方）。'
        MSG[final_confirmed]='很好，访问已验证。'
        MSG[final_can_reboot]='现在可以重启服务器：sudo reboot'
        MSG[final_all_done]='全部完成。主机：%s。'
        MSG[final_script_done]='脚本 %s 已完成。'
        MSG[secrets_archive_created]='已创建密钥归档：%s（chmod 600）'
        MSG[secrets_archive_failed]='创建密钥归档失败'
        MSG[secrets_link_ready]='密钥归档下载链接（5 分钟内有效）：'
        MSG[secrets_link_selfsigned]='自签名证书 — 浏览器会要求确认继续访问。'
        MSG[secrets_link_expires]='归档、临时服务器和端口将在 5 分钟后自动删除。'
        MSG[secrets_link_failed]='无法为归档启动临时下载链接：%s'
        MSG[script_removed]='脚本的本地副本已删除。'
        MSG[help_text]='DSS — Linux 服务器初始安全加固脚本\n\n用法：sudo bash dss.sh [选项]\n\n选项：\n  -h, --help                 显示此帮助\n  --lang ru|en|zh            界面语言\n  --user NAME                新用户名（默认 userssh）\n  --port N                   SSH 端口（1024-65535）\n  --key-file PATH            公钥文件（可重复指定）\n  --no-2fa                   不启用 2FA\n  --netbird                  安装 NetBird\n  --netbird-key KEY          NetBird setup key\n  --netbird-key-file PATH    包含 NetBird setup key 的文件\n  --cloudflare-tunnel        安装 Cloudflare Tunnel（cloudflared）\n  --cloudflare-tunnel-token-file PATH  Cloudflare Tunnel 令牌文件\n  --tailscale                安装 Tailscale（或连接 Headscale）\n  --tailscale-auth-key-file PATH  Tailscale auth key 文件\n  --tailscale-login-server URL    Headscale/控制服务器 URL\n  --zerotier                 安装 ZeroTier\n  --zerotier-network ID      ZeroTier 网络 ID（16 位十六进制）\n  --zerotier-network-file PATH    ZeroTier 网络 ID 文件\n  --skip-upgrade             跳过系统更新\n  --auto-updates             启用自动安全更新\n  --sysctl-hardening         启用 sysctl 加固\n  --dry-run, --check         检查环境并显示计划，不做更改\n  --save-creds               将密码保存到 /root/dss-credentials-<ts>.txt\n  --keep-port                使用 /etc/dss.conf 中保存的 SSH 端口\n  --keep-passwords           不修改现有用户和 root 密码\n  --keep-script              不删除脚本的本地副本\n  --allow-unsynced-ntp       允许在未同步 NTP 时启用 2FA\n  --force-container          允许在容器内运行\n  --rollback                 从最新备份回滚更改\n  --yes                      不询问确认问题\n  --quiet                    减少信息输出\n\n环境变量：DSS_LANG, NEW_SSH_PORT, PUBKEY, SKIP_UPGRADE, NETBIRD_OPEN_WEB, DSS_KEEP_SCRIPT, DEBUG, NO_COLOR'
        MSG[cli_unknown]='未知选项：%s（参见 --help）'
        MSG[cli_missing_arg]='选项 %s 需要一个值'
        MSG[cli_lang_invalid]='不支持的语言：%s'
        MSG[cli_key_file_missing]='未找到密钥文件：%s'
        MSG[err_locked]='另一个 DSS 实例正在运行（锁：%s）'
        MSG[err_rollback_meta]='在 %s 中未找到回滚元数据'
        MSG[rollback_from]='从备份 %s 回滚'
        MSG[rollback_confirm]='是否从 %s 回滚更改？(y/n) [n]：'
        MSG[rollback_cancelled]='回滚已取消。'
        MSG[rollback_f2b_removed]='已移除/恢复 fail2ban DSS 配置'
        MSG[rollback_fw_removed]='已移除防火墙规则：%s'
        MSG[rollback_ufw_disabled]='已禁用 UFW（之前未启用）'
        MSG[rollback_selinux_removed]='SELinux：端口 %s 已注销'
        MSG[rollback_sysctl_removed]='已移除 sysctl 加固文件'
        MSG[dry_run_title]='试运行 — 不会做任何更改'
        MSG[dry_run_plan]='计划配置：'
        MSG[dry_run_steps]='将执行的步骤：'
        MSG[dry_run_key_none]='SSH 密钥：未提供（将交互式提示）'
        MSG[dry_run_done]='试运行完成，未做任何更改。'
        MSG[dry_run_failed]='试运行发现问题。'
        MSG[preflight_title]='预检查'
        MSG[preflight_ports]='监听端口：'
        MSG[preflight_no_ss]='未找到 ss 工具 — 无法显示监听端口'
        MSG[preflight_fw]='防火墙：%s'
        MSG[preflight_ssh_ports]='当前 SSH 端口：%s'
        MSG[fw_status_none]='未启用'
        MSG[fw_status_ufw]='UFW 已启用'
        MSG[fw_status_firewalld]='firewalld 已启用'
        MSG[preflight_docker_warn]='检测到 Docker/Podman：容器发布的端口可能绕过 UFW！'
        MSG[preflight_docker_hint]='设置完成后请检查 DOCKER-USER 链和防火墙规则。'
        MSG[preflight_container]='检测到容器环境：%s'
        MSG[prompt_container_continue]='是否在容器中继续？(y/n) [n]：'
        MSG[container_abort]='已取消容器中的运行。'
        MSG[preflight_disk]='根分区可用空间：%s MB'
        MSG[preflight_disk_low]='根分区空间不足：%s MB（建议至少 1024 MB）'
        MSG[preflight_no_pkg]='未找到 apt/dnf/yum 包管理器'
        MSG[preflight_no_route]='未找到默认路由 — 软件包安装可能失败'
        MSG[preflight_ok]='预检查通过'
        MSG[fw_confirm_existing]='检测到现有防火墙或监听服务。是否继续修改防火墙设置？(y/n) [y]：'
        MSG[fw_skipped_by_user]='已跳过防火墙更改 — 请手动开放端口 %s/tcp！'
        MSG[prompt_auto_updates]='是否启用自动安全更新？(y/n) [n]：'
        MSG[prompt_sysctl]='是否应用 sysctl 内核加固？(y/n) [n]：'
        MSG[step14]='自动安全更新'
        MSG[step15]='Sysctl 加固'
        MSG[au_disabled]='自动更新已禁用（使用 --auto-updates 启用）'
        MSG[au_installing]='正在安装 unattended-upgrades...'
        MSG[au_configured_deb]='unattended-upgrades 已配置并启用'
        MSG[au_configured_rpm]='dnf-automatic 已配置并启用'
        MSG[au_unsupported]='此系统不支持自动更新'
        MSG[au_failed]='配置自动更新失败'
        MSG[sysctl_disabled]='Sysctl 加固已禁用（使用 --sysctl-hardening 启用）'
        MSG[sysctl_container_skip]='检测到容器 — 跳过 sysctl 加固'
        MSG[sysctl_applying]='正在应用 sysctl 加固...'
        MSG[sysctl_applied]='Sysctl 加固已应用（%s）'
        MSG[sysctl_partial]='部分 sysctl 设置未能应用（见 %s）'
        MSG[ntp_enabling]='正在启用时间同步（NTP）...'
        MSG[ntp_installing]='正在安装时间同步服务...'
        MSG[ntp_waiting]='正在等待 NTP 同步...'
        MSG[ntp_sync_failed]='时间未同步，而 2FA 需要准确时间。可使用 --allow-unsynced-ntp 强制继续。'
        MSG[ntp_unsynced_override]='时间未同步 — 因 --allow-unsynced-ntp 继续执行'
        MSG[passwords_kept]='密码保持不变（--keep-passwords）'
        MSG[user_new_needs_password]='用户 %s 尚不存在 — 将为其生成密码'
        MSG[root_password_kept]='root 密码保持不变'
        MSG[user_password_kept]='用户密码保持不变'
        MSG[value_unchanged]='未更改'
        MSG[state_saved]='状态已保存到 %s'
        MSG[port_from_state]='使用已保存的 SSH 端口：%s'
        MSG[port_state_busy]='已保存的端口 %s 被占用 — 将选择新端口'
        MSG[pubkey_weak_rsa]='警告：ssh-rsa 已过时且较弱；建议使用 ssh-ed25519'
        MSG[pubkey_dss_rejected]='不支持 ssh-dss 密钥。请使用 ssh-ed25519。'
        MSG[pubkeys_loaded_file]='已从 %s 加载密钥：%s'
        MSG[pubkey_multiple_ok]='已验证密钥数：%s'
        MSG[ga_confirm_skipped]='已跳过验证码确认（输入 -1）— 本次尝试无效'
        MSG[ga_not_confirmed]='2FA 验证码未确认 — 本次尝试无效'
        MSG[auto_verify_title]='自动访问验证'
        MSG[auto_shadow_bad]='%s 的 /etc/shadow 状态无效：%s'
        MSG[auto_pass_hash_ok]='密码哈希已验证：%s'
        MSG[auto_pass_hash_fail]='密码哈希不匹配：%s'
        MSG[auto_sudo_ok]='%s 的 sudo 密码已验证'
        MSG[auto_sudo_fail]='%s 的 sudo 密码验证失败'
        MSG[auto_root_ok]='root 密码已验证（su）'
        MSG[auto_root_fail]='root 密码验证失败'
        MSG[auto_ssh_ok]='SSH 登录已自动验证（端口 %s，用户 %s）'
        MSG[auto_ssh_fail]='自动 SSH 登录检查失败'
        MSG[auto_ssh_skip]='已跳过自动 SSH 检查：%s'
        MSG[auto_ssh_reason_tools]='未找到 ssh/ssh-keygen'
        MSG[auto_ssh_reason_2fa]='无法生成 TOTP 验证码'
        MSG[auto_ssh_reason_connect]='无法连接到 127.0.0.1:%s'
        MSG[auto_pty_skip]='已跳过 PTY 检查（%s）'
        MSG[auto_pty_reason]='未找到 script/runuser/su'
        MSG[auto_all_ok]='所有访问检查已自动通过'
        MSG[auto_partial]='自动检查不完整 — 建议手动验证'
        MSG[final_auto_ok]='访问已自动确认 — 无需打开新会话。'
        MSG[totp_fail]='无法生成 TOTP 验证码'
        MSG[auto_test_key_add_fail]='无法为自动检查添加临时密钥'
        MSG[signal_interrupted]='被信号 %s 中断'
        MSG[log_file_info]='日志文件：%s'
        MSG[creds_saved]='凭据已保存到 %s（chmod 600）'
        MSG[creds_save_failed]='保存凭据文件失败'
        MSG[report_saved]='报告已保存：%s'
        MSG[netbird_key_file_missing]='未找到 NetBird setup key 文件：%s'
        MSG[netbird_key_loaded_file]='已从 %s 加载 NetBird setup key'
        MSG[netbird_installer_bad]='下载的 NetBird 安装程序未通过语法检查'
        MSG[netbird_systemd_hardened]='已对 netbird 服务应用 systemd 加固'
        MSG[f2b_nft_fallback]='fail2ban 使用 nftables-allports'
        MSG[f2b_jail_written]='fail2ban 配置已写入 %s'
        MSG[step16]='Cloudflare Tunnel'
        MSG[prompt_cloudflare_token]='Cloudflare Tunnel 令牌（回车 — 仅安装）：'
        MSG[cf_disabled]='Cloudflare Tunnel 已禁用（使用 --cloudflare-tunnel 启用）'
        MSG[cf_downloading]='正在配置 Cloudflare 软件源...'
        MSG[cf_installing]='正在安装 cloudflared...'
        MSG[cf_installed]='cloudflared 已安装：%s'
        MSG[cf_install_failed]='安装 cloudflared 失败'
        MSG[cf_repo_failed]='配置 Cloudflare 软件源失败'
        MSG[cf_no_token]='未提供令牌 — 仅安装了 cloudflared。连接命令：cloudflared service install <TOKEN>'
        MSG[cf_token_invalid]='Cloudflare Tunnel 令牌格式无效'
        MSG[cf_token_file_missing]='未找到 Cloudflare Tunnel 令牌文件：%s'
        MSG[cf_token_loaded_file]='已从 %s 加载 Cloudflare Tunnel 令牌'
        MSG[cf_configured]='Cloudflare Tunnel 服务已配置'
        MSG[cf_running]='cloudflared 服务正在运行'
        MSG[cf_not_running]='cloudflared 服务未运行：journalctl -u cloudflared -n 30'
        MSG[sum_cloudflare]='Cloudflare Tunnel'
        MSG[rollback_file_removed]='已移除创建的文件：%s'
        MSG[step17]='Tailscale / Headscale'
        MSG[step18]='ZeroTier'
        MSG[prompt_tailscale_authkey]='Tailscale auth key（回车 — 仅安装）：'
        MSG[prompt_tailscale_login]='Headscale/控制服务器 URL（回车 — Tailscale 云）：'
        MSG[prompt_zerotier_network]='ZeroTier 网络 ID（16 位十六进制，回车 — 仅安装）：'
        MSG[ts_disabled]='Tailscale 已禁用（使用 --tailscale 启用）'
        MSG[ts_preparing_repo]='正在配置 Tailscale 软件源...'
        MSG[ts_installing]='正在安装 Tailscale...'
        MSG[ts_installed]='Tailscale 已安装：%s'
        MSG[ts_install_failed]='安装 Tailscale 失败'
        MSG[ts_repo_failed]='配置 Tailscale 软件源失败'
        MSG[ts_no_key]='未提供 auth key — 仅安装了 Tailscale。连接命令：tailscale up（或 tailscale up --login-server URL）'
        MSG[ts_connected]='Tailscale 已连接'
        MSG[ts_up_failed]='tailscale up 失败（请检查 auth key / login server）'
        MSG[ts_service_running]='tailscaled 服务正在运行'
        MSG[ts_service_not_running]='tailscaled 服务未运行：journalctl -u tailscaled -n 30'
        MSG[ts_authkey_file_missing]='未找到 Tailscale auth key 文件：%s'
        MSG[ts_authkey_loaded_file]='已从 %s 加载 Tailscale auth key'
        MSG[ts_authkey_invalid]='Tailscale auth key 格式无效'
        MSG[ts_login_invalid]='Headscale/控制服务器 URL 无效：%s'
        MSG[zt_disabled]='ZeroTier 已禁用（使用 --zerotier 启用）'
        MSG[zt_preparing_repo]='正在配置 ZeroTier 软件源...'
        MSG[zt_installing]='正在安装 ZeroTier...'
        MSG[zt_installed]='ZeroTier 已安装：%s'
        MSG[zt_install_failed]='安装 ZeroTier 失败'
        MSG[zt_repo_failed]='配置 ZeroTier 软件源失败'
        MSG[zt_no_network]='未提供网络 ID — 仅安装了 ZeroTier。加入命令：zerotier-cli join <NETWORK_ID>'
        MSG[zt_network_invalid]='ZeroTier 网络 ID 必须是 16 位十六进制字符'
        MSG[zt_network_file_missing]='未找到 ZeroTier 网络 ID 文件：%s'
        MSG[zt_network_loaded_file]='已从 %s 加载 ZeroTier 网络 ID'
        MSG[zt_joined]='已发送 ZeroTier 网络加入请求：%s'
        MSG[zt_join_failed]='加入 ZeroTier 网络失败：%s'
        MSG[zt_service_running]='zerotier-one 服务正在运行'
        MSG[zt_service_not_running]='zerotier-one 服务未运行：journalctl -u zerotier-one -n 30'
        MSG[sum_tailscale]='Tailscale'
        MSG[sum_zerotier]='ZeroTier'
        MSG[vpn_dns_warn]='VPN/Tunnel 可能会修改 DNS 和路由 — 验证访问前请保留服务商控制台'
        MSG[vpn_menu_title]='选择要安装的 VPN/Tunnel（可用空格或逗号分隔多个编号；回车 — 跳过）：'
        MSG[vpn_menu_netbird]='NetBird'
        MSG[vpn_menu_cloudflare]='Cloudflare Tunnel（cloudflared）'
        MSG[vpn_menu_tailscale]='Tailscale / Headscale'
        MSG[vpn_menu_zerotier]='ZeroTier'
        MSG[prompt_vpn_select]='要安装的编号 [回车 — 跳过]：'
        MSG[vpn_select_invalid]='选择无效：%s（请使用空格分隔的 1-4 编号）'
        ;;
    esac
}

t() {
    local key="$1"; shift
    local fmt="${MSG[$key]:-$key}"
    if [ "$#" -gt 0 ]; then
        # shellcheck disable=SC2059
        printf "$fmt" "$@"
    else
        printf '%b' "$fmt"
    fi
}

_log_line() {
    [ "$LOG_ENABLED" = 1 ] || return 0
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOG_FILE" 2>/dev/null || true
}

log_init() {
    [ "$LOG_ENABLED" = 1 ] && return 0
    if ( umask 077; : > "$LOG_FILE" ) 2>/dev/null; then
        chmod 600 "$LOG_FILE" 2>/dev/null || true
        LOG_ENABLED=1
        _log_line "$(t log_file_info "$LOG_FILE")"
    fi
}

msg() {
    local _out
    _out="$(t "$@")"
    printf '%s\n' "$_out"
    _log_line "$_out"
}

prompt() {
    printf '%s' "$(t "$@")"
}

heading() {
    local _out
    _out="$(t "$@")"
    printf '\n%s%s%s\n' "$C_BOLD" "$_out" "$C_RESET"
    _log_line "== $_out =="
}

info() {
    local _out
    _out="$(t "$@")"
    _log_line "[*] $_out"
    [ "$QUIET" = 1 ] && return 0
    printf '%s[*]%s %s\n' "$C_CYAN" "$C_RESET" "$_out"
}

ok() {
    local _out
    _out="$(t "$@")"
    printf '%s[+]%s %s\n' "$C_GREEN" "$C_RESET" "$_out"
    _log_line "[+] $_out"
}

warn() {
    local _out
    _out="$(t "$@")"
    printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$_out"
    _log_line "[!] $_out"
}

err() {
    local _out
    _out="$(t "$@")"
    printf '%s[✗]%s %s\n' "$C_RED" "$C_RESET" "$_out"
    _log_line "[x] $_out"
}

note() {
    local _out
    _out="$(t "$@")"
    _log_line "    $_out"
    [ "$QUIET" = 1 ] && return 0
    printf '    %s\n' "$_out"
}

ok_i() {
    local _out
    _out="$(t "$@")"
    printf '    %s[+]%s %s\n' "$C_GREEN" "$C_RESET" "$_out"
    _log_line "    [+] $_out"
}

warn_i() {
    local _out
    _out="$(t "$@")"
    printf '    %s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$_out"
    _log_line "    [!] $_out"
}

display_width() {
    local _s="$1" _w
    _w="$(printf '%s' "$_s" | wc -L 2>/dev/null | tr -d '[:space:]' || true)"
    case "$_w" in
        ''|*[!0-9]*) _w="${#_s}" ;;
    esac
    printf '%s' "$_w"
}

kv() {
    local _label _val _logval _w _pad
    _label="$(t "$1")"
    _val="$2"
    _logval="$_val"
    case "$1" in
        label_password|label_root_password|label_password_sudo|label_root_password_console)
            _logval="***"
            ;;
    esac
    _w="$(display_width "$_label")"
    _pad=$(( ${KV_WIDTH:-26} - _w ))
    if [ "$_pad" -lt 2 ]; then
        _pad=2
    fi
    printf '  %s%s%s%*s%s\n' "$C_DIM" "$_label" "$C_RESET" "$_pad" "" "$_val"
    _log_line "  $_label $_logval"
}

banner() {
    printf '\n%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$C_CYAN" "$C_RESET"
    printf '  %s%s%s\n' "$C_BOLD" "$(t app_title "$SCRIPT_VERSION")" "$C_RESET"
    printf '  %s\n' "$(t banner_tagline)"
    printf '  %s%s%s: %s\n' "$C_DIM" "$(t label_host)" "$C_RESET" "$(hostname)"
    printf '%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n\n' "$C_CYAN" "$C_RESET"
    _log_line "=== $(t app_title "$SCRIPT_VERSION") | $(t label_host): $(hostname) ==="
}

choose_language() {
    local _pick="${DSS_LANG:-}" _choice=""
    case "${_pick,,}" in
        ru|1) _choice="ru" ;;
        en|2) _choice="en" ;;
        zh|cn|3) _choice="zh" ;;
    esac
    if [ -z "$_choice" ]; then
        while :; do
            printf '\n'
            printf '  %sDSS — Select language%s [1-3, Enter = English]\n' "$C_BOLD" "$C_RESET"
            printf '    %s[1]%s Русский (ru)\n' "$C_CYAN" "$C_RESET"
            printf '    %s[2]%s English (en)\n' "$C_CYAN" "$C_RESET"
            printf '    %s[3]%s 中文 (zh)\n' "$C_CYAN" "$C_RESET"
            printf '  %s>%s ' "$C_GREEN" "$C_RESET"
            ask _pick
            _pick="${_pick// /}"
            case "${_pick,,}" in
                1|ru|русский) _choice="ru"; break ;;
                2|en|english) _choice="en"; break ;;
                3|zh|cn|chinese|中文) _choice="zh"; break ;;
                "") _choice="en"; break ;;
                *)
                    printf '  %s[!] Invalid choice. Enter 1, 2 or 3.%s\n' "$C_RED" "$C_RESET"
                    ;;
            esac
        done
    fi
    LANG_CODE="$_choice"
    load_lang "$LANG_CODE"
}

# Построчный ввод без Readline (raw-режим):
# - видимый и скрытый режим;
# - Backspace/DEL удаляют ровно один ASCII-символ;
# - не-ASCII (кириллица, CJK) и управляющие символы игнорируются;
# - escape-последовательности (стрелки, bracketed paste) проглатываются.
_dss_read_line() {
    local _var="$1" _hidden="${2:-0}" _buf="" _ch _ord _seq _seq2 _n _i _saved=""
    local _in=8 _out=8 _out_opened=0
    if [ -c /dev/tty ] && [ -r /dev/tty ]; then
        exec 8<>/dev/tty
    elif [ -t 0 ] && [ -t 1 ]; then
        exec 8<&0 7>&1
        _in=8
        _out=7
        _out_opened=1
    else
        echo "[!] No TTY / Нет TTY / 没有 TTY: sudo bash dss.sh (not via pipe / не через pipe / 不要通过管道)"
        exit 1
    fi
    _saved="$(stty -g <&$_in 2>/dev/null || true)"
    if [ -n "$_saved" ]; then
        _DSS_TTY_SAVED="$_saved"
        _DSS_TTY_FD="$_in"
        stty -echo -icanon min 1 time 0 <&$_in 2>/dev/null || true
    fi
    while :; do
        if ! IFS= read -rsn1 _ch <&$_in; then
            break
        fi
        case "$_ch" in
            ""|$'\n'|$'\r')
                break
                ;;
            $'\x7f'|$'\x08')
                if [ -n "$_buf" ]; then
                    _buf="${_buf%?}"
                    if [ "$_hidden" != 1 ]; then
                        printf '\b \b' >&$_out
                    fi
                fi
                ;;
            $'\x15')
                if [ -n "$_buf" ]; then
                    _n="${#_buf}"
                    if [ "$_hidden" != 1 ]; then
                        for (( _i=0; _i<_n; _i++ )); do
                            printf '\b \b' >&$_out
                        done
                    fi
                    _buf=""
                fi
                ;;
            $'\x04')
                [ -z "$_buf" ] && break
                ;;
            $'\x1b')
                _seq=""
                if IFS= read -t 0.05 -rsn1 _seq <&$_in; then
                    case "$_seq" in
                        "["|"O")
                            while IFS= read -t 0.05 -rsn1 _seq2 <&$_in; do
                                case "$_seq2" in
                                    [A-Za-z~]) break ;;
                                esac
                            done
                            ;;
                    esac
                fi
                ;;
            *)
                if [[ "$_ch" == [[:ascii:]] ]]; then
                    _ord="$(printf '%d' "'$_ch")"
                    if [ "$_ord" -ge 32 ] && [ "$_ord" -le 126 ]; then
                        _buf+="$_ch"
                        if [ "$_hidden" != 1 ]; then
                            printf '%s' "$_ch" >&$_out
                        fi
                    fi
                fi
                ;;
        esac
    done
    if [ -n "$_saved" ]; then
        stty "$_saved" 2>/dev/null <&$_in || true
        _DSS_TTY_SAVED=""
        _DSS_TTY_FD=""
    fi
    exec 8>&- || true
    [ "$_out_opened" = 1 ] && exec 7>&- || true
    printf '\n'
    printf -v "$_var" '%s' "$_buf"
}

# Скрытый ввод (не эхо)
ask_secret() {
    _dss_read_line "$1" 1
}

# Подтверждение да/нет (учитывает --yes и языки)
confirm_default() {
    local key="$1" default="${2:-n}" _ans=""
    if [ "$ASSUME_YES" = 1 ]; then
        return 0
    fi
    prompt "$key"
    ask _ans
    _ans="${_ans,,}"
    if [ "$default" = "y" ]; then
        case "$_ans" in
            n|no|н|нет|not|否|不) return 1 ;;
            *) return 0 ;;
        esac
    else
        case "$_ans" in
            y|yes|д|да|是|好) return 0 ;;
            *) return 1 ;;
        esac
    fi
}

cleanup_auto_test() {
    [ "$AUTO_TEST_ACTIVE" = 1 ] || return 0
    AUTO_TEST_ACTIVE=0
    if [ -n "$AUTO_TEST_AK_FILE" ] && [ -n "$AUTO_TEST_AK_BACKUP" ] && [ -f "$AUTO_TEST_AK_BACKUP" ]; then
        cat "$AUTO_TEST_AK_BACKUP" > "$AUTO_TEST_AK_FILE" 2>/dev/null || true
        if [ -n "$NEW_USER_NAME" ] && [ -n "$USER_GROUP" ]; then
            chown "${NEW_USER_NAME}:${USER_GROUP}" "$AUTO_TEST_AK_FILE" 2>/dev/null || true
        fi
        chmod 600 "$AUTO_TEST_AK_FILE" 2>/dev/null || true
    fi
    if [ -n "$AUTO_TEST_DIR" ]; then
        rm -rf "$AUTO_TEST_DIR" 2>/dev/null || true
    fi
    AUTO_TEST_DIR=""
    AUTO_TEST_AK_BACKUP=""
}

save_credentials() {
    [ "$SAVE_CREDS" = 1 ] || return 0
    [ "${CREDS_FILE_SAVED:-0}" = 1 ] && return 0
    local _tmp
    _tmp="$( (umask 077; mktemp /root/.dss-creds.XXXXXX) 2>/dev/null || true )"
    if [ -z "$_tmp" ]; then
        warn creds_save_failed
        return 0
    fi
    chmod 600 "$_tmp" 2>/dev/null || true
    {
        printf 'host=%s\n' "$(hostname)"
        printf 'ssh_port=%s\n' "$NEW_SSH_PORT"
        printf 'user=%s\n' "$NEW_USER_NAME"
        printf 'user_password=%s\n' "$USER_PASSWORD"
        printf 'root_password=%s\n' "$ROOT_PASSWORD"
        printf 'backup_dir=%s\n' "$BACKUP_DIR"
    } > "$_tmp" 2>/dev/null || { rm -f "$_tmp"; warn creds_save_failed; return 0; }
    chmod 600 "$_tmp" 2>/dev/null || true
    if mv -f "$_tmp" "$CREDS_FILE" 2>/dev/null; then
        chmod 600 "$CREDS_FILE" 2>/dev/null || true
        sync "$CREDS_FILE" 2>/dev/null || true
        CREDS_FILE_SAVED=1
        ok creds_saved "$CREDS_FILE"
    else
        rm -f "$_tmp"
        warn creds_save_failed
    fi
}

# =============================================================================
# Функции
# =============================================================================

# Заголовок шага с прогрессом + запоминание для сообщений об ошибке
step() {
    local num="$1" key="$2" title
    title="$(t "$key")"
    LAST_STEP="$title"
    printf '\n%s━━━ [%02d/%02d] %s ━━━%s\n' "$C_BOLD$C_GREEN" "$num" "$TOTAL_STEPS" "$title" "$C_RESET"
    _log_line "--- [$num/$TOTAL_STEPS] $title ---"
}

# Бэкап файла с сохранением пути: /etc/ssh/sshd_config -> $BACKUP_DIR/etc/ssh/sshd_config
backup_file() {
    local f="$1"
    if [ -e "$BACKUP_DIR$f" ]; then
        return 0
    fi
    mkdir -p "$BACKUP_DIR$(dirname "$f")"
    cp -a "$f" "$BACKUP_DIR$f"
    echo "$f" >> "$BACKUP_DIR/.files"
}

# Откат конфигурации SSH/PAM/socket, fail2ban, фаервола, SELinux и sysctl
rollback_ssh() {
    if [ "$ROLLBACK_DONE" = 1 ]; then
        return 0
    fi
    ROLLBACK_DONE=1
    trap - ERR
    set +e
    echo ""
    warn rollback_title "$BACKUP_DIR"
    if [ -f "$BACKUP_DIR/.files" ]; then
        while IFS= read -r _f; do
            [ -n "$_f" ] || continue
            if cp -a "$BACKUP_DIR$_f" "$_f"; then
                ok_i rollback_restored "$_f"
            fi
        done < "$BACKUP_DIR/.files"
    fi
    systemctl daemon-reload 2>/dev/null
    if [ "$SOCKET_SWITCHED" = 1 ]; then
        systemctl stop "$SSH_SERVICE" 2>/dev/null
        if [ "$SSH_SERVICE_WAS_ENABLED" != "enabled" ]; then
            systemctl disable "$SSH_SERVICE" 2>/dev/null
        fi
        systemctl enable --now "$SOCKET_UNIT" 2>/dev/null
        systemctl restart "$SOCKET_UNIT" 2>/dev/null
        ok_i rollback_socket "$SOCKET_UNIT"
    elif [ "$SSH_RESTARTED" = 1 ]; then
        if systemctl restart "$SSH_SERVICE" 2>/dev/null; then
            ok_i rollback_service_restarted "$SSH_SERVICE"
        else
            warn_i rollback_service_failed "$SSH_SERVICE" "$SSH_SERVICE"
        fi
    fi

    # fail2ban: удалить созданный/восстановленный файл DSS
    if [ "$F2B_JAIL_CREATED" = 1 ]; then
        if [ "${F2B_JAIL_BACKED_UP:-0}" != 1 ]; then
            rm -f "$F2B_JAIL_FILE" 2>/dev/null
        fi
        if systemctl is-active --quiet fail2ban 2>/dev/null; then
            fail2ban-client reload >/dev/null 2>&1 || systemctl restart fail2ban >/dev/null 2>&1
        fi
        ok_i rollback_f2b_removed
    fi

    # фаервол: удалить только правила, добавленные скриптом
    if [ -n "$FW_ADDED_UFW_RULES" ]; then
        for _rule in $FW_ADDED_UFW_RULES; do
            ufw --force delete allow "$_rule" >/dev/null 2>&1
            ok_i rollback_fw_removed "$_rule"
        done
    fi
    if [ -n "$FW_ADDED_FW_PORTS" ]; then
        for _port in $FW_ADDED_FW_PORTS; do
            firewall-cmd --permanent --remove-port="$_port" >/dev/null 2>&1
            ok_i rollback_fw_removed "$_port"
        done
        firewall-cmd --reload >/dev/null 2>&1
    fi
    if [ "$FIREWALL" = "ufw" ] && [ "${PRE_UFW_ACTIVE:-0}" != 1 ] && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw --force disable >/dev/null 2>&1
        ok_i rollback_ufw_disabled
    fi

    # старые порты SSH
    if [ -n "$OLD_SSH_PORTS" ]; then
        if [ "$FIREWALL" = "ufw" ] && ufw status 2>/dev/null | grep -q "Status: active"; then
            for _p in $OLD_SSH_PORTS; do
                ufw allow "$_p/tcp" comment "SSH (rollback)" >/dev/null 2>&1
            done
            ok_i rollback_ufw_ports "$OLD_SSH_PORTS"
        elif [ "$FIREWALL" = "firewalld" ]; then
            for _p in $OLD_SSH_PORTS; do
                firewall-cmd --permanent --add-port="$_p/tcp" >/dev/null 2>&1
            done
            firewall-cmd --reload >/dev/null 2>&1
            ok_i rollback_firewalld_ports "$OLD_SSH_PORTS"
        fi
    fi

    # SELinux: снять добавленный порт
    if [ "$SELINUX_PORT_ADDED" = 1 ] && command -v semanage >/dev/null 2>&1; then
        semanage port -d -t ssh_port_t -p tcp "$NEW_SSH_PORT" >/dev/null 2>&1
        ok_i rollback_selinux_removed "$NEW_SSH_PORT"
    fi

    # sysctl-харденинг: удалить созданный файл
    if [ "$SYSCTL_CREATED" = 1 ]; then
        rm -f "$SYSCTL_FILE" 2>/dev/null
        sysctl --system >/dev/null 2>&1 || true
        ok_i rollback_sysctl_removed
    fi

    # созданные файлы автообновлений
    if [ -n "${AUTO_UPDATES_FILES_CREATED:-}" ]; then
        for _f in $AUTO_UPDATES_FILES_CREATED; do
            rm -f "$_f" 2>/dev/null
            ok_i rollback_file_removed "$_f"
        done
    fi

    # Cloudflare Tunnel: остановить/удалить созданное
    if [ "${CLOUDFLARED_SERVICE_CREATED:-0}" = 1 ]; then
        systemctl disable --now cloudflared.service >/dev/null 2>&1 || true
    fi
    if [ -n "${CLOUDFLARED_FILES_CREATED:-}" ]; then
        for _f in $CLOUDFLARED_FILES_CREATED; do
            if [ -e "$_f" ]; then
                rm -f "$_f" 2>/dev/null
                ok_i rollback_file_removed "$_f"
            fi
        done
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi

    # Tailscale / Headscale
    if [ "${TAILSCALE_NEW:-0}" = 1 ]; then
        systemctl disable --now tailscaled >/dev/null 2>&1 || true
    fi
    if [ -n "${TAILSCALE_FILES_CREATED:-}" ]; then
        for _f in $TAILSCALE_FILES_CREATED; do
            if [ -e "$_f" ]; then
                rm -f "$_f" 2>/dev/null
                ok_i rollback_file_removed "$_f"
            fi
        done
    fi

    # ZeroTier
    if [ "${ZEROTIER_JOINED:-0}" = 1 ] && [ -n "${ZEROTIER_NETWORK_ID:-}" ] && command -v zerotier-cli >/dev/null 2>&1; then
        zerotier-cli leave "$ZEROTIER_NETWORK_ID" >/dev/null 2>&1 || true
    fi
    if [ "${ZEROTIER_NEW:-0}" = 1 ]; then
        systemctl disable --now zerotier-one >/dev/null 2>&1 || true
    fi
    if [ -n "${ZEROTIER_FILES_CREATED:-}" ]; then
        for _f in $ZEROTIER_FILES_CREATED; do
            if [ -e "$_f" ]; then
                rm -f "$_f" 2>/dev/null
                ok_i rollback_file_removed "$_f"
            fi
        done
    fi

    warn rollback_done "${OLD_SSH_PORTS:-22}"
    note rollback_kept
}

# Вывод логина/паролей при аварийном завершении (чтобы не потерять новый пароль root)
emergency_creds() {
    if [ "$CREDS_SHOWN" = 1 ]; then
        return 0
    fi
    if [ -z "$USER_PASSWORD" ] && [ -z "$ROOT_PASSWORD" ]; then
        return 0
    fi
    echo ""
    printf '%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$C_RED" "$C_RESET"
    err emergency_title
    msg emergency_save
    printf '%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$C_RED" "$C_RESET"
    [ -n "$NEW_USER_NAME" ] && kv label_login "$NEW_USER_NAME"
    [ -n "$USER_PASSWORD" ] && kv label_password "$USER_PASSWORD"
    [ -n "$ROOT_PASSWORD" ] && kv label_root_password "$ROOT_PASSWORD"
    kv label_backups "$BACKUP_DIR"
    printf '%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$C_RED" "$C_RESET"
    CREDS_SHOWN=1
    save_credentials
}

_DSS_TTY_SAVED=""
_DSS_TTY_FD=""
restore_tty_settings() {
    if [ -n "${_DSS_TTY_SAVED:-}" ]; then
        if [ -n "${_DSS_TTY_FD:-}" ]; then
            stty "$_DSS_TTY_SAVED" 2>/dev/null <&$_DSS_TTY_FD || true
        else
            stty "$_DSS_TTY_SAVED" 2>/dev/null < /dev/tty || true
        fi
        _DSS_TTY_SAVED=""
        _DSS_TTY_FD=""
    fi
}

on_error() {
    local rc=$?
    trap - ERR
    echo ""
    warn error_crashed "$rc" "$LAST_STEP"
    note error_debug_hint
    exit "${rc:-1}"
}

# Срабатывает при ЛЮБОМ выходе:
#  - если SSH уже изменён, но не применён успешно — откат
#  - если пароли сменены, но не выведены — выводим
#  - чистим временные файлы автопроверки и копию скрипта из pipe
on_exit() {
    local rc=$?
    trap - ERR
    restore_tty_settings
    cleanup_auto_test
    rm -f "${_ga_log:-}" 2>/dev/null || true
    rm -f "${TS_KEY_TMP:-}" 2>/dev/null || true
    if [ -n "${SECRETS_STAGE:-}" ]; then
        rm -rf "$SECRETS_STAGE" 2>/dev/null || true
    fi
    if [ -n "${SECRETS_TAR_TMP:-}" ]; then
        rm -f "$SECRETS_TAR_TMP" 2>/dev/null || true
    fi
    if [ -n "${INTERRUPTED:-}" ]; then
        warn signal_interrupted "$INTERRUPTED"
    fi
    if [ "$rc" -ne 0 ] && [ "$SSH_CHANGED" = 1 ] && [ "$SSH_APPLIED_OK" != 1 ]; then
        rollback_ssh
    fi
    emergency_creds
    if [ "${LOCK_DIR_CREATED:-0}" = 1 ] && [ -n "${LOCK_DIR:-}" ]; then
        rmdir "$LOCK_DIR" 2>/dev/null || true
    fi
    if [ "${DSS_REEXEC:-}" = 1 ] && [ -z "${DSS_KEEP_SCRIPT:-}" ]; then
        case "${BASH_SOURCE[0]:-}" in
            /tmp/dss.*.sh) rm -f "${BASH_SOURCE[0]}" 2>/dev/null || true ;;
        esac
    fi
}

trap on_error ERR
trap on_exit EXIT
trap 'INTERRUPTED=INT; exit 130' INT
trap 'INTERRUPTED=TERM; exit 143' TERM
trap 'INTERRUPTED=HUP; exit 129' HUP

# Всегда читаем с TTY
ask() {
    _dss_read_line "$1" 0
}

# ---------- CLI, состояние, lock, preflight ----------
_prescan_lang() {
    local _prev="" _arg
    for _arg in "$@"; do
        if [ "$_prev" = "--lang" ]; then
            DSS_LANG="$_arg"
            _prev=""
            continue
        fi
        case "$_arg" in
            --lang) _prev="--lang" ;;
            --lang=*) DSS_LANG="${_arg#*=}" ;;
            -h|--help) SHOW_HELP=1 ;;
        esac
    done
    return 0
}

_load_key_file() {
    local _f="$1" _ln _count=0
    if [ ! -r "$_f" ]; then
        err cli_key_file_missing "$_f"
        exit 2
    fi
    while IFS= read -r _ln || [ -n "$_ln" ]; do
        _ln="${_ln//$'\r'/}"
        [ -z "$_ln" ] && continue
        case "$_ln" in
            \#*) continue ;;
        esac
        PUBKEY_LIST+=("$_ln")
        _count=$((_count + 1))
    done < "$_f"
    if [ "$_count" -gt 0 ]; then
        ok pubkeys_loaded_file "$_f" "$_count"
    fi
}

parse_cli_args() {
    local _arg _val
    POSITIONAL_ARGS=()
    while [ "$#" -gt 0 ]; do
        _arg="$1"
        shift
        case "$_arg" in
            --lang)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                shift
                ;;
            --lang=*|-h|--help) ;;
            --user)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                OPT_USER="$1"; shift
                ;;
            --user=*) OPT_USER="${_arg#*=}" ;;
            --port)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                NEW_SSH_PORT="$1"; shift
                ;;
            --port=*) NEW_SSH_PORT="${_arg#*=}" ;;
            --key-file)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                _load_key_file "$1"; shift
                ;;
            --key-file=*) _load_key_file "${_arg#*=}" ;;
            --no-2fa) OPT_2FA="n" ;;
            --2fa) OPT_2FA="y" ;;
            --netbird) OPT_NETBIRD="y" ;;
            --no-netbird) OPT_NETBIRD="n" ;;
            --netbird-key)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                OPT_NETBIRD_KEY="$1"; shift
                ;;
            --netbird-key=*) OPT_NETBIRD_KEY="${_arg#*=}" ;;
            --netbird-key-file)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                OPT_NETBIRD_KEY_FILE="$1"; shift
                ;;
            --netbird-key-file=*) OPT_NETBIRD_KEY_FILE="${_arg#*=}" ;;
            --cloudflare-tunnel) OPT_CLOUDFLARE="y" ;;
            --no-cloudflare-tunnel) OPT_CLOUDFLARE="n" ;;
            --cloudflare-tunnel-token-file)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                OPT_CLOUDFLARE_TOKEN_FILE="$1"; shift
                ;;
            --cloudflare-tunnel-token-file=*) OPT_CLOUDFLARE_TOKEN_FILE="${_arg#*=}" ;;
            --tailscale) OPT_TAILSCALE="y" ;;
            --no-tailscale) OPT_TAILSCALE="n" ;;
            --tailscale-auth-key-file)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                OPT_TAILSCALE_AUTH_KEY_FILE="$1"; shift
                ;;
            --tailscale-auth-key-file=*) OPT_TAILSCALE_AUTH_KEY_FILE="${_arg#*=}" ;;
            --tailscale-login-server)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                OPT_TAILSCALE_LOGIN="$1"; shift
                ;;
            --tailscale-login-server=*) OPT_TAILSCALE_LOGIN="${_arg#*=}" ;;
            --zerotier) OPT_ZEROTIER="y" ;;
            --no-zerotier) OPT_ZEROTIER="n" ;;
            --zerotier-network)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                OPT_ZEROTIER_NETWORK="$1"; shift
                ;;
            --zerotier-network=*) OPT_ZEROTIER_NETWORK="${_arg#*=}" ;;
            --zerotier-network-file)
                if [ "$#" -lt 1 ]; then err cli_missing_arg "$_arg"; exit 2; fi
                OPT_ZEROTIER_NETWORK_FILE="$1"; shift
                ;;
            --zerotier-network-file=*) OPT_ZEROTIER_NETWORK_FILE="${_arg#*=}" ;;
            --skip-upgrade) SKIP_UPGRADE=1 ;;
            --auto-updates) OPT_AUTO_UPDATES="y" ;;
            --no-auto-updates) OPT_AUTO_UPDATES="n" ;;
            --sysctl-hardening) OPT_SYSCTL="y" ;;
            --no-sysctl) OPT_SYSCTL="n" ;;
            --dry-run|--check) DRY_RUN=1 ;;
            --save-creds) SAVE_CREDS=1 ;;
            --keep-port) OPT_KEEP_PORT=1 ;;
            --keep-passwords) OPT_KEEP_PASSWORDS=1 ;;
            --keep-script) DSS_KEEP_SCRIPT=1 ;;
            --allow-unsynced-ntp) OPT_ALLOW_UNSYNCED_NTP=1 ;;
            --force-container) OPT_FORCE_CONTAINER=1 ;;
            --rollback) OPT_ROLLBACK=1 ;;
            --yes) ASSUME_YES=1 ;;
            --quiet) QUIET=1 ;;
            --)
                while [ "$#" -gt 0 ]; do POSITIONAL_ARGS+=("$1"); shift; done
                ;;
            -*)
                err cli_unknown "$_arg"
                exit 2
                ;;
            *) POSITIONAL_ARGS+=("$_arg") ;;
        esac
    done
    if [ "${#POSITIONAL_ARGS[@]}" -gt 0 ] && [ -z "${PUBKEY:-}" ]; then
        PUBKEY="${POSITIONAL_ARGS[0]}"
    fi
}

acquire_lock() {
    if command -v flock >/dev/null 2>&1; then
        # Нельзя делать 'exec 9>file 2>/dev/null': exec без команды применит
        # 2>/dev/null ко всему shell навсегда, и readline перестанет показывать ввод.
        if ! { : >> "$LOCK_FILE"; } 2>/dev/null; then
            err err_locked "$LOCK_FILE"
            exit 1
        fi
        exec 9>"$LOCK_FILE"
        if ! flock -n 9; then
            err err_locked "$LOCK_FILE"
            exit 1
        fi
    else
        LOCK_DIR="/run/dss.lock.d"
        if ! mkdir "$LOCK_DIR" 2>/dev/null; then
            err err_locked "$LOCK_DIR"
            exit 1
        fi
        LOCK_DIR_CREATED=1
    fi
}

load_state() {
    [ -r "$STATE_FILE" ] || return 0
    local _line
    while IFS= read -r _line || [ -n "$_line" ]; do
        _line="${_line//$'\r'/}"
        case "$_line" in
            DSS_PORT=*) SAVED_PORT="${_line#DSS_PORT=}" ;;
        esac
    done < "$STATE_FILE"
    return 0
}

save_state() {
    local _tmp
    _tmp="$( (umask 077; mktemp /etc/.dss.conf.XXXXXX) 2>/dev/null || true )"
    [ -z "$_tmp" ] && return 0
    {
        printf 'DSS_USER=%s\n' "$NEW_USER_NAME"
        printf 'DSS_PORT=%s\n' "$NEW_SSH_PORT"
        printf 'DSS_2FA=%s\n' "$ENABLE_2FA"
        printf 'DSS_NETBIRD=%s\n' "$ENABLE_NETBIRD"
    } > "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 0; }
    if mv -f "$_tmp" "$STATE_FILE" 2>/dev/null; then
        chmod 600 "$STATE_FILE" 2>/dev/null || true
        sync "$STATE_FILE" 2>/dev/null || true
        ok state_saved "$STATE_FILE"
    else
        rm -f "$_tmp"
    fi
}

write_rollback_meta() {
    mkdir -p "$BACKUP_DIR" 2>/dev/null || true
    local _mf="$BACKUP_DIR/rollback.meta"
    {
        printf 'OLD_SSH_PORTS=%q\n' "$OLD_SSH_PORTS"
        printf 'NEW_SSH_PORT=%q\n' "$NEW_SSH_PORT"
        printf 'FIREWALL=%q\n' "$FIREWALL"
        printf 'FW_ADDED_UFW_RULES=%q\n' "$FW_ADDED_UFW_RULES"
        printf 'FW_ADDED_FW_PORTS=%q\n' "$FW_ADDED_FW_PORTS"
        printf 'PRE_UFW_ACTIVE=%q\n' "$PRE_UFW_ACTIVE"
        printf 'F2B_JAIL_CREATED=%q\n' "$F2B_JAIL_CREATED"
        printf 'F2B_JAIL_BACKED_UP=%q\n' "$F2B_JAIL_BACKED_UP"
        printf 'SELINUX_PORT_ADDED=%q\n' "$SELINUX_PORT_ADDED"
        printf 'SYSCTL_CREATED=%q\n' "$SYSCTL_CREATED"
        printf 'AUTO_UPDATES_FILES_CREATED=%q\n' "$AUTO_UPDATES_FILES_CREATED"
        printf 'SOCKET_SWITCHED=%q\n' "$SOCKET_SWITCHED"
        printf 'SOCKET_UNIT=%q\n' "$SOCKET_UNIT"
        printf 'SSH_SERVICE=%q\n' "$SSH_SERVICE"
        printf 'SSH_SERVICE_WAS_ENABLED=%q\n' "$SSH_SERVICE_WAS_ENABLED"
        printf 'SSH_RESTARTED=%q\n' "$SSH_RESTARTED"
        printf 'CLOUDFLARED_FILES_CREATED=%q\n' "$CLOUDFLARED_FILES_CREATED"
        printf 'CLOUDFLARED_SERVICE_CREATED=%q\n' "$CLOUDFLARED_SERVICE_CREATED"
        printf 'TAILSCALE_FILES_CREATED=%q\n' "$TAILSCALE_FILES_CREATED"
        printf 'TAILSCALE_NEW=%q\n' "$TAILSCALE_NEW"
        printf 'ZEROTIER_FILES_CREATED=%q\n' "$ZEROTIER_FILES_CREATED"
        printf 'ZEROTIER_NEW=%q\n' "$ZEROTIER_NEW"
        printf 'ZEROTIER_JOINED=%q\n' "$ZEROTIER_JOINED"
        printf 'ZEROTIER_NETWORK_ID=%q\n' "$ZEROTIER_NETWORK_ID"
    } > "$_mf" 2>/dev/null || true
    chmod 600 "$_mf" 2>/dev/null || true
    sync "$_mf" 2>/dev/null || true
}

run_manual_rollback() {
    local _latest="" _ans="" _d
    for _d in $(ls -1dt /root/dss-backup-* 2>/dev/null || true); do
        if [ -f "$_d/rollback.meta" ]; then
            _latest="$_d"
            break
        fi
    done
    if [ -z "$_latest" ]; then
        err err_rollback_meta "/root/dss-backup-*"
        exit 1
    fi
    BACKUP_DIR="$_latest"
    # shellcheck disable=SC1090
    . "$BACKUP_DIR/rollback.meta"
    echo ""
    warn rollback_from "$BACKUP_DIR"
    if [ "$ASSUME_YES" != 1 ]; then
        prompt rollback_confirm "$BACKUP_DIR"
        ask _ans
        case "${_ans,,}" in
            y|yes|д|да|是|好) ;;
            *) msg rollback_cancelled; exit 0 ;;
        esac
    fi
    ROLLBACK_DONE=0
    rollback_ssh
    exit 0
}

preflight_checks() {
    local _free_kb _free_mb _virt _fwst="" _ports_out=""
    heading preflight_title
    _free_kb="$(df -Pk / 2>/dev/null | awk 'NR==2{print $4}' || true)"
    if [[ "$_free_kb" =~ ^[0-9]+$ ]]; then
        _free_mb=$((_free_kb / 1024))
        if [ "$_free_mb" -lt 1024 ]; then
            warn preflight_disk_low "$_free_mb"
        else
            ok preflight_disk "$_free_mb"
        fi
    fi
    if ! command -v apt-get >/dev/null 2>&1 && ! command -v dnf >/dev/null 2>&1 && ! command -v yum >/dev/null 2>&1; then
        warn preflight_no_pkg
    fi
    if command -v ip >/dev/null 2>&1; then
        if ! ip route show default 2>/dev/null | grep -q .; then
            warn preflight_no_route
        fi
    fi
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        _virt="$(systemd-detect-virt --container 2>/dev/null || true)"
        if [ -n "$_virt" ] && [ "$_virt" != "none" ]; then
            warn preflight_container "$_virt"
            if [ "$OPT_FORCE_CONTAINER" != 1 ] && [ "$DRY_RUN" != 1 ]; then
                if ! confirm_default prompt_container_continue n; then
                    err container_abort
                    exit 1
                fi
            fi
        fi
    fi
    info preflight_ports
    if command -v ss >/dev/null 2>&1; then
        _ports_out="$(ss -tulpn 2>/dev/null | awk 'NR>1' | head -n 40 || true)"
        if [ -n "$_ports_out" ]; then
            [ "$QUIET" = 1 ] || printf '%s\n' "$_ports_out"
            _log_line "$_ports_out"
        fi
        if ss -tulpn 2>/dev/null | awk 'NR>1' | grep -v 'sshd' | grep -Ev '127\.|::1|%lo' | grep -q .; then
            PRE_HAS_LISTENERS=1
        fi
    else
        warn preflight_no_ss
    fi
    if systemctl is-active --quiet firewalld 2>/dev/null; then PRE_FIREWALLD_ACTIVE=1; fi
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then PRE_UFW_ACTIVE=1; fi
    if [ "$PRE_FIREWALLD_ACTIVE" = 1 ]; then
        _fwst="$(t fw_status_firewalld)"
    elif [ "$PRE_UFW_ACTIVE" = 1 ]; then
        _fwst="$(t fw_status_ufw)"
    else
        _fwst="$(t fw_status_none)"
    fi
    ok preflight_fw "$_fwst"
    if command -v docker >/dev/null 2>&1 || command -v podman >/dev/null 2>&1; then
        DOCKER_PRESENT=1
        warn preflight_docker_warn
        note preflight_docker_hint
    fi
    ok preflight_ok
    return 0
}

run_dry_run() {
    local _key_count="${#PUBKEY_LIST[@]}" _user _2fa _nb _auto _sys _cf _ts _zt _port _i _title
    _user="${OPT_USER:-userssh}"
    _2fa="${OPT_2FA:-y}"
    _nb="${OPT_NETBIRD:-n}"
    _auto="${OPT_AUTO_UPDATES:-n}"
    _sys="${OPT_SYSCTL:-n}"
    _cf="${OPT_CLOUDFLARE:-n}"
    _ts="${OPT_TAILSCALE:-n}"
    _zt="${OPT_ZEROTIER:-n}"
    [ -n "${PUBKEY:-}" ] && _key_count=$((_key_count + 1))
    if ! [[ "$_user" =~ ^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$ ]] || [ "$_user" = "root" ]; then
        err err_invalid_login "$_user"
        exit 1
    fi
    if [ -n "${NEW_SSH_PORT:-}" ]; then
        if ! [[ "$NEW_SSH_PORT" =~ ^[0-9]+$ ]] || [ "$NEW_SSH_PORT" -lt 1024 ] || [ "$NEW_SSH_PORT" -gt 65535 ]; then
            err err_port_range
            exit 1
        fi
    fi
    load_state
    _port="${NEW_SSH_PORT:-}"
    if [ -z "$_port" ] && [ "$OPT_KEEP_PORT" = 1 ] && [ -n "$SAVED_PORT" ]; then
        _port="$SAVED_PORT"
    fi
    if [ -z "$_port" ]; then _port="random"; fi
    printf '\n%s%s%s\n' "$C_BOLD$C_CYAN" "$(t dry_run_title)" "$C_RESET"
    msg dry_run_plan
    kv label_login "$_user"
    kv label_ssh_port "$_port"
    kv sum_2fa_label "$_2fa"
    kv sum_netbird "$_nb"
    kv sum_cloudflare "$_cf"
    kv sum_tailscale "$_ts"
    kv sum_zerotier "$_zt"
    kv step14 "$_auto"
    kv step15 "$_sys"
    if [ "$_key_count" -gt 0 ]; then
        local _all_keys=() _k _kt
        if [ "${#PUBKEY_LIST[@]}" -gt 0 ]; then _all_keys+=("${PUBKEY_LIST[@]}"); fi
        if [ -n "${PUBKEY:-}" ]; then _all_keys+=("$PUBKEY"); fi
        for _k in "${_all_keys[@]}"; do
            _k="${_k//$'\r'/}"
            if printf '%s' "$_k" | grep -q "PRIVATE KEY"; then
                err pubkey_private
                exit 1
            fi
            if command -v ssh-keygen >/dev/null 2>&1; then
                _kt="$(mktemp)"
                printf '%s\n' "$_k" > "$_kt"
                if ! ssh-keygen -l -f "$_kt" >/dev/null 2>&1; then
                    rm -f "$_kt"
                    err pubkey_invalid
                    exit 1
                fi
                rm -f "$_kt"
            fi
        done
        ok pubkey_multiple_ok "$_key_count"
    else
        note dry_run_key_none
    fi
    preflight_checks
    msg dry_run_steps
    for _i in $(seq 1 "$TOTAL_STEPS"); do
        _title="$(t "step$_i")"
        printf '  %2d. %s\n' "$_i" "$_title"
    done
    ok dry_run_done
}

# ---------- Выбор языка ----------
SHOW_HELP=0
_prescan_lang "$@"
if [ "$SHOW_HELP" = 1 ]; then
    case "${DSS_LANG:-}" in
        ru) load_lang ru ;;
        zh|cn) load_lang zh ;;
        *) load_lang en ;;
    esac
    msg help_text
    exit 0
fi
if [ -n "${DSS_LANG:-}" ]; then
    case "${DSS_LANG,,}" in
        ru|en|zh|cn|1|2|3) ;;
        *)
            load_lang en
            err cli_lang_invalid "$DSS_LANG"
            exit 2
            ;;
    esac
fi
choose_language
LAST_STEP="$(t step_prepare)"
parse_cli_args "$@"
LAST_STEP="$(t step_prepare)"

# apt/dpkg занят? Работает и без fuser.
apt_busy() {
    if command -v fuser >/dev/null 2>&1; then
        if fuser -s /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock >/dev/null 2>&1; then
            return 0
        fi
        return 1
    fi
    if command -v pgrep >/dev/null 2>&1; then
        if pgrep -x 'apt|apt-get|aptitude|dpkg' >/dev/null 2>&1; then
            return 0
        fi
        return 1
    fi
    return 1
}

wait_apt() {
    local i=0
    while apt_busy; do
        if [ "$i" -eq 0 ]; then
            info wait_apt_busy
        fi
        sleep 5
        i=$((i + 1))
        if [ "$i" -ge 60 ]; then
            warn wait_apt_timeout
            return 1
        fi
    done
    return 0
}

# Универсальная установка пакетов. Вызывать только в if / с || true.
pkg_install() {
    if command -v apt-get >/dev/null 2>&1; then
        wait_apt || true
        if [ "$APT_UPDATED" = 0 ]; then
            apt-get -o DPkg::Lock::Timeout=300 update -qq || true
            APT_UPDATED=1
        fi
        apt-get -o DPkg::Lock::Timeout=300 \
            -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
            install -y -qq "$@"
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y "$@"
    elif command -v yum >/dev/null 2>&1; then
        yum install -y "$@"
    else
        warn no_pkg_manager "$*"
        return 1
    fi
}

ensure_epel() {
    if command -v rpm >/dev/null 2>&1 && ! rpm -q epel-release >/dev/null 2>&1; then
        if command -v dnf >/dev/null 2>&1; then
            dnf install -y epel-release >/dev/null 2>&1 || true
        elif command -v yum >/dev/null 2>&1; then
            yum install -y epel-release >/dev/null 2>&1 || true
        fi
    fi
    return 0
}

# Пароль 16 символов; fallback на /dev/urandom, если нет openssl
gen_password() {
    local p=""
    if command -v openssl >/dev/null 2>&1; then
        p="$(openssl rand -base64 48 2>/dev/null | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c 16 || true)"
    fi
    if [ "${#p}" -lt 16 ]; then
        p="$(LC_ALL=C tr -dc 'A-Za-z0-9' 2>/dev/null < /dev/urandom | head -c 16 || true)"
    fi
    printf '%s' "$p"
}

# 0 — порт слушается, 1 — нет, 2 — нельзя проверить (нет ss)
port_listening() {
    local p="$1"
    if command -v ss >/dev/null 2>&1; then
        if ss -tln 2>/dev/null | awk 'NR>1 {print $4}' | grep -qE "[:.]${p}\$"; then
            return 0
        fi
        return 1
    fi
    return 2
}

# Проверка, что порт слушает именно sshd (для повторного запуска на том же порту)
port_owned_by_sshd() {
    local p="$1"
    if command -v ss >/dev/null 2>&1; then
        if ss -tlnp 2>/dev/null | awk -v p="$p" 'tolower($0) ~ ("[:.]" p "[[:space:]]") && tolower($0) ~ /sshd/ {found=1} END{exit !found}'; then
            return 0
        fi
    fi
    return 1
}

ensure_ntp_sync() {
    local _i
    if command -v timedatectl >/dev/null 2>&1; then
        info ntp_enabling
        timedatectl set-ntp true >/dev/null 2>&1 || true
        if ! systemctl is-active --quiet systemd-timesyncd 2>/dev/null \
            && ! systemctl is-active --quiet chronyd 2>/dev/null \
            && ! systemctl is-active --quiet ntp 2>/dev/null; then
            info ntp_installing
            if command -v apt-get >/dev/null 2>&1; then
                pkg_install systemd-timesyncd >/dev/null 2>&1 || pkg_install chrony >/dev/null 2>&1 || true
            else
                pkg_install chrony >/dev/null 2>&1 || true
            fi
            systemctl enable --now systemd-timesyncd >/dev/null 2>&1 \
                || systemctl enable --now chronyd >/dev/null 2>&1 \
                || systemctl enable --now ntp >/dev/null 2>&1 || true
            timedatectl set-ntp true >/dev/null 2>&1 || true
        fi
        if timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -qi yes; then
            ok ntp_synced
            return 0
        fi
        info ntp_waiting
        for _i in $(seq 1 30); do
            sleep 2
            if timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -qi yes; then
                ok ntp_synced
                return 0
            fi
        done
    elif command -v chronyc >/dev/null 2>&1; then
        if chronyc tracking 2>/dev/null | grep -qi 'Leap status.*Normal'; then
            ok ntp_synced
            return 0
        fi
    fi
    if [ "$OPT_ALLOW_UNSYNCED_NTP" = 1 ]; then
        warn ntp_unsynced_override
        return 0
    fi
    err ntp_sync_failed
    return 1
}

# Проверка пароля по хешу /etc/shadow (fallback, если PTY недоступен)
shadow_verify_password() {
    local _user="$1" _pw="$2" _hash=""
    _hash="$(getent shadow "$_user" 2>/dev/null | cut -d: -f2 || true)"
    [ -n "$_hash" ] || return 1
    case "$_hash" in
        \!*|\**|'') return 1 ;;
    esac
    if command -v perl >/dev/null 2>&1; then
        printf '%s' "$_pw" | perl -e 'my $pw=do{local $/;<STDIN>}; my $h=$ARGV[0]; exit((crypt($pw,$h) eq $h) ? 0 : 1);' "$_hash" 2>/dev/null
        return $?
    fi
    return 2
}

# Проверка пароля sudo через PAM/PTY (без вывода пароля)
pty_check_sudo() {
    local _user="$1" _pw="$2" _rc=0
    command -v script >/dev/null 2>&1 || return 2
    command -v runuser >/dev/null 2>&1 || return 2
    if command -v timeout >/dev/null 2>&1; then
        printf '%s\n' "$_pw" | timeout 15 script -qec "runuser -u $_user -- sudo -S -k -v" /dev/null >/dev/null 2>&1
        _rc=$?
    else
        printf '%s\n' "$_pw" | script -qec "runuser -u $_user -- sudo -S -k -v" /dev/null >/dev/null 2>&1
        _rc=$?
    fi
    return $_rc
}

# Проверка пароля root через su в PTY от имени нового пользователя
pty_check_root() {
    local _user="$1" _pw="$2" _rc=0
    command -v script >/dev/null 2>&1 || return 2
    command -v runuser >/dev/null 2>&1 || return 2
    # su/PAM сбрасывает очередь ввода до запроса пароля, поэтому подаём пароль
    # после появления приглашения (небольшая задержка), а не сразу.
    if command -v timeout >/dev/null 2>&1; then
        (sleep 2; printf '%s\n' "$_pw") | timeout 15 script -qec "runuser -u $_user -- su -s /bin/sh -c true root" /dev/null >/dev/null 2>&1
        _rc=$?
    else
        (sleep 2; printf '%s\n' "$_pw") | script -qec "runuser -u $_user -- su -s /bin/sh -c true root" /dev/null >/dev/null 2>&1
        _rc=$?
    fi
    return $_rc
}

# Генерация текущего TOTP-кода из .google_authenticator (base32 + openssl HMAC-SHA1)
totp_from_ga_file() {
    local _file="$1" _step_offset="${2:-0}" _secret _secret_padded _pad _key_hex _counter _c_hex _bin _hmac _off _part _code
    command -v base32 >/dev/null 2>&1 || return 1
    command -v openssl >/dev/null 2>&1 || return 1
    command -v od >/dev/null 2>&1 || return 1
    [ -r "$_file" ] || return 1
    _secret="$(head -n 1 "$_file" 2>/dev/null | tr -d ' =\r\n')"
    [ -n "$_secret" ] || return 1
    # GNU base32 -d требует padding до кратности 8
    _pad=$(( (8 - ${#_secret} % 8) % 8 ))
    _secret_padded="$_secret$(printf '%*s' "$_pad" '' | tr ' ' '=')"
    _key_hex="$(printf '%s' "$_secret_padded" | base32 -d 2>/dev/null | od -An -tx1 | tr -d ' \n')"
    [ -n "$_key_hex" ] || return 1
    _counter=$(( $(date +%s) / 30 + _step_offset ))
    _c_hex="$(printf '%016x' "$_counter")"
    _bin="$(printf '%s' "$_c_hex" | sed 's/../\\x&/g')"
    _hmac="$(printf '%b' "$_bin" | openssl dgst -sha1 -mac HMAC -macopt hexkey:"$_key_hex" -binary 2>/dev/null | od -An -tx1 | tr -d ' \n')"
    [ "${#_hmac}" -ge 40 ] || return 1
    _off=$(( (16#${_hmac: -1}) & 15 ))
    _part="${_hmac:$((_off * 2)):8}"
    _code=$(( ((16#$_part) & 2147483647) % 1000000 ))
    printf '%06d' "$_code"
}

# Токен Cloudflare Tunnel — base64(JSON) с полями a (account), t (tunnel id), s (secret)
cloudflare_token_valid() {
    local _tok="$1" _b64 _json
    [ -n "$_tok" ] || return 1
    case "$_tok" in
        *[!A-Za-z0-9+/=_-]*) return 1 ;;
    esac
    _b64="$(printf '%s' "$_tok" | tr '_-' '/+')"
    while [ $(( ${#_b64} % 4 )) -ne 0 ]; do
        _b64="${_b64}="
    done
    _json="$(printf '%s' "$_b64" | base64 -d 2>/dev/null || true)"
    case "$_json" in
        *'"a"'*'"t"'*'"s"'*) return 0 ;;
    esac
    return 1
}

tailscale_authkey_valid() {
    local _k="$1"
    [ -n "$_k" ] || return 1
    case "$_k" in
        *[!A-Za-z0-9_.-]*) return 1 ;;
    esac
    [ "${#_k}" -ge 10 ]
}

tailscale_login_valid() {
    case "$1" in
        http://*|https://*) return 0 ;;
    esac
    return 1
}

zerotier_network_valid() {
    [[ "$1" =~ ^[0-9a-fA-F]{16}$ ]]
}

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' '
}

write_report() {
    local _tmp _ok2fa=false _conf2fa=false _upd=false _sys=false _nb=false _cf=false _ts=false _zt=false _tsc=false _ztj=false
    [ "$ENABLE_2FA" = "y" ] && _ok2fa=true
    [ "$TFA_OK" = 1 ] && _conf2fa=true
    [ "$UPDATES_ENABLED" = 1 ] && _upd=true
    [ "$SYSCTL_ENABLED" = 1 ] && _sys=true
    [ "$ENABLE_NETBIRD" = "y" ] && _nb=true
    [ "$ENABLE_CLOUDFLARE" = "y" ] && [ "$CLOUDFLARE_INSTALLED" = 1 ] && _cf=true
    [ "$ENABLE_TAILSCALE" = "y" ] && [ "$TAILSCALE_INSTALLED" = 1 ] && _ts=true
    [ "$ENABLE_ZEROTIER" = "y" ] && [ "$ZEROTIER_INSTALLED" = 1 ] && _zt=true
    [ "$TAILSCALE_CONNECTED" = 1 ] && _tsc=true
    [ "$ZEROTIER_JOINED" = 1 ] && _ztj=true
    _tmp="$( (umask 077; mktemp /root/.dss-report.XXXXXX) 2>/dev/null || true )"
    [ -z "$_tmp" ] && return 0
    cat > "$_tmp" << EOF
{
  "version": "$(json_escape "$SCRIPT_VERSION")",
  "timestamp": "$(json_escape "$TS")",
  "host": "$(json_escape "$(hostname)")",
  "user": "$(json_escape "$NEW_USER_NAME")",
  "ssh_port": $NEW_SSH_PORT,
  "2fa_requested": $_ok2fa,
  "2fa_configured": $_conf2fa,
  "netbird": $_nb,
  "cloudflare_tunnel": $_cf,
  "tailscale": $_ts,
  "tailscale_connected": $_tsc,
  "zerotier": $_zt,
  "zerotier_joined": $_ztj,
  "firewall": "$(json_escape "${FIREWALL:-none}")",
  "auto_updates": $_upd,
  "sysctl_hardening": $_sys,
  "auto_check_passed": $([ "$AUTO_CHECK_OK" = 1 ] && echo true || echo false),
  "backup_dir": "$(json_escape "$BACKUP_DIR")",
  "log_file": "$(json_escape "$LOG_FILE")"
}
EOF
    chmod 600 "$_tmp" 2>/dev/null || true
    if mv -f "$_tmp" "$REPORT_FILE" 2>/dev/null; then
        ok report_saved "$REPORT_FILE"
    else
        rm -f "$_tmp"
    fi
}

# Архив со всеми секретами (пароли, 2FA, VPN-токены) + отчёт/лог/состояние.
build_secrets_archive() {
    local _stage _tar_tmp _vpn_file
    SECRETS_ARCHIVE_READY=0
    _stage="$( (umask 077; mktemp -d /root/.dss-secrets.XXXXXX) 2>/dev/null || true )"
    if [ -z "$_stage" ]; then
        warn secrets_archive_failed
        return 1
    fi
    SECRETS_STAGE="$_stage"
    chmod 700 "$_stage" 2>/dev/null || true
    if ! {
        printf 'host=%s\n' "$(hostname)"
        printf 'ssh_port=%s\n' "$NEW_SSH_PORT"
        printf 'user=%s\n' "$NEW_USER_NAME"
        printf 'user_password=%s\n' "${USER_PASSWORD:-}"
        printf 'root_password=%s\n' "${ROOT_PASSWORD:-}"
        printf 'backup_dir=%s\n' "$BACKUP_DIR"
        printf 'two_factor=%s\n' "$([ "$TFA_OK" = 1 ] && echo enabled || echo disabled)"
        printf 'firewall=%s\n' "${FIREWALL:-none}"
    } > "$_stage/credentials.txt" 2>/dev/null; then
        rm -rf "$_stage"
        SECRETS_STAGE=""
        warn secrets_archive_failed
        return 1
    fi
    chmod 600 "$_stage/credentials.txt" 2>/dev/null || true
    if [ "$TFA_OK" = 1 ] && [ -n "${GA_FILE:-}" ] && [ -r "$GA_FILE" ]; then
        if cp -p "$GA_FILE" "$_stage/.google_authenticator" 2>/dev/null; then
            chmod 600 "$_stage/.google_authenticator" 2>/dev/null || true
        fi
    fi
    if [ -f "$REPORT_FILE" ]; then
        cp -p "$REPORT_FILE" "$_stage/report.json" 2>/dev/null || true
    fi
    if [ -f "$LOG_FILE" ]; then
        cp -p "$LOG_FILE" "$_stage/dss.log" 2>/dev/null || true
    fi
    if [ -f "$STATE_FILE" ]; then
        cp -p "$STATE_FILE" "$_stage/dss.conf" 2>/dev/null || true
    fi
    _vpn_file="$_stage/vpn_secrets.txt"
    : > "$_vpn_file" 2>/dev/null || true
    chmod 600 "$_vpn_file" 2>/dev/null || true
    if [ -n "${NETBIRD_SETUP_KEY:-}" ]; then
        printf 'netbird_setup_key=%s\n' "$NETBIRD_SETUP_KEY" >> "$_vpn_file" 2>/dev/null || true
    fi
    if [ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]; then
        printf 'cloudflared_tunnel_token=%s\n' "$CLOUDFLARE_TUNNEL_TOKEN" >> "$_vpn_file" 2>/dev/null || true
    fi
    if [ -n "${TAILSCALE_AUTH_KEY:-}" ]; then
        printf 'tailscale_auth_key=%s\n' "$TAILSCALE_AUTH_KEY" >> "$_vpn_file" 2>/dev/null || true
    fi
    if [ -r /etc/cloudflared/token ]; then
        if cp -p /etc/cloudflared/token "$_stage/cloudflared_token" 2>/dev/null; then
            chmod 600 "$_stage/cloudflared_token" 2>/dev/null || true
            printf 'cloudflared_token=/etc/cloudflared/token\n' >> "$_vpn_file" 2>/dev/null || true
        fi
    fi
    if [ ! -s "$_vpn_file" ]; then
        rm -f "$_vpn_file" 2>/dev/null || true
    fi
    _tar_tmp="$( (umask 077; mktemp /root/.dss-secrets.XXXXXX.tar.gz) 2>/dev/null || true )"
    if [ -z "$_tar_tmp" ]; then
        rm -rf "$_stage"
        SECRETS_STAGE=""
        warn secrets_archive_failed
        return 1
    fi
    SECRETS_TAR_TMP="$_tar_tmp"
    if tar -czf "$_tar_tmp" -C "$_stage" . 2>/dev/null; then
        chmod 600 "$_tar_tmp" 2>/dev/null || true
        if mv -f "$_tar_tmp" "$SECRETS_ARCHIVE" 2>/dev/null; then
            chmod 600 "$SECRETS_ARCHIVE" 2>/dev/null || true
            chown root:root "$SECRETS_ARCHIVE" 2>/dev/null || true
            SECRETS_ARCHIVE_READY=1
        fi
    fi
    rm -f "$_tar_tmp" 2>/dev/null || true
    SECRETS_TAR_TMP=""
    rm -rf "$_stage" 2>/dev/null || true
    SECRETS_STAGE=""
    if [ "$SECRETS_ARCHIVE_READY" = 1 ]; then
        return 0
    fi
    warn secrets_archive_failed
    return 1
}

serve_secrets_archive() {
    local _ttl _dir _archive_path _p _port _token _c_ip _c_port _s_ip _s_port _i _pid _ready _url_host
    [ "$SECRETS_ARCHIVE_READY" = 1 ] || return 0
    if ! command -v python3 >/dev/null 2>&1; then
        pkg_install python3 >/dev/null 2>&1 || true
    fi
    if ! command -v openssl >/dev/null 2>&1; then
        pkg_install openssl >/dev/null 2>&1 || true
    fi
    if ! command -v python3 >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
        warn secrets_link_failed "$SECRETS_ARCHIVE"
        return 1
    fi
    _ttl="${DSS_SECRETS_TTL:-300}"
    case "$_ttl" in ''|*[!0-9]*) _ttl=300 ;; esac
    _dir="$( (umask 077; mktemp -d /root/.dss-export.XXXXXX) 2>/dev/null || true )"
    if [ -z "$_dir" ]; then
        warn secrets_link_failed "$SECRETS_ARCHIVE"
        return 1
    fi
    chmod 700 "$_dir" 2>/dev/null || true
    _archive_path="$_dir/$(basename "$SECRETS_ARCHIVE")"
    if ! mv -f "$SECRETS_ARCHIVE" "$_archive_path" 2>/dev/null; then
        rm -rf "$_dir"
        warn secrets_link_failed "$SECRETS_ARCHIVE"
        return 1
    fi
    SECRETS_ARCHIVE="$_archive_path"
    chmod 600 "$_archive_path" 2>/dev/null || true
    if ! (umask 077; openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout "$_dir/server.key" -out "$_dir/server.crt" -days 1 \
            -subj "/CN=dss-secrets" >/dev/null 2>&1); then
        warn secrets_link_failed "$_archive_path"
        return 1
    fi
    chmod 600 "$_dir/server.key" "$_dir/server.crt" 2>/dev/null || true
    _token="$(od -An -tx1 -N16 /dev/urandom 2>/dev/null | tr -d ' \n' || true)"
    if [ -z "$_token" ]; then
        _token="$(date +%s 2>/dev/null || true)$RANDOM$RANDOM"
    fi
    _port=""
    _i=0
    while [ "$_i" -lt 50 ] && [ -z "$_port" ]; do
        _p=""
        if command -v shuf >/dev/null 2>&1; then
            _p="$(shuf -i 30000-60000 -n 1 2>/dev/null || true)"
        fi
        if [ -z "$_p" ]; then
            _p=$((30000 + RANDOM % 30001))
        fi
        if [ "$_p" != "$NEW_SSH_PORT" ] && ! port_listening "$_p"; then
            _port="$_p"
        fi
        _i=$((_i + 1))
    done
    if [ -z "$_port" ]; then
        warn secrets_link_failed "$_archive_path"
        return 1
    fi
    cat > "$_dir/server.py" <<'PYEOF'
#!/usr/bin/env python3
import http.server
import os
import ssl
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        token = self.server.token
        fpath = self.server.fpath
        name = os.path.basename(fpath)
        if self.path not in ('/' + token, '/' + token + '/' + name):
            self.send_error(404)
            return
        try:
            with open(fpath, 'rb') as f:
                data = f.read()
        except OSError:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'application/gzip')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Content-Disposition', 'attachment; filename="' + name + '"')
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass


def main():
    port = int(sys.argv[1])
    token = sys.argv[2]
    fpath = sys.argv[3]
    cert = sys.argv[4]
    key = sys.argv[5]
    srv = http.server.ThreadingHTTPServer(('0.0.0.0', port), Handler)
    srv.token = token
    srv.fpath = fpath
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if __name__ == '__main__':
    main()
PYEOF
    cat > "$_dir/cleanup.sh" <<'CLEANEOF'
#!/bin/bash
_dir="$1"
_port="$2"
_token="$3"
_archive="$4"
_ttl="$5"
python3 "$_dir/server.py" "$_port" "$_token" "$_archive" "$_dir/server.crt" "$_dir/server.key" >/dev/null 2>&1 &
_srv=$!
printf '%s\n' "$_srv" > "$_dir/server.pid"
sleep "$_ttl"
kill "$_srv" 2>/dev/null || true
rm -rf "$_dir"
if command -v ufw >/dev/null 2>&1; then
    ufw --force delete allow "${_port}/tcp" >/dev/null 2>&1 || true
fi
if command -v firewall-cmd >/dev/null 2>&1; then
    firewall-cmd --remove-port="${_port}/tcp" >/dev/null 2>&1 || true
fi
CLEANEOF
    chmod 700 "$_dir/server.py" "$_dir/cleanup.sh" 2>/dev/null || true
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "$_port/tcp" comment "DSS secrets temp" >/dev/null 2>&1 || true
    fi
    if systemctl is-active --quiet firewalld 2>/dev/null; then
        firewall-cmd --add-port="$_port/tcp" >/dev/null 2>&1 || true
    fi
    if command -v setsid >/dev/null 2>&1; then
        setsid bash "$_dir/cleanup.sh" "$_dir" "$_port" "$_token" "$_archive_path" "$_ttl" </dev/null >/dev/null 2>&1 &
    else
        nohup bash "$_dir/cleanup.sh" "$_dir" "$_port" "$_token" "$_archive_path" "$_ttl" </dev/null >/dev/null 2>&1 &
    fi
    disown 2>/dev/null || true
    _ready=0
    _i=0
    while [ "$_i" -lt 25 ]; do
        if [ -s "$_dir/server.pid" ]; then
            _pid="$(cat "$_dir/server.pid" 2>/dev/null || true)"
            if [ -n "$_pid" ] && kill -0 "$_pid" 2>/dev/null; then
                _ready=1
                break
            fi
        fi
        sleep 0.2
        _i=$((_i + 1))
    done
    _c_ip=""
    _c_port=""
    _s_ip=""
    _s_port=""
    if [ -n "${SSH_CONNECTION:-}" ]; then
        read -r _c_ip _c_port _s_ip _s_port <<< "$SSH_CONNECTION" || true
    fi
    if [ -z "$_s_ip" ]; then
        _s_ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
    fi
    [ -n "$_s_ip" ] || _s_ip="<SERVER_IP>"
    _url_host="$_s_ip"
    case "$_url_host" in *:*) _url_host="[$_url_host]" ;; esac
    if [ "$_ready" != 1 ]; then
        warn secrets_link_failed "$_archive_path"
        return 1
    fi
    sleep 0.3
    ok secrets_archive_created "$_archive_path"
    msg secrets_link_ready
    printf '    https://%s:%s/%s/%s\n' "$_url_host" "$_port" "$_token" "$(basename "$_archive_path")"
    note secrets_link_selfsigned
    note secrets_link_expires
    return 0
}

auto_verify_access() {
    local _all_ok=1 _has_pty=0 _ssh_ok=0 _ssh_rc=0 _ssh_out="" _totp="" _can_ssh=1 _rc=0
    local _ust _rst _setsid_prefix=()
    AUTO_CHECK_OK=0
    echo ""
    printf '\n%s━━━ %s ━━━%s\n' "$C_BOLD$C_CYAN" "$(t auto_verify_title)" "$C_RESET"

    _ust="$(passwd -S "$NEW_USER_NAME" 2>/dev/null | awk '{print $2}' || true)"
    _rst="$(passwd -S root 2>/dev/null | awk '{print $2}' || true)"
    if [ "$_ust" != "P" ] && [ "$_ust" != "PS" ]; then
        warn auto_shadow_bad "$NEW_USER_NAME" "${_ust:-?}"
        _all_ok=0
    fi
    if [ "$_rst" != "P" ] && [ "$_rst" != "PS" ]; then
        warn auto_shadow_bad "root" "${_rst:-?}"
        _all_ok=0
    fi

    if [ -n "$USER_PASSWORD" ]; then
        _rc=0
        shadow_verify_password "$NEW_USER_NAME" "$USER_PASSWORD" || _rc=$?
        if [ "$_rc" = 0 ]; then
            ok auto_pass_hash_ok "$NEW_USER_NAME"
        elif [ "$_rc" = 1 ]; then
            warn auto_pass_hash_fail "$NEW_USER_NAME"
        fi
    fi
    if [ -n "$ROOT_PASSWORD" ]; then
        _rc=0
        shadow_verify_password root "$ROOT_PASSWORD" || _rc=$?
        if [ "$_rc" = 0 ]; then
            ok auto_pass_hash_ok "root"
        elif [ "$_rc" = 1 ]; then
            warn auto_pass_hash_fail "root"
        fi
    fi

    if command -v script >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
        _has_pty=1
    fi
    if [ "$_has_pty" = 1 ]; then
        if [ -n "$USER_PASSWORD" ]; then
            if pty_check_sudo "$NEW_USER_NAME" "$USER_PASSWORD"; then
                ok auto_sudo_ok "$NEW_USER_NAME"
            else
                warn auto_sudo_fail "$NEW_USER_NAME"
                _all_ok=0
            fi
        else
            _all_ok=0
        fi
        if [ -n "$ROOT_PASSWORD" ]; then
            if pty_check_root "$NEW_USER_NAME" "$ROOT_PASSWORD"; then
                ok auto_root_ok
            else
                warn auto_root_fail
                _all_ok=0
            fi
        else
            _all_ok=0
        fi
    else
        warn auto_pty_skip "$(t auto_pty_reason)"
        _all_ok=0
    fi

    if ! command -v ssh >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
        warn auto_ssh_skip "$(t auto_ssh_reason_tools)"
        _can_ssh=0
        _all_ok=0
    fi
    if [ "$_can_ssh" = 1 ] && [ "$ENABLE_2FA" = "y" ]; then
        if [ "$TFA_OK" != 1 ]; then
            warn auto_ssh_skip "$(t auto_ssh_reason_2fa)"
            _can_ssh=0
            _all_ok=0
        else
            # +1 шаг: код подтверждения уже мог быть использован (DISALLOW_REUSE),
            # окно google-authenticator -w 3 принимает текущий код ±1 шаг
            _totp="$(totp_from_ga_file "${USER_HOME}/.google_authenticator" 1 2>/dev/null || true)"
            if [ -z "$_totp" ]; then
                warn auto_ssh_skip "$(t auto_ssh_reason_2fa)"
                _can_ssh=0
                _all_ok=0
            fi
        fi
    fi
    if [ "$_can_ssh" = 1 ]; then
        AUTO_TEST_DIR="$( (umask 077; mktemp -d /tmp/dss-test.XXXXXX) 2>/dev/null || true )"
        if [ -n "$AUTO_TEST_DIR" ]; then
            ssh-keygen -q -t ed25519 -N '' -f "$AUTO_TEST_DIR/id_test" >/dev/null 2>&1 || true
            if [ -f "$AUTO_TEST_DIR/id_test" ] && [ -f "$AUTO_TEST_DIR/id_test.pub" ]; then
                AUTO_TEST_AK_FILE="${USER_HOME}/.ssh/authorized_keys"
                AUTO_TEST_AK_BACKUP="$AUTO_TEST_DIR/authorized_keys.bak"
                if cp -a "$AUTO_TEST_AK_FILE" "$AUTO_TEST_AK_BACKUP" 2>/dev/null; then
                    AUTO_TEST_ACTIVE=1
                    if cat "$AUTO_TEST_DIR/id_test.pub" >> "$AUTO_TEST_AK_FILE" 2>/dev/null; then
                        chown "${NEW_USER_NAME}:${USER_GROUP}" "$AUTO_TEST_AK_FILE" 2>/dev/null || true
                        chmod 600 "$AUTO_TEST_AK_FILE" 2>/dev/null || true
                        local _remote_cmd="echo DSS_AUTO_OK"
                        if [ -n "$USER_PASSWORD" ]; then
                            _remote_cmd="echo DSS_AUTO_OK; sudo -S -k -v >/dev/null 2>&1 && echo DSS_SUDO_OK"
                        fi
                        local _ssh_opts=(-i "$AUTO_TEST_DIR/id_test" -p "$NEW_SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -o PubkeyAuthentication=yes)
                        if command -v setsid >/dev/null 2>&1; then
                            if setsid --help 2>&1 | grep -q -- ' -w'; then
                                _setsid_prefix=(setsid -w)
                            else
                                _setsid_prefix=(setsid)
                            fi
                        fi
                        if [ "$ENABLE_2FA" = "y" ]; then
                            cat > "$AUTO_TEST_DIR/askpass.sh" << EOF
#!/bin/sh
printf '%s\\n' '$_totp'
EOF
                            chmod 700 "$AUTO_TEST_DIR/askpass.sh" 2>/dev/null || true
                            _ssh_rc=0
                            _ssh_out="$(printf '%s\n' "$USER_PASSWORD" | env SSH_ASKPASS="$AUTO_TEST_DIR/askpass.sh" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 "${_setsid_prefix[@]}" ssh "${_ssh_opts[@]}" -o PreferredAuthentications=publickey,keyboard-interactive -o KbdInteractiveAuthentication=yes "$NEW_USER_NAME@127.0.0.1" "$_remote_cmd" 2>&1)" || _ssh_rc=$?
                        else
                            _ssh_rc=0
                            _ssh_out="$(printf '%s\n' "$USER_PASSWORD" | "${_setsid_prefix[@]}" ssh "${_ssh_opts[@]}" -o BatchMode=yes -o PreferredAuthentications=publickey "$NEW_USER_NAME@127.0.0.1" "$_remote_cmd" 2>&1)" || _ssh_rc=$?
                        fi
                        _log_line "auto-verify ssh test (rc=$_ssh_rc): $_ssh_out"
                        if printf '%s' "$_ssh_out" | grep -q "DSS_AUTO_OK"; then
                            _ssh_ok=1
                            ok auto_ssh_ok "$NEW_SSH_PORT" "$NEW_USER_NAME"
                            if [ -n "$USER_PASSWORD" ] && ! printf '%s' "$_ssh_out" | grep -q "DSS_SUDO_OK"; then
                                warn auto_sudo_fail "$NEW_USER_NAME"
                                _all_ok=0
                            fi
                        else
                            warn auto_ssh_fail
                            _all_ok=0
                        fi
                    else
                        warn auto_test_key_add_fail
                        _all_ok=0
                    fi
                    cleanup_auto_test
                else
                    warn auto_test_key_add_fail
                    _all_ok=0
                fi
            else
                warn auto_ssh_fail
                _all_ok=0
                cleanup_auto_test
            fi
            cleanup_auto_test
        else
            warn auto_ssh_fail
            _all_ok=0
        fi
    fi

    if [ "$_all_ok" = 1 ] && [ "$_ssh_ok" = 1 ]; then
        AUTO_CHECK_OK=1
        ok auto_all_ok
    else
        warn auto_partial
    fi
    return 0
}

# SSH_CONNECTION текущей сессии (работает и через sudo: ищем в окружении родителей)
find_ssh_connection() {
    local pid="$$" ppid="" v="" i
    if [ -n "${SSH_CONNECTION:-}" ]; then
        printf '%s' "$SSH_CONNECTION"
        return 0
    fi
    for i in $(seq 1 20); do
        ppid="$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ' || true)"
        if [ -z "$ppid" ] || [ "$ppid" = "0" ] || [ "$ppid" = "1" ]; then
            break
        fi
        pid="$ppid"
        if [ -r "/proc/$pid/environ" ]; then
            v="$(tr '\0' '\n' 2>/dev/null < "/proc/$pid/environ" | sed -n 's/^SSH_CONNECTION=//p' | head -n 1 || true)"
            if [ -n "$v" ]; then
                printf '%s' "$v"
                return 0
            fi
        fi
    done
    return 0
}

# Оставляет только алгоритмы, которые поддерживает установленный OpenSSH
filter_algos() {
    local type="$1" list="$2" fallback="$3" sup="" out="" a
    if command -v ssh >/dev/null 2>&1; then
        sup="$(ssh -Q "$type" 2>/dev/null || true)"
    fi
    if [ -z "$sup" ]; then
        printf '%s' "$fallback"
        return 0
    fi
    for a in ${list//,/ }; do
        if printf '%s\n' "$sup" | grep -qxF "$a"; then
            out="${out:+$out,}$a"
        fi
    done
    if [ -z "$out" ]; then
        out="$fallback"
    fi
    printf '%s' "$out"
}

# Комментирует ключи из SSHD_KEYS (включая Match-блоки: значения из Match
# перекрывают глобальные, поэтому их тоже нужно отключить) и убирает старый блок DSS
disable_keys_in_file() {
    local f="$1" tmp
    tmp="$(mktemp)"
    awk -v re="^[ \t]*(${KEYS_RE})[ \t=]" '
        /^# >>> DSS BEGIN/ { skip = 1; next }
        /^# <<< DSS END/   { skip = 0; next }
        skip { next }
        { if (tolower($0) ~ re) print "# DSS-disabled: " $0; else print }
    ' "$f" > "$tmp"
    if ! cmp -s "$f" "$tmp"; then
        backup_file "$f"
        cat "$tmp" > "$f"
        note conflicting_disabled "$f"
    fi
    rm -f "$tmp"
}

# =============================================================================
# Проверки окружения (минимальные — до обновления)
# =============================================================================
if [ "$(id -u)" -ne 0 ]; then
    err err_root
    exit 1
fi

acquire_lock

if [ "$OPT_ROLLBACK" = 1 ]; then
    log_init
    run_manual_rollback
    exit 0
fi

if ! command -v useradd &>/dev/null || ! command -v groupadd &>/dev/null; then
    err err_usergroup
    exit 1
fi

if ! command -v systemctl &>/dev/null; then
    err err_systemd
    exit 1
fi

if [ "$DRY_RUN" = 1 ]; then
    banner
    run_dry_run
    exit 0
fi

log_init
banner
preflight_checks

# =============================================================================
# Шаг 1: полное обновление системы (apt update && apt upgrade -y)
# =============================================================================
step 1 step1
if [ -n "${SKIP_UPGRADE:-}" ]; then
    info skip_upgrade
    UPGRADE_STATUS="skipped"
elif command -v apt-get &>/dev/null; then
    info apt_updating
    wait_apt || true
    if apt-get -o DPkg::Lock::Timeout=300 update; then
        APT_UPDATED=1
        ok apt_list_updated
    else
        warn apt_update_failed
    fi
    wait_apt || true
    # --with-new-pkgs = поведение "apt upgrade" (ставит новые зависимости)
    # confdef/confold = не спрашивать про изменённые конфиги, оставить текущие
    if apt-get -o DPkg::Lock::Timeout=300 \
        -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
        --with-new-pkgs upgrade -y; then
        ok system_updated
        UPGRADE_STATUS="done"
    else
        warn apt_upgrade_failed
        UPGRADE_STATUS="error"
    fi
    apt-get -o DPkg::Lock::Timeout=300 autoremove -y >/dev/null 2>&1 || true
elif command -v dnf &>/dev/null; then
    info dnf_upgrading
    if dnf upgrade -y; then
        ok system_updated
        UPGRADE_STATUS="done"
    else
        warn dnf_failed
        UPGRADE_STATUS="error"
    fi
elif command -v yum &>/dev/null; then
    info yum_updating
    if yum update -y; then
        ok system_updated
        UPGRADE_STATUS="done"
    else
        warn yum_failed
        UPGRADE_STATUS="error"
    fi
else
    warn no_pkg_for_upgrade
    UPGRADE_STATUS="no_pkg"
fi
if [ -f /var/run/reboot-required ]; then
    NEED_REBOOT=1
    warn reboot_needed
elif command -v needs-restarting &>/dev/null && ! needs-restarting -r >/dev/null 2>&1; then
    NEED_REBOOT=1
    warn reboot_needed
fi

# =============================================================================
# Проверки окружения (после обновления)
# =============================================================================
if ! command -v chpasswd &>/dev/null; then
    err err_no_chpasswd
    exit 1
fi

SSHD_BIN="$(command -v sshd 2>/dev/null || true)"
if [ -z "$SSHD_BIN" ]; then
    for _p in /usr/sbin/sshd /sbin/sshd; do
        if [ -x "$_p" ]; then SSHD_BIN="$_p"; break; fi
    done
fi
if [ -z "$SSHD_BIN" ]; then
    err err_no_sshd
    exit 1
fi

if systemctl cat ssh.service >/dev/null 2>&1; then
    SSH_SERVICE="ssh.service"
elif systemctl cat sshd.service >/dev/null 2>&1; then
    SSH_SERVICE="sshd.service"
else
    err err_no_ssh_service
    exit 1
fi

for _s in ssh.socket sshd.socket; do
    if systemctl is-active --quiet "$_s" 2>/dev/null || [ "$(systemctl is-enabled "$_s" 2>/dev/null || true)" = "enabled" ]; then
        SOCKET_UNIT="$_s"
        break
    fi
done

echo ""
_socket_suffix=""
[ -n "$SOCKET_UNIT" ] && _socket_suffix="$(t via_socket "$SOCKET_UNIT")"
ok ssh_service_info "$SSH_SERVICE$_socket_suffix"
echo ""

# =============================================================================
# Параметры
# =============================================================================
heading params_heading
echo ""
load_state

if [ -n "$OPT_USER" ]; then
    NEW_USER_NAME="$OPT_USER"
else
    prompt prompt_user
    ask INPUT_USER
    NEW_USER_NAME="${INPUT_USER:-userssh}"
fi
NEW_USER_NAME="${NEW_USER_NAME// /}"
if [ -z "$NEW_USER_NAME" ]; then NEW_USER_NAME="userssh"; fi
if [ "$NEW_USER_NAME" = "root" ]; then
    err err_root_login
    exit 1
fi
if ! [[ "$NEW_USER_NAME" =~ ^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$ ]]; then
    err err_invalid_login "$NEW_USER_NAME"
    note err_invalid_login_hint
    exit 1
fi

if [ -n "$OPT_2FA" ]; then
    ENABLE_2FA="$OPT_2FA"
else
    prompt prompt_2fa
    ask INPUT_2FA
    case "${INPUT_2FA,,}" in
        n|no|н|нет|not|否|不) ENABLE_2FA="n" ;;
        *)    ENABLE_2FA="y" ;;
    esac
fi

_vpn_cli_set=0
for _v in "$OPT_NETBIRD" "$OPT_CLOUDFLARE" "$OPT_TAILSCALE" "$OPT_ZEROTIER"; do
    [ -n "$_v" ] && _vpn_cli_set=1
done
if [ "$_vpn_cli_set" = 0 ] && [ "$ASSUME_YES" != 1 ]; then
    _v_net="n"
    _v_cf="n"
    _v_ts="n"
    _v_zt="n"
    while :; do
        echo ""
        printf '%s%s%s\n' "$C_BOLD" "$(t vpn_menu_title)" "$C_RESET"
        printf '  %s[1]%s %s\n' "$C_CYAN" "$C_RESET" "$(t vpn_menu_netbird)"
        printf '  %s[2]%s %s\n' "$C_CYAN" "$C_RESET" "$(t vpn_menu_cloudflare)"
        printf '  %s[3]%s %s\n' "$C_CYAN" "$C_RESET" "$(t vpn_menu_tailscale)"
        printf '  %s[4]%s %s\n' "$C_CYAN" "$C_RESET" "$(t vpn_menu_zerotier)"
        prompt prompt_vpn_select
        ask INPUT_VPN
        INPUT_VPN="${INPUT_VPN//,/ }"
        read -ra _vpn_sel <<< "$INPUT_VPN"
        if [ "${#_vpn_sel[@]}" -eq 0 ]; then
            break
        fi
        _v_net="n"
        _v_cf="n"
        _v_ts="n"
        _v_zt="n"
        _bad=""
        for _tok in "${_vpn_sel[@]}"; do
            case "${_tok,,}" in
                1|netbird) _v_net="y" ;;
                2|cloudflare|cloudflared) _v_cf="y" ;;
                3|tailscale|headscale) _v_ts="y" ;;
                4|zerotier) _v_zt="y" ;;
                *) _bad="$_tok" ;;
            esac
        done
        if [ -z "$_bad" ]; then
            break
        fi
        warn vpn_select_invalid "$_bad"
    done
    ENABLE_NETBIRD="$_v_net"
    ENABLE_CLOUDFLARE="$_v_cf"
    ENABLE_TAILSCALE="$_v_ts"
    ENABLE_ZEROTIER="$_v_zt"
else
    ENABLE_NETBIRD="${OPT_NETBIRD:-n}"
    ENABLE_CLOUDFLARE="${OPT_CLOUDFLARE:-n}"
    ENABLE_TAILSCALE="${OPT_TAILSCALE:-n}"
    ENABLE_ZEROTIER="${OPT_ZEROTIER:-n}"
fi

NETBIRD_SETUP_KEY=""
if [ "$ENABLE_NETBIRD" = "y" ]; then
    if [ -n "$OPT_NETBIRD_KEY" ]; then
        NETBIRD_SETUP_KEY="${OPT_NETBIRD_KEY// /}"
    elif [ -n "$OPT_NETBIRD_KEY_FILE" ]; then
        if [ -r "$OPT_NETBIRD_KEY_FILE" ]; then
            NETBIRD_SETUP_KEY="$(tr -d '\r\n' < "$OPT_NETBIRD_KEY_FILE" | tr -d ' ')"
            ok netbird_key_loaded_file "$OPT_NETBIRD_KEY_FILE"
        else
            err netbird_key_file_missing "$OPT_NETBIRD_KEY_FILE"
            exit 1
        fi
    elif [ "$ASSUME_YES" != 1 ]; then
        prompt prompt_netbird_key
        ask_secret NETBIRD_SETUP_KEY
        NETBIRD_SETUP_KEY="${NETBIRD_SETUP_KEY// /}"
    fi
fi

if [ "$ENABLE_CLOUDFLARE" = "y" ]; then
    if [ -n "$OPT_CLOUDFLARE_TOKEN_FILE" ]; then
        if [ -r "$OPT_CLOUDFLARE_TOKEN_FILE" ]; then
            CLOUDFLARE_TUNNEL_TOKEN="$(tr -d '\r\n ' < "$OPT_CLOUDFLARE_TOKEN_FILE" 2>/dev/null || true)"
            ok cf_token_loaded_file "$OPT_CLOUDFLARE_TOKEN_FILE"
        else
            err cf_token_file_missing "$OPT_CLOUDFLARE_TOKEN_FILE"
            exit 1
        fi
    elif [ -z "$CLOUDFLARE_TUNNEL_TOKEN" ] && [ "$ASSUME_YES" != 1 ]; then
        prompt prompt_cloudflare_token
        ask_secret CLOUDFLARE_TUNNEL_TOKEN
        CLOUDFLARE_TUNNEL_TOKEN="${CLOUDFLARE_TUNNEL_TOKEN// /}"
    fi
    if [ -n "$CLOUDFLARE_TUNNEL_TOKEN" ] && ! cloudflare_token_valid "$CLOUDFLARE_TUNNEL_TOKEN"; then
        err cf_token_invalid
        exit 1
    fi
fi

if [ "$ENABLE_TAILSCALE" = "y" ]; then
    if [ -n "$OPT_TAILSCALE_AUTH_KEY_FILE" ]; then
        if [ -r "$OPT_TAILSCALE_AUTH_KEY_FILE" ]; then
            TAILSCALE_AUTH_KEY="$(tr -d '\r\n ' < "$OPT_TAILSCALE_AUTH_KEY_FILE" 2>/dev/null || true)"
            ok ts_authkey_loaded_file "$OPT_TAILSCALE_AUTH_KEY_FILE"
        else
            err ts_authkey_file_missing "$OPT_TAILSCALE_AUTH_KEY_FILE"
            exit 1
        fi
    elif [ -z "$TAILSCALE_AUTH_KEY" ] && [ "$ASSUME_YES" != 1 ]; then
        prompt prompt_tailscale_authkey
        ask_secret TAILSCALE_AUTH_KEY
        TAILSCALE_AUTH_KEY="${TAILSCALE_AUTH_KEY// /}"
    fi
    if [ -n "$TAILSCALE_AUTH_KEY" ] && ! tailscale_authkey_valid "$TAILSCALE_AUTH_KEY"; then
        err ts_authkey_invalid
        exit 1
    fi
    TAILSCALE_LOGIN_SERVER="${OPT_TAILSCALE_LOGIN:-}"
    if [ -z "$TAILSCALE_LOGIN_SERVER" ] && [ "$ASSUME_YES" != 1 ]; then
        prompt prompt_tailscale_login
        ask TAILSCALE_LOGIN_SERVER
        TAILSCALE_LOGIN_SERVER="${TAILSCALE_LOGIN_SERVER// /}"
    fi
    if [ -n "$TAILSCALE_LOGIN_SERVER" ] && ! tailscale_login_valid "$TAILSCALE_LOGIN_SERVER"; then
        err ts_login_invalid "$TAILSCALE_LOGIN_SERVER"
        exit 1
    fi
fi

if [ "$ENABLE_ZEROTIER" = "y" ]; then
    if [ -n "$OPT_ZEROTIER_NETWORK_FILE" ]; then
        if [ -r "$OPT_ZEROTIER_NETWORK_FILE" ]; then
            ZEROTIER_NETWORK_ID="$(tr -d '\r\n ' < "$OPT_ZEROTIER_NETWORK_FILE" 2>/dev/null || true)"
            ok zt_network_loaded_file "$OPT_ZEROTIER_NETWORK_FILE"
        else
            err zt_network_file_missing "$OPT_ZEROTIER_NETWORK_FILE"
            exit 1
        fi
    elif [ -n "$OPT_ZEROTIER_NETWORK" ]; then
        ZEROTIER_NETWORK_ID="$OPT_ZEROTIER_NETWORK"
    elif [ -z "$ZEROTIER_NETWORK_ID" ] && [ "$ASSUME_YES" != 1 ]; then
        prompt prompt_zerotier_network
        ask_secret ZEROTIER_NETWORK_ID
        ZEROTIER_NETWORK_ID="${ZEROTIER_NETWORK_ID// /}"
    fi
    if [ -n "$ZEROTIER_NETWORK_ID" ] && ! zerotier_network_valid "$ZEROTIER_NETWORK_ID"; then
        err zt_network_invalid
        exit 1
    fi
fi

if [ -n "$OPT_AUTO_UPDATES" ]; then
    if [ "$OPT_AUTO_UPDATES" = "y" ]; then UPDATES_ENABLED=1; else UPDATES_ENABLED=0; fi
else
    prompt prompt_auto_updates
    ask INPUT_AUTO_UPDATES
    case "${INPUT_AUTO_UPDATES,,}" in
        y|yes|д|да|是|好) UPDATES_ENABLED=1 ;;
        *) UPDATES_ENABLED=0 ;;
    esac
fi
if [ -n "$OPT_SYSCTL" ]; then
    if [ "$OPT_SYSCTL" = "y" ]; then SYSCTL_ENABLED=1; else SYSCTL_ENABLED=0; fi
else
    prompt prompt_sysctl
    ask INPUT_SYSCTL
    case "${INPUT_SYSCTL,,}" in
        y|yes|д|да|是|好) SYSCTL_ENABLED=1 ;;
        *) SYSCTL_ENABLED=0 ;;
    esac
fi

if [ "$ENABLE_NETBIRD" = "y" ] || [ "$ENABLE_TAILSCALE" = "y" ] || [ "$ENABLE_ZEROTIER" = "y" ] || [ "$ENABLE_CLOUDFLARE" = "y" ]; then
    warn vpn_dns_warn
fi

# --keep-port: взять сохранённый порт из /etc/dss.conf
if [ -z "$NEW_SSH_PORT" ] && [ "$OPT_KEEP_PORT" = 1 ] && [ -n "$SAVED_PORT" ]; then
    if [[ "$SAVED_PORT" =~ ^[0-9]+$ ]] && [ "$SAVED_PORT" -ge 1024 ] && [ "$SAVED_PORT" -le 65535 ]; then
        if ! port_listening "$SAVED_PORT" || port_owned_by_sshd "$SAVED_PORT"; then
            NEW_SSH_PORT="$SAVED_PORT"
                        ok port_from_state "$NEW_SSH_PORT"
        else
            warn port_state_busy "$SAVED_PORT"
        fi
    fi
fi

if [ -n "$NEW_SSH_PORT" ]; then
    if ! [[ "$NEW_SSH_PORT" =~ ^[0-9]+$ ]] || [ "$NEW_SSH_PORT" -lt 1024 ] || [ "$NEW_SSH_PORT" -gt 65535 ]; then
        err err_port_range
        exit 1
    fi
    if port_listening "$NEW_SSH_PORT" && ! port_owned_by_sshd "$NEW_SSH_PORT"; then
        err err_port_busy "$NEW_SSH_PORT"
        exit 1
    fi
else
    for _i in $(seq 1 30); do
        if command -v shuf &>/dev/null; then
            _cand="$(shuf -i 20000-65000 -n 1)"
        else
            _cand=$((20000 + RANDOM % 45001))
        fi
        if ! port_listening "$_cand"; then
            NEW_SSH_PORT="$_cand"
            break
        fi
    done
    if [ -z "$NEW_SSH_PORT" ]; then
        err err_no_free_port
        exit 1
    fi
fi

_vpn_list=""
if [ "$ENABLE_NETBIRD" = "y" ]; then
    _vpn_list="${_vpn_list:+$_vpn_list, }$(t vpn_menu_netbird)"
fi
if [ "$ENABLE_CLOUDFLARE" = "y" ]; then
    _vpn_list="${_vpn_list:+$_vpn_list, }$(t vpn_menu_cloudflare)"
fi
if [ "$ENABLE_TAILSCALE" = "y" ]; then
    _vpn_list="${_vpn_list:+$_vpn_list, }$(t vpn_menu_tailscale)"
fi
if [ "$ENABLE_ZEROTIER" = "y" ]; then
    _vpn_list="${_vpn_list:+$_vpn_list, }$(t vpn_menu_zerotier)"
fi
if [ -z "$_vpn_list" ]; then
    _vpn_list="—"
fi
ok summary_selected "$NEW_USER_NAME" "$NEW_SSH_PORT" "$ENABLE_2FA" "$_vpn_list"
if [ "$ENABLE_NETBIRD" = "y" ]; then
    ok netbird_ports_open "$NETBIRD_PORTS_LIST"
    if [ "${NETBIRD_OPEN_WEB:-0}" != "1" ]; then
        note netbird_ports_note
    fi
fi
if [ "$OPT_KEEP_PASSWORDS" = 1 ]; then
    ok passwords_kept
else
    ok root_password_will_change
fi

# =============================================================================
# Шаг 2: пакеты и данные о текущей сессии (до любых изменений)
# =============================================================================
step 2 step2
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
ok backups_dir "$BACKUP_DIR"

if ! command -v sudo &>/dev/null; then
    info installing_sudo
    pkg_install sudo || true
fi
if ! command -v sudo &>/dev/null; then
    err sudo_install_failed
    exit 1
fi
ok sudo_present

if [ "$ENABLE_2FA" = "y" ] && ! command -v google-authenticator &>/dev/null; then
    info installing_ga
    if command -v apt-get &>/dev/null; then
        pkg_install libpam-google-authenticator || true
    else
        ensure_epel
        pkg_install google-authenticator || true
    fi
    if ! command -v google-authenticator &>/dev/null; then
        err ga_install_failed
        exit 1
    fi
fi
if [ "$ENABLE_2FA" = "y" ]; then
    if ! find /usr/lib /usr/lib64 /lib /lib64 -maxdepth 4 -name pam_google_authenticator.so -print -quit 2>/dev/null | grep -q .; then
        err ga_module_missing
        exit 1
    fi
    ok ga_present
    if ! ensure_ntp_sync; then
        exit 1
    fi
fi

# Хост-ключи (создаст недостающие)
ssh-keygen -A >/dev/null 2>&1 || true
mkdir -p /run/sshd
chmod 0755 /run/sshd

# Текущая SSH-сессия: IP клиента и порт сервера
SSH_CONN="$(find_ssh_connection)"
CLIENT_IP=""
_srv_port=""
if [ -n "$SSH_CONN" ]; then
    CLIENT_IP="$(printf '%s' "$SSH_CONN" | awk '{print $1}')"
    _srv_port="$(printf '%s' "$SSH_CONN" | awk '{print $4}')"
fi

OLD_SSH_PORTS="$("$SSHD_BIN" -T 2>/dev/null | awk 'tolower($1)=="port"{print $2}' | sort -u | tr '\n' ' ' || true)"
if [ -n "$_srv_port" ]; then
    case " $OLD_SSH_PORTS " in
        *" $_srv_port "*) ;;
        *) OLD_SSH_PORTS="$OLD_SSH_PORTS $_srv_port" ;;
    esac
fi
read -ra _ports_arr <<< "$OLD_SSH_PORTS"
OLD_SSH_PORTS="${_ports_arr[*]}"
if [ -z "$OLD_SSH_PORTS" ]; then OLD_SSH_PORTS="22"; fi
_ip_suffix=""
[ -n "$CLIENT_IP" ] && _ip_suffix="$(t client_ip_suffix "$CLIENT_IP")"
ok old_ssh_ports "$OLD_SSH_PORTS$_ip_suffix"

# =============================================================================
# Шаг 3: группы
# =============================================================================
step 3 step3
getent group sshusers >/dev/null 2>&1 || groupadd sshusers
getent group sudousers >/dev/null 2>&1 || groupadd sudousers
ok groups_ready

# =============================================================================
# Шаг 4: пользователь + пароль root
# =============================================================================
step 4 step4

# DEBUG=1 включает set -x — на время работы с паролями трассировку выключаем,
# чтобы пароли не попадали в лог терминала
_xtrace_was=0
case "$-" in *x*) _xtrace_was=1; set +x ;; esac

_need_user_pw=1
if [ "$OPT_KEEP_PASSWORDS" = 1 ] && id "$NEW_USER_NAME" &>/dev/null; then
    _need_user_pw=0
fi
_need_root_pw=1
if [ "$OPT_KEEP_PASSWORDS" = 1 ]; then
    _need_root_pw=0
fi

_up=""
_rp=""
if [ "$_need_user_pw" = 1 ]; then _up="$(gen_password)"; fi
if [ "$_need_root_pw" = 1 ]; then _rp="$(gen_password)"; fi
_tries=0
while [ "$_need_user_pw" = 1 ] && [ "$_need_root_pw" = 1 ] && [ "$_rp" = "$_up" ] && [ "$_tries" -lt 5 ]; do
    _rp="$(gen_password)"
    _tries=$((_tries + 1))
done
if { [ "$_need_user_pw" = 1 ] && [ "${#_up}" -ne 16 ]; } \
    || { [ "$_need_root_pw" = 1 ] && [ "${#_rp}" -ne 16 ]; } \
    || { [ "$_need_user_pw" = 1 ] && [ "$_need_root_pw" = 1 ] && [ "$_rp" = "$_up" ]; }; then
    err err_passwords_gen
    exit 1
fi

if id "$NEW_USER_NAME" &>/dev/null; then
    info user_exists_updating "$NEW_USER_NAME"
    usermod -aG sshusers,sudousers "$NEW_USER_NAME"
    if [ "$_need_user_pw" = 1 ]; then
        echo "${NEW_USER_NAME}:${_up}" | chpasswd
        USER_PASSWORD="$_up"
        ok user_groups_updated
    else
        ok user_password_kept
    fi
else
    info creating_user "$NEW_USER_NAME"
    if [ "$OPT_KEEP_PASSWORDS" = 1 ]; then
        note user_new_needs_password "$NEW_USER_NAME"
    fi
    useradd -m -s /bin/bash -g sshusers -G sshusers,sudousers "$NEW_USER_NAME"
    echo "${NEW_USER_NAME}:${_up}" | chpasswd
    USER_PASSWORD="$_up"
    ok user_created
fi

if [ "$_need_root_pw" = 1 ]; then
    info changing_root_password
    cp -a /etc/shadow "$BACKUP_DIR/shadow.orig"
    chmod 600 "$BACKUP_DIR/shadow.orig"
    echo "root:${_rp}" | chpasswd
    ROOT_PASSWORD="$_rp"
    passwd -u root >/dev/null 2>&1 || true
    _rs="$(passwd -S root 2>/dev/null | awk '{print $2}' || true)"
    case "$_rs" in
        P|PS) ok root_password_changed ;;
        *)    warn root_password_status_warn "${_rs:-$(t unknown)}" ;;
    esac
    unset _rp
    note shadow_backed_up "$BACKUP_DIR/shadow.orig"
else
    ok root_password_kept
fi
unset _up
if [ "$_xtrace_was" = 1 ]; then set -x; fi

# =============================================================================
# Шаг 5: sudo
# =============================================================================
step 5 step5
mkdir -p /etc/sudoers.d
chmod 750 /etc/sudoers.d
if ! grep -qE '^[[:space:]]*[#@]includedir[[:space:]]+/etc/sudoers.d' /etc/sudoers 2>/dev/null; then
    cp -a /etc/sudoers "$BACKUP_DIR/sudoers.orig"
    echo '#includedir /etc/sudoers.d' >> /etc/sudoers
    info sudoers_includedir_added
fi
_sud_tmp="$(mktemp)"
echo "%sudousers   ALL=(ALL:ALL) ALL" > "$_sud_tmp"
if ! visudo -cf "$_sud_tmp" >/dev/null; then
    rm -f "$_sud_tmp"
    err visudo_rejected
    exit 1
fi
install -m 440 -o root -g root "$_sud_tmp" "$SUDOERS_FILE"
rm -f "$_sud_tmp"
if ! visudo -c >/dev/null; then
    err visudo_error "$SUDOERS_FILE"
    rm -f "$SUDOERS_FILE"
    exit 1
fi
if sudo -l -U "$NEW_USER_NAME" 2>/dev/null | grep -q "(ALL"; then
    ok sudo_works_for_user "$NEW_USER_NAME"
else
    warn sudo_check_warn "$NEW_USER_NAME"
fi

# =============================================================================
# Шаг 6: SSH-ключ
# =============================================================================
step 6 step6
KEYS_TO_ADD=()
if [ "${#PUBKEY_LIST[@]}" -gt 0 ]; then
    for _key in "${PUBKEY_LIST[@]}"; do
        _key="${_key//$'\r'/}"
        [ -n "$_key" ] && KEYS_TO_ADD+=("$_key")
    done
elif [ -n "${PUBKEY:-}" ]; then
    _key="${PUBKEY//$'\r'/}"
    [ -n "$_key" ] && KEYS_TO_ADD+=("$_key")
else
    prompt prompt_pubkey
    ask_secret PUBKEY
    _key="${PUBKEY//$'\r'/}"
    [ -n "$_key" ] && KEYS_TO_ADD+=("$_key")
fi
if [ "${#KEYS_TO_ADD[@]}" -eq 0 ]; then
    err pubkey_empty
    exit 1
fi

_validated=0
for _key in "${KEYS_TO_ADD[@]}"; do
    case "$_key" in
        *$'\n'*)
            err pubkey_multiline
            exit 1
            ;;
    esac
    if printf '%s' "$_key" | grep -q "PRIVATE KEY"; then
        err pubkey_private
        exit 1
    fi
    _ktype="${_key%% *}"
    case "$_ktype" in
        ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com)
            ;;
        ssh-rsa)
            warn pubkey_weak_rsa
            ;;
        ssh-dss)
            err pubkey_dss_rejected
            exit 1
            ;;
        *)
            err pubkey_unknown_type "$_ktype"
            note pubkey_expected_format
            exit 1
            ;;
    esac
    _kt="$(mktemp)"
    printf '%s\n' "$_key" > "$_kt"
    if ! ssh-keygen -l -f "$_kt" >/dev/null 2>&1; then
        rm -f "$_kt"
        err pubkey_invalid
        exit 1
    fi
    ok pubkey_valid "$(ssh-keygen -l -f "$_kt" 2>/dev/null)"
    rm -f "$_kt"
    _validated=$((_validated + 1))
done
if [ "$_validated" -gt 1 ]; then
    ok pubkey_multiple_ok "$_validated"
fi

USER_HOME="$(getent passwd "$NEW_USER_NAME" | cut -d: -f6)"
USER_GROUP="$(id -gn "$NEW_USER_NAME" 2>/dev/null || echo sshusers)"
mkdir -p "${USER_HOME}/.ssh"
touch "${USER_HOME}/.ssh/authorized_keys"
for _key in "${KEYS_TO_ADD[@]}"; do
    if grep -qxF "$_key" "${USER_HOME}/.ssh/authorized_keys"; then
        ok pubkey_already_present
    else
        printf '%s\n' "$_key" >> "${USER_HOME}/.ssh/authorized_keys"
        ok pubkey_written "${USER_HOME}/.ssh/authorized_keys"
    fi
done
chmod 700 "${USER_HOME}/.ssh"
chmod 600 "${USER_HOME}/.ssh/authorized_keys"
chown -R "${NEW_USER_NAME}:${USER_GROUP}" "${USER_HOME}/.ssh"

# =============================================================================
# Шаг 7: sshd_config
# =============================================================================
step 7 step7
backup_file "$SSHD_CONFIG"
SSH_CHANGED=1

# OpenSSH 8.7+ использует KbdInteractiveAuthentication, старые версии —
# ChallengeResponseAuthentication (в новых — устаревший синоним)
SSHD_KBD_KEY="KbdInteractiveAuthentication"
SSHD_KBD_LC="kbdinteractiveauthentication"
if ! "$SSHD_BIN" -T 2>/dev/null | grep -qi '^kbdinteractiveauthentication '; then
    SSHD_KBD_KEY="ChallengeResponseAuthentication"
    SSHD_KBD_LC="challengeresponseauthentication"
fi

# Дополнительные алгоритмы ключей/подписей (с проверкой поддержки sshd)
SSHD_HKA_KEY=""
if "$SSHD_BIN" -T 2>/dev/null | grep -qi '^hostkeyalgorithms '; then
    SSHD_HKA_KEY="HostKeyAlgorithms"
fi
SSHD_PKA_KEY=""
if "$SSHD_BIN" -T 2>/dev/null | grep -qi '^pubkeyacceptedalgorithms '; then
    SSHD_PKA_KEY="PubkeyAcceptedAlgorithms"
elif "$SSHD_BIN" -T 2>/dev/null | grep -qi '^pubkeyacceptedkeytypes '; then
    SSHD_PKA_KEY="PubkeyAcceptedKeyTypes"
fi
SSHD_CASIG_KEY=""
if "$SSHD_BIN" -T 2>/dev/null | grep -qi '^casignaturealgorithms '; then
    SSHD_CASIG_KEY="CASignatureAlgorithms"
fi

KEX_WANT="mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256"
KEX_FALLBACK="curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256"
CIPHERS_WANT="chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
MACS_WANT="hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256"
HOSTKEY_ALGOS_WANT="ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256"
PUBKEY_ALGOS_WANT="ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256"
CASIG_ALGOS_WANT="ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256"
KEX="$(filter_algos kex "$KEX_WANT" "$KEX_FALLBACK")"
CIPHERS="$(filter_algos cipher "$CIPHERS_WANT" "$CIPHERS_WANT")"
MACS="$(filter_algos mac "$MACS_WANT" "$MACS_WANT")"
HOSTKEY_ALGOS="$(filter_algos HostKeyAlgorithms "$HOSTKEY_ALGOS_WANT" "ssh-ed25519,rsa-sha2-512,rsa-sha2-256")"
PUBKEY_ALGOS="$(filter_algos key-sig "$PUBKEY_ALGOS_WANT" "ssh-ed25519,rsa-sha2-512,rsa-sha2-256")"
CASIG_ALGOS="$(filter_algos sig "$CASIG_ALGOS_WANT" "ssh-ed25519")"

HOSTKEY_LINES=""
for _k in /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_rsa_key; do
    if [ -f "$_k" ]; then
        HOSTKEY_LINES="${HOSTKEY_LINES}HostKey ${_k}"$'\n'
    fi
done
if [ -z "$HOSTKEY_LINES" ]; then
    err no_host_keys
    exit 1
fi

info writing_sshd_block "$SSHD_CONFIG"
_block="$(mktemp)"
{
    echo "# >>> DSS BEGIN — dss.sh $SCRIPT_VERSION ($TS). This block must stay first."
    echo "Port $NEW_SSH_PORT"
    echo "AllowGroups sshusers"
    echo "PermitRootLogin no"
    echo "PasswordAuthentication no"
    echo "PermitEmptyPasswords no"
    echo "PubkeyAuthentication yes"
    printf '%s' "$HOSTKEY_LINES"
    echo "KexAlgorithms $KEX"
    echo "Ciphers $CIPHERS"
    echo "MACs $MACS"
    if [ -n "$SSHD_HKA_KEY" ]; then echo "$SSHD_HKA_KEY $HOSTKEY_ALGOS"; fi
    if [ -n "$SSHD_PKA_KEY" ]; then echo "$SSHD_PKA_KEY $PUBKEY_ALGOS"; fi
    if [ -n "$SSHD_CASIG_KEY" ]; then echo "$SSHD_CASIG_KEY $CASIG_ALGOS"; fi
    echo "LogLevel VERBOSE"
    echo "X11Forwarding no"
    echo "AllowTcpForwarding no"
    echo "AllowAgentForwarding no"
    echo "AllowStreamLocalForwarding no"
    echo "GatewayPorts no"
    echo "PermitTunnel no"
    echo "PermitUserEnvironment no"
    echo "IgnoreRhosts yes"
    echo "HostbasedAuthentication no"
    echo "KerberosAuthentication no"
    echo "GSSAPIAuthentication no"
    echo "MaxAuthTries 3"
    echo "MaxStartups 10:30:60"
    echo "LoginGraceTime 30"
    echo "ClientAliveInterval 120"
    echo "ClientAliveCountMax 2"
    echo "UsePAM yes"
    if [ "$ENABLE_2FA" = "y" ]; then
        echo "$SSHD_KBD_KEY yes"
        echo "AuthenticationMethods publickey,keyboard-interactive:pam"
    else
        echo "$SSHD_KBD_KEY no"
        echo "AuthenticationMethods publickey"
    fi
    echo "# <<< DSS END"
} > "$_block"

_rest="$(mktemp)"
awk -v re="^[ \t]*(${KEYS_RE})[ \t=]" '
    /^# >>> DSS BEGIN/ { skip = 1; next }
    /^# <<< DSS END/   { skip = 0; next }
    skip { next }
    { if (tolower($0) ~ re) print "# DSS-disabled: " $0; else print }
' "$SSHD_CONFIG" > "$_rest"
cat "$_block" "$_rest" > "$SSHD_CONFIG"
rm -f "$_block" "$_rest"

if [ -d "$SSHD_CONFIG_D" ]; then
    for _f in "$SSHD_CONFIG_D"/*.conf; do
        if [ -f "$_f" ]; then
            disable_keys_in_file "$_f"
        fi
    done
fi

info sshd_syntax_check
if ! "$SSHD_BIN" -t -f "$SSHD_CONFIG"; then
    err sshd_syntax_error
    exit 1
fi
ok sshd_syntax_ok

info sshd_effective_check
if ! _eff="$("$SSHD_BIN" -T -f "$SSHD_CONFIG" 2>&1)"; then
    err sshd_effective_error
    echo "$_eff"
    exit 1
fi
_eff_ports="$(printf '%s\n' "$_eff" | awk 'tolower($1)=="port"{print $2}' | sort -u | tr '\n' ' ')"
read -ra _eff_arr <<< "$_eff_ports"
_eff_ports="${_eff_arr[*]}"
if [ "$_eff_ports" != "$NEW_SSH_PORT" ]; then
    err sshd_effective_port_mismatch "$_eff_ports" "$NEW_SSH_PORT"
    exit 1
fi
_checks="passwordauthentication no|permitrootlogin no|pubkeyauthentication yes|allowagentforwarding no|allowstreamlocalforwarding no|gatewayports no|permittunnel no|permituserenvironment no|ignorerhosts yes|hostbasedauthentication no|kerberosauthentication no|gssapiauthentication no|maxstartups 10:30:60|logingracetime 30"
if [ "$ENABLE_2FA" = "y" ]; then
    _checks="$_checks|$SSHD_KBD_LC yes|authenticationmethods publickey,keyboard-interactive:pam"
else
    _checks="$_checks|$SSHD_KBD_LC no|authenticationmethods publickey"
fi
IFS='|' read -ra _pairs <<< "$_checks"
for _pair in "${_pairs[@]}"; do
    if ! printf '%s\n' "$_eff" | grep -qix "$_pair"; then
        err sshd_effective_mismatch "$_pair"
        exit 1
    fi
done
for _algo_key in "$SSHD_HKA_KEY" "$SSHD_PKA_KEY" "$SSHD_CASIG_KEY"; do
    [ -n "$_algo_key" ] || continue
    _algo_lc="$(printf '%s' "$_algo_key" | tr 'A-Z' 'a-z')"
    if ! printf '%s\n' "$_eff" | grep -qi "^${_algo_lc} .*ssh-ed25519"; then
        err sshd_effective_mismatch "$_algo_key"
        exit 1
    fi
done
ok sshd_effective_ok "$NEW_SSH_PORT"
if [ "$ENABLE_2FA" = "y" ]; then ok sshd_effective_2fa_ok; fi

# =============================================================================
# Шаг 8: PAM / 2FA
# =============================================================================
step 8 step8
if [ "$ENABLE_2FA" = "y" ]; then
    if [ ! -f "$PAM_SSHD" ]; then
        err no_pam_sshd "$PAM_SSHD"
        exit 1
    fi
    backup_file "$PAM_SSHD"
    _pam_tmp="$(mktemp)"
    {
        echo "# >>> DSS 2FA BEGIN"
        echo "auth       required     pam_google_authenticator.so nullok"
        echo "auth       required     pam_permit.so"
        echo "# <<< DSS 2FA END"
        sed -e '/^# >>> DSS 2FA BEGIN/,/^# <<< DSS 2FA END/d' \
            -e '/^[^#]*pam_google_authenticator/d' "$PAM_SSHD"
    } > "$_pam_tmp"
    cat "$_pam_tmp" > "$PAM_SSHD"
    rm -f "$_pam_tmp"
    # Debian/Ubuntu: не спрашивать пароль Unix после ключа + OTP
    if grep -qE '^[[:space:]]*@include[[:space:]]+common-auth' "$PAM_SSHD"; then
        sed -i -E 's/^([[:space:]]*@include[[:space:]]+common-auth.*)$/# DSS-disabled: \1/' "$PAM_SSHD"
        ok common_auth_disabled
    fi
    # RHEL/Rocky/Alma: то же самое для password-auth
    if grep -qE '^[[:space:]]*auth[[:space:]]+substack[[:space:]]+password-auth' "$PAM_SSHD"; then
        sed -i -E 's/^([[:space:]]*auth[[:space:]]+substack[[:space:]]+password-auth.*)$/# DSS-disabled: \1/' "$PAM_SSHD"
        ok password_auth_disabled
    fi
    ok pam_2fa_temp
else
    ok pam_2fa_off
fi

# =============================================================================
# Шаг 9: применение SSH (SELinux, ssh.socket, перезапуск, проверка порта)
# =============================================================================
step 9 step9

if command -v getenforce &>/dev/null; then
    _se="$(getenforce 2>/dev/null || echo Disabled)"
    if [ "$_se" != "Disabled" ]; then
        info selinux_registering "$_se" "$NEW_SSH_PORT"
        if ! command -v semanage &>/dev/null; then
            pkg_install policycoreutils-python-utils >/dev/null 2>&1 || pkg_install policycoreutils-python >/dev/null 2>&1 || true
        fi
        _se_ok=0
        if command -v semanage &>/dev/null; then
            if semanage port -a -t ssh_port_t -p tcp "$NEW_SSH_PORT" 2>/dev/null; then
                _se_ok=1
                SELINUX_PORT_ADDED=1
            elif semanage port -m -t ssh_port_t -p tcp "$NEW_SSH_PORT" 2>/dev/null; then
                _se_ok=1
            fi
        fi
        if [ "$_se_ok" = 1 ]; then
            ok selinux_port_ok "$NEW_SSH_PORT"
        elif [ "$_se" = "Enforcing" ]; then
            err selinux_enforcing_fail
            exit 1
        else
            warn selinux_permissive_warn "$NEW_SSH_PORT"
        fi
    fi
fi

if [ -n "$SOCKET_UNIT" ]; then
    info socket_switch "$SOCKET_UNIT"
    note socket_switch2 "$SSH_SERVICE"
    SSH_SERVICE_WAS_ENABLED="$(systemctl is-enabled "$SSH_SERVICE" 2>/dev/null || true)"
    SOCKET_SWITCHED=1
    systemctl disable --now "$SOCKET_UNIT"
    for _f in /etc/systemd/system/ssh.service.d/00-socket.conf /etc/systemd/system/ssh.socket.d/addresses.conf; do
        if [ -f "$_f" ]; then
            backup_file "$_f"
            rm -f "$_f"
        fi
    done
    systemctl daemon-reload
    systemctl enable "$SSH_SERVICE"
    ok socket_switched "$SOCKET_UNIT" "$SSH_SERVICE"
fi

SSH_RESTARTED=1
info restarting_ssh "$SSH_SERVICE"
if ! systemctl restart "$SSH_SERVICE"; then
    err ssh_service_failed_start "$SSH_SERVICE"
    journalctl -u "$SSH_SERVICE" -n 20 --no-pager 2>/dev/null || true
    exit 1
fi

_listen=1
for _i in 1 2 3 4 5 6 7 8 9 10; do
    _rc=0
    port_listening "$NEW_SSH_PORT" || _rc=$?
    if [ "$_rc" = 0 ]; then _listen=0; break; fi
    if [ "$_rc" = 2 ]; then _listen=2; break; fi
    sleep 1
done
if [ "$_listen" = 0 ]; then
    ok sshd_listening "$NEW_SSH_PORT"
elif [ "$_listen" = 2 ]; then
    if systemctl is-active --quiet "$SSH_SERVICE"; then
        warn ss_not_available "$SSH_SERVICE"
    else
        err ssh_service_inactive "$SSH_SERVICE"
        exit 1
    fi
else
    err sshd_not_listening "$NEW_SSH_PORT"
    journalctl -u "$SSH_SERVICE" -n 20 --no-pager 2>/dev/null || true
    exit 1
fi
SSH_APPLIED_OK=1

# =============================================================================
# Шаг 10: фаервол
# =============================================================================
step 10 step10
if [ "$PRE_UFW_ACTIVE" = 1 ] || [ "$PRE_FIREWALLD_ACTIVE" = 1 ] || [ "$PRE_HAS_LISTENERS" = 1 ] || [ "$DOCKER_PRESENT" = 1 ]; then
    if ! confirm_default fw_confirm_existing y; then
        FW_SKIPPED=1
        warn fw_skipped_by_user "$NEW_SSH_PORT"
    fi
fi
if [ "$FW_SKIPPED" != 1 ]; then
    if systemctl is-active --quiet firewalld 2>/dev/null; then
        FIREWALL="firewalld"
        info firewalld_active
        firewall-cmd --list-all > "$BACKUP_DIR/firewalld-before.txt" 2>/dev/null || true
        if ! firewall-cmd --permanent --query-port="$NEW_SSH_PORT/tcp" >/dev/null 2>&1; then
            firewall-cmd --permanent --add-port="$NEW_SSH_PORT/tcp" >/dev/null
            FW_ADDED_FW_PORTS="${FW_ADDED_FW_PORTS:+$FW_ADDED_FW_PORTS }${NEW_SSH_PORT}/tcp"
        fi
        if [ "$ENABLE_NETBIRD" = "y" ]; then
            for _r in "${NETBIRD_PORTS[@]}"; do
                _nb_port="${_r%%:*}"
                _nb_cmt="${_r#*:}"
                if ! firewall-cmd --permanent --query-port="$_nb_port" >/dev/null 2>&1; then
                    firewall-cmd --permanent --add-port="$_nb_port" >/dev/null
                    FW_ADDED_FW_PORTS="${FW_ADDED_FW_PORTS:+$FW_ADDED_FW_PORTS }$_nb_port"
                fi
                ok firewalld_opened "$_nb_port" "$_nb_cmt"
            done
        fi
        firewall-cmd --reload >/dev/null
        ok firewalld_ssh_opened "$NEW_SSH_PORT"
    else
        if ! command -v ufw &>/dev/null; then
            info installing_ufw
            if ! command -v apt-get &>/dev/null; then ensure_epel; fi
            pkg_install ufw || true
        fi
        if command -v ufw &>/dev/null; then
            FIREWALL="ufw"
            ufw status verbose > "$BACKUP_DIR/ufw-before.txt" 2>/dev/null || true
            ufw default deny incoming >/dev/null 2>&1 || true
            ufw default allow outgoing >/dev/null 2>&1 || true
            ufw logging on >/dev/null 2>&1 || true
            ufw logging high >/dev/null 2>&1 || true
            if ! ufw status 2>/dev/null | grep -qE "^${NEW_SSH_PORT}/tcp[[:space:]]+ALLOW"; then
                ufw allow "$NEW_SSH_PORT/tcp" comment "SSH" >/dev/null
                FW_ADDED_UFW_RULES="${FW_ADDED_UFW_RULES:+$FW_ADDED_UFW_RULES }${NEW_SSH_PORT}/tcp"
            fi
            if [ "$ENABLE_NETBIRD" = "y" ]; then
                info ufw_opening_netbird
                for _r in "${NETBIRD_PORTS[@]}"; do
                    _nb_port="${_r%%:*}"
                    _nb_cmt="${_r#*:}"
                    if ! ufw status 2>/dev/null | grep -qE "^${_nb_port//\//\\/}[[:space:]]+ALLOW"; then
                        ufw allow "$_nb_port" comment "$_nb_cmt" >/dev/null
                        FW_ADDED_UFW_RULES="${FW_ADDED_UFW_RULES:+$FW_ADDED_UFW_RULES }$_nb_port"
                    fi
                done
            fi
            if ufw status 2>/dev/null | grep -q "Status: active"; then
                ok ufw_already_active
            else
                ufw --force enable >/dev/null
                ok ufw_enabled
            fi
            if ufw status 2>/dev/null | grep -qE "^${NEW_SSH_PORT}/tcp[[:space:]]+ALLOW"; then
                ok ufw_ssh_rule_ok "$NEW_SSH_PORT"
            else
                warn ufw_ssh_rule_missing "$NEW_SSH_PORT"
                ufw --force disable >/dev/null 2>&1 || true
                FIREWALL=""
            fi
            if [ "$FIREWALL" = "ufw" ] && [ "$ENABLE_NETBIRD" = "y" ]; then
                for _r in "${NETBIRD_PORTS[@]}"; do
                    _nb_port="${_r%%:*}"
                    _nb_cmt="${_r#*:}"
                    if ufw status 2>/dev/null | grep -qE "^${_nb_port//\//\\/}[[:space:]]+ALLOW"; then
                        ok ufw_rule_ok "$_nb_port" "$_nb_cmt"
                    else
                        warn ufw_rule_missing "$_nb_port" "$_nb_cmt"
                    fi
                done
            fi
        else
            warn ufw_install_failed "$NEW_SSH_PORT"
            if [ "$ENABLE_NETBIRD" = "y" ]; then warn also_open_netbird "$NETBIRD_PORTS_LIST"; fi
        fi
    fi
fi

# =============================================================================
# Шаг 11: fail2ban
# =============================================================================
step 11 step11
if ! command -v fail2ban-client &>/dev/null; then
    info installing_fail2ban
    if ! command -v apt-get &>/dev/null; then ensure_epel; fi
    pkg_install fail2ban || true
fi

if command -v fail2ban-client &>/dev/null; then
    if [ "$FIREWALL" = "firewalld" ]; then
        F2B_BANACTION="firewallcmd-allports"
    elif [ "$FIREWALL" = "ufw" ]; then
        command -v ipset &>/dev/null || pkg_install ipset >/dev/null 2>&1 || true
        if command -v ipset &>/dev/null; then
            F2B_BANACTION="iptables-ipset-proto6-allports"
        elif command -v iptables &>/dev/null; then
            warn ipset_fallback
            F2B_BANACTION="iptables-allports"
        elif command -v nft &>/dev/null && [ -f /etc/fail2ban/action.d/nftables-allports.conf ]; then
            ok f2b_nft_fallback
            F2B_BANACTION="nftables-allports"
        else
            warn ipset_fallback
            F2B_BANACTION="iptables-allports"
        fi
    elif command -v iptables &>/dev/null; then
        F2B_BANACTION="iptables-allports"
    elif command -v nft &>/dev/null && [ -f /etc/fail2ban/action.d/nftables-allports.conf ]; then
        ok f2b_nft_fallback
        F2B_BANACTION="nftables-allports"
    else
        F2B_BANACTION="iptables-allports"
    fi

    if systemctl is-active --quiet rsyslog 2>/dev/null || systemctl is-active --quiet syslog-ng 2>/dev/null; then
        F2B_MODE="file"
    else
        F2B_MODE="journal"
        info rsyslog_missing
        pkg_install python3-systemd >/dev/null 2>&1 || true
    fi

    if [ "$F2B_MODE" = "journal" ]; then
        SSHD_SRC="backend = systemd
journalmatch = _COMM=sshd + _COMM=sshd-session"
        ALLPORTS_SRC="backend = systemd
journalmatch = _TRANSPORT=kernel"
        RECIDIVE_SRC="backend = systemd
journalmatch = _SYSTEMD_UNIT=fail2ban.service"
    else
        SSHD_SRC="logpath = %(sshd_log)s"
        ALLPORTS_SRC="logpath = /var/log/ufw.log"
        RECIDIVE_SRC="logpath = /var/log/fail2ban.log"
        if [ ! -f /var/log/fail2ban.log ]; then
            touch /var/log/fail2ban.log 2>/dev/null || true
            chmod 640 /var/log/fail2ban.log 2>/dev/null || true
        fi
        if [ "$FIREWALL" = "ufw" ] && [ ! -f /var/log/ufw.log ]; then
            touch /var/log/ufw.log
            if id syslog &>/dev/null; then chown syslog:adm /var/log/ufw.log; fi
            chmod 640 /var/log/ufw.log
        fi
    fi

    cat > /etc/fail2ban/filter.d/allports.conf << 'FILTEREOF'
[Definition]
failregex = ^.*?\[UFW BLOCK\].*SRC=<HOST>.*$
ignoreregex =
FILTEREOF

    IGNOREIP_BASE="127.0.0.1/8 ::1"
    if [ -n "$CLIENT_IP" ]; then
        IGNOREIP_BASE="$IGNOREIP_BASE $CLIENT_IP"
        ok client_ip_ignore "$CLIENT_IP"
    else
        warn client_ip_unknown
    fi
    INPUT_IGNOREIP=""
    if [ "$ASSUME_YES" != 1 ]; then
        prompt prompt_ignoreip
        ask INPUT_IGNOREIP
    fi
    INPUT_IGNOREIP="${INPUT_IGNOREIP//,/ }"
    INPUT_IGNOREIP="$(printf '%s' "$INPUT_IGNOREIP" | tr -cd '0-9A-Fa-f.:/ ' || true)"
    read -ra _ign_arr <<< "$INPUT_IGNOREIP"
    INPUT_IGNOREIP="${_ign_arr[*]}"
    IGNOREIP="$IGNOREIP_BASE${INPUT_IGNOREIP:+ $INPUT_IGNOREIP}"
    ok ignoreip_set "$IGNOREIP"

    mkdir -p /etc/fail2ban/jail.d
    F2B_JAIL_BACKED_UP=0
    if [ -f "$F2B_JAIL_FILE" ]; then
        backup_file "$F2B_JAIL_FILE"
        F2B_JAIL_BACKED_UP=1
    fi
    ALLPORTS_ENABLED="false"
    if [ "$FIREWALL" = "ufw" ]; then ALLPORTS_ENABLED="true"; fi

    cat > "$F2B_JAIL_FILE" << EOF
[DEFAULT]
bantime = 24h
findtime = 10m
maxretry = 5
ignoreip = $IGNOREIP
banaction = $F2B_BANACTION

[sshd]
enabled = true
port = $NEW_SSH_PORT
filter = sshd
$SSHD_SRC
maxretry = 5
bantime = 24h

[allports]
enabled = $ALLPORTS_ENABLED
port = 0:65535
filter = allports
$ALLPORTS_SRC
maxretry = 5
bantime = 24h

[recidive]
enabled = true
filter = recidive
$RECIDIVE_SRC
bantime = 1w
findtime = 1d
maxretry = 3
EOF

    if fail2ban-client -t >/dev/null 2>&1; then
        ok f2b_valid
        F2B_JAIL_CREATED=1
        ok f2b_jail_written "$F2B_JAIL_FILE"
        systemctl enable fail2ban >/dev/null 2>&1 || true
        systemctl restart fail2ban >/dev/null 2>&1 || true
        sleep 2
        if systemctl is-active --quiet fail2ban; then
            ok f2b_running "$F2B_BANACTION" "$F2B_MODE"
        else
            warn f2b_not_running
        fi
    else
        err f2b_errors
        fail2ban-client -t 2>&1 | tail -n 10 || true
        if [ "$F2B_JAIL_BACKED_UP" = 1 ]; then
            cp -a "$BACKUP_DIR$F2B_JAIL_FILE" "$F2B_JAIL_FILE"
            warn f2b_restored_old
        else
            rm -f "$F2B_JAIL_FILE"
            warn f2b_removed_invalid
        fi
    fi
else
    warn f2b_not_installed "$NEW_SSH_PORT"
fi

# =============================================================================
# Шаг 12: 2FA для пользователя (проверка кода и снятие nullok)
# =============================================================================
if [ "$ENABLE_2FA" = "y" ]; then
    step 12 step12
    GA_FILE="${USER_HOME}/.google_authenticator"

    # Не светим секрет 2FA и OTP-код в set -x (DEBUG=1)
    _ga_xtrace=0
    case "$-" in *x*) _ga_xtrace=1; set +x ;; esac

    for _try in 1 2 3; do
        rm -f "$GA_FILE"
        echo ""
        info try_2fa "$_try"
        note try_2fa_save
        echo ""
        _ga_log="$(mktemp)"
        chmod 600 "$_ga_log" 2>/dev/null || true
        # Секрет и QR-код генерирует google-authenticator (-C — без своего
        # запроса кода), а сам OTP-код вводится нашим _dss_read_line: так
        # Backspace/DEL/^H работают одинаково во всех запросах скрипта.
        # google-authenticator рисует QR-код только если stdout — TTY, поэтому
        # через script (PTY) сохраняем вывод, затем показываем QR и секрет,
        # но скрываем авто-код и scratch-коды до подтверждения кода.
        if command -v script >/dev/null 2>&1; then
            _ga_cmd="sudo -H -u \"$NEW_USER_NAME\" google-authenticator -t -d -f -r 3 -R 30 -w 3 -C -s \"$GA_FILE\""
            script -q -e -c "$_ga_cmd" /dev/null > "$_ga_log" 2>&1
            _ga_rc=$?
        else
            # shellcheck disable=SC2024
            sudo -H -u "$NEW_USER_NAME" google-authenticator -t -d -f -r 3 -R 30 -w 3 -C -s "$GA_FILE" > "$_ga_log" 2>&1
            _ga_rc=$?
        fi
        if [ "$_ga_rc" -ne 0 ]; then
            err ga_error
            rm -f "$_ga_log"
            continue
        fi
        if [ ! -s "$GA_FILE" ]; then
            err ga_file_missing "$GA_FILE"
            rm -f "$_ga_log"
            continue
        fi
        sed -e '/Your verification code for code/d' \
            -e '/Your emergency scratch codes are:/,$d' "$_ga_log"
        prompt prompt_otp_code
        ask INPUT_OTP
        INPUT_OTP="${INPUT_OTP// /}"
        case "$INPUT_OTP" in
            -1)
                warn ga_confirm_skipped
                rm -f "$_ga_log"
                continue
                ;;
        esac
        if ! [[ "$INPUT_OTP" =~ ^[0-9]{6}$ ]]; then
            warn ga_not_confirmed
            rm -f "$_ga_log"
            continue
        fi
        _otp_ok=0
        for _off in -1 0 1; do
            _calc="$(totp_from_ga_file "$GA_FILE" "$_off" 2>/dev/null || true)"
            if [ -n "$_calc" ] && [ "$_calc" = "$INPUT_OTP" ]; then
                _otp_ok=1
                break
            fi
        done
        if [ "$_otp_ok" != 1 ]; then
            warn ga_not_confirmed
            rm -f "$_ga_log"
            continue
        fi
        ok otp_ok
        TFA_OK=1
        _ga_scratch="$(grep -E '^[0-9]{8}$' "$GA_FILE" 2>/dev/null || true)"
        if [ -n "$_ga_scratch" ]; then
            echo ""
            msg scratch_codes_title
            while IFS= read -r _sc; do
                [ -n "$_sc" ] && printf '    %s\n' "$_sc"
            done <<< "$_ga_scratch"
        fi
        rm -f "$_ga_log"
        break
    done
    unset _ga_log
    if [ "$_ga_xtrace" = 1 ]; then set -x; fi

    if [ "$TFA_OK" = 1 ]; then
        chown "${NEW_USER_NAME}:${USER_GROUP}" "$GA_FILE"
        chmod 400 "$GA_FILE"
        sed -i -E 's/(pam_google_authenticator\.so)[[:space:]]+nullok/\1/' "$PAM_SSHD"
        if grep -qE '^[^#]*pam_google_authenticator\.so[[:space:]]*$' "$PAM_SSHD"; then
            ok tfa_mandatory "$PAM_SSHD"
        else
            warn tfa_nullok_remove_failed "$PAM_SSHD"
        fi
    else
        rm -f "$GA_FILE"
        echo ""
        printf '%s━━━ %s ━━━%s\n' "$C_BOLD$C_RED" "$(t tfa_not_configured_title)" "$C_RESET"
        msg tfa_fix_manually
        note tfa_fix_cmd1 "$NEW_USER_NAME"
        note tfa_fix_cmd2 "$PAM_SSHD"
    fi
fi

# =============================================================================
# Шаг 13: NetBird (опционально)
# =============================================================================
if [ "$ENABLE_NETBIRD" = "y" ]; then
    step 13 step13
    if ! command -v curl &>/dev/null; then
        pkg_install curl || true
    fi
    if ! command -v curl &>/dev/null; then
        warn curl_missing_netbird
    elif command -v netbird &>/dev/null; then
        ok netbird_already_installed "$(netbird version 2>/dev/null || echo ok)"
    else
        info netbird_installing
        _nb_log="$(mktemp)"
        _nb_installer="$(mktemp)"
        if curl -fsSL https://pkgs.netbird.io/install.sh -o "$_nb_installer"; then
            if ! sh -n "$_nb_installer" >/dev/null 2>&1; then
                warn netbird_installer_bad
            elif SKIP_UI_APP=true sh "$_nb_installer" >"$_nb_log" 2>&1; then
                ok netbird_installed
            else
                warn netbird_installer_error
                tail -n 20 "$_nb_log" || true
            fi
        else
            warn netbird_download_failed
        fi
        if grep -q "Init already exists" "$_nb_log" 2>/dev/null; then
            note netbird_init_exists
        fi
        rm -f "$_nb_log" "$_nb_installer"
    fi
    if command -v netbird &>/dev/null; then
        if ! systemctl cat netbird.service >/dev/null 2>&1; then
            netbird service install >/dev/null 2>&1 || true
        fi
        if systemctl cat netbird.service >/dev/null 2>&1; then
            mkdir -p /etc/systemd/system/netbird.service.d
            cat > /etc/systemd/system/netbird.service.d/10-dss-hardening.conf << 'NBDROPIN'
[Service]
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
NBDROPIN
            systemctl daemon-reload >/dev/null 2>&1 || true
            ok netbird_systemd_hardened
        fi
        systemctl enable --now netbird >/dev/null 2>&1 || netbird service start >/dev/null 2>&1 || true
        if systemctl is-active --quiet netbird; then
            ok netbird_service_running
        else
            warn netbird_service_not_running
        fi
        if [ -n "$NETBIRD_SETUP_KEY" ]; then
            _nb_connected=0
            if netbird up --help 2>&1 | grep -q -- '--setup-key-file'; then
                _nb_key_file="$( (umask 077; mktemp /root/.dss-nb-key.XXXXXX) 2>/dev/null || true )"
                if [ -n "$_nb_key_file" ]; then
                    printf '%s\n' "$NETBIRD_SETUP_KEY" > "$_nb_key_file"
                    chmod 600 "$_nb_key_file" 2>/dev/null || true
                    if netbird up --setup-key-file "$_nb_key_file"; then
                        _nb_connected=1
                    fi
                    rm -f "$_nb_key_file"
                fi
            fi
            if [ "$_nb_connected" != 1 ]; then
                if [ -n "${_nb_key_file:-}" ] && [ -f "$_nb_key_file" ]; then
                    rm -f "$_nb_key_file"
                fi
                if netbird up --setup-key "$NETBIRD_SETUP_KEY"; then
                    _nb_connected=1
                fi
            fi
            if [ "$_nb_connected" = 1 ]; then
                ok netbird_connected
            else
                warn netbird_up_failed
            fi
            unset _nb_key_file
        else
            info netbird_no_key
        fi
    fi
fi

# =============================================================================
# Шаг 14: автообновления безопасности (опционально)
# =============================================================================
step 14 step14
if [ "$UPDATES_ENABLED" != 1 ]; then
    info au_disabled
else
    if command -v apt-get &>/dev/null; then
        if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
            info au_installing
            pkg_install unattended-upgrades >/dev/null 2>&1 || true
        fi
        if dpkg -s unattended-upgrades >/dev/null 2>&1; then
            _au_file="/etc/apt/apt.conf.d/20auto-upgrades"
            if [ -f "$_au_file" ]; then
                backup_file "$_au_file"
            else
                AUTO_UPDATES_FILES_CREATED="${AUTO_UPDATES_FILES_CREATED:+$AUTO_UPDATES_FILES_CREATED }$_au_file"
            fi
            cat > "$_au_file" << 'AUEOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
AUEOF
            systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
            ok au_configured_deb
        else
            warn au_failed
        fi
    elif command -v dnf &>/dev/null; then
        if ! rpm -q dnf-automatic >/dev/null 2>&1; then
            pkg_install dnf-automatic >/dev/null 2>&1 || true
        fi
        if rpm -q dnf-automatic >/dev/null 2>&1; then
            _au_file="/etc/dnf/automatic.conf"
            if [ -f "$_au_file" ]; then
                backup_file "$_au_file"
                sed -i -E 's/^#?[[:space:]]*apply_updates[[:space:]]*=.*/apply_updates = yes/; s/^#?[[:space:]]*download_updates[[:space:]]*=.*/download_updates = yes/; s/^#?[[:space:]]*upgrade_type[[:space:]]*=.*/upgrade_type = security/' "$_au_file"
            else
                AUTO_UPDATES_FILES_CREATED="${AUTO_UPDATES_FILES_CREATED:+$AUTO_UPDATES_FILES_CREATED }$_au_file"
                cat > "$_au_file" << 'AUEOF'
[commands]
upgrade_type = security
download_updates = yes
apply_updates = yes
AUEOF
            fi
            systemctl enable --now dnf-automatic.timer >/dev/null 2>&1 || true
            ok au_configured_rpm
        else
            warn au_failed
        fi
    else
        warn au_unsupported
    fi
fi

# =============================================================================
# Шаг 15: sysctl-харденинг (опционально)
# =============================================================================
step 15 step15
if [ "$SYSCTL_ENABLED" != 1 ]; then
    info sysctl_disabled
else
    _virt=""
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        _virt="$(systemd-detect-virt --container 2>/dev/null || true)"
    fi
    if [ -n "$_virt" ] && [ "$_virt" != "none" ]; then
        warn sysctl_container_skip
    else
        info sysctl_applying
        if [ -f "$SYSCTL_FILE" ]; then
            backup_file "$SYSCTL_FILE"
        else
            SYSCTL_CREATED=1
        fi
        cat > "$SYSCTL_FILE" << 'SYSEOF'
# DSS sysctl hardening
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
SYSEOF
        if sysctl -p "$SYSCTL_FILE" >/dev/null 2>&1; then
            ok sysctl_applied "$SYSCTL_FILE"
        else
            warn sysctl_partial "$SYSCTL_FILE"
        fi
    fi
fi

# =============================================================================
# Шаг 16: Cloudflare Tunnel (опционально)
# =============================================================================
if [ "$ENABLE_CLOUDFLARE" = "y" ]; then
    step 16 step16
    if ! command -v cloudflared >/dev/null 2>&1; then
        info cf_downloading
        _cf_tmp="$(mktemp)"
        if command -v apt-get >/dev/null 2>&1; then
            mkdir -p /usr/share/keyrings
            _cf_key="/usr/share/keyrings/cloudflare-main.gpg"
            _cf_list="/etc/apt/sources.list.d/cloudflared.list"
            _cf_key_ok=0
            if curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg -o "$_cf_tmp" && [ -s "$_cf_tmp" ]; then
                case "$(od -An -tx1 -N1 "$_cf_tmp" 2>/dev/null | tr -d ' \n')" in
                    99|c6) _cf_key_ok=1 ;;
                esac
                if grep -q "BEGIN PGP PUBLIC KEY BLOCK" "$_cf_tmp" 2>/dev/null; then
                    _cf_key_ok=1
                fi
            fi
            if [ "$_cf_key_ok" = 1 ]; then
                if [ -f "$_cf_key" ]; then
                    backup_file "$_cf_key"
                else
                    CLOUDFLARED_FILES_CREATED="${CLOUDFLARED_FILES_CREATED:+$CLOUDFLARED_FILES_CREATED }$_cf_key"
                fi
                install -m 0644 "$_cf_tmp" "$_cf_key"
                if [ -f "$_cf_list" ]; then
                    backup_file "$_cf_list"
                else
                    CLOUDFLARED_FILES_CREATED="${CLOUDFLARED_FILES_CREATED:+$CLOUDFLARED_FILES_CREATED }$_cf_list"
                fi
                echo 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main' > "$_cf_list"
                APT_UPDATED=0
                info cf_installing
                pkg_install cloudflared >/dev/null 2>&1 || true
            else
                warn cf_repo_failed
            fi
        elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
            _cf_repo="/etc/yum.repos.d/cloudflared.repo"
            if curl -fsSL https://pkg.cloudflare.com/cloudflared.repo -o "$_cf_tmp" \
                && grep -q '\[cloudflared\]' "$_cf_tmp"; then
                if [ -f "$_cf_repo" ]; then
                    backup_file "$_cf_repo"
                else
                    CLOUDFLARED_FILES_CREATED="${CLOUDFLARED_FILES_CREATED:+$CLOUDFLARED_FILES_CREATED }$_cf_repo"
                fi
                install -m 0644 "$_cf_tmp" "$_cf_repo"
                info cf_installing
                pkg_install cloudflared >/dev/null 2>&1 || true
            else
                warn cf_repo_failed
            fi
        fi
        rm -f "$_cf_tmp"
    fi
    if ! command -v cloudflared >/dev/null 2>&1; then
        warn cf_install_failed
    else
        CLOUDFLARE_INSTALLED=1
        ok cf_installed "$(cloudflared --version 2>/dev/null | head -n 1 || echo ok)"
        if [ -z "$CLOUDFLARE_TUNNEL_TOKEN" ]; then
            info cf_no_token
        else
            if ! getent group cloudflared >/dev/null 2>&1; then
                groupadd --system cloudflared >/dev/null 2>&1 || true
            fi
            if ! id -u cloudflared >/dev/null 2>&1; then
                useradd --system --gid cloudflared --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin cloudflared >/dev/null 2>&1 || true
            fi
            mkdir -p /etc/cloudflared
            chown root:cloudflared /etc/cloudflared 2>/dev/null || true
            chmod 750 /etc/cloudflared 2>/dev/null || true
            _cf_token_file="/etc/cloudflared/token"
            if [ -f "$_cf_token_file" ]; then
                backup_file "$_cf_token_file"
            else
                CLOUDFLARED_FILES_CREATED="${CLOUDFLARED_FILES_CREATED:+$CLOUDFLARED_FILES_CREATED }$_cf_token_file"
            fi
            ( umask 027; printf '%s\n' "$CLOUDFLARE_TUNNEL_TOKEN" > "$_cf_token_file" )
            chown root:cloudflared "$_cf_token_file" 2>/dev/null || true
            chmod 640 "$_cf_token_file" 2>/dev/null || true
            _cf_unit="/etc/systemd/system/cloudflared.service"
            if [ -f "$_cf_unit" ]; then
                backup_file "$_cf_unit"
            else
                CLOUDFLARED_FILES_CREATED="${CLOUDFLARED_FILES_CREATED:+$CLOUDFLARED_FILES_CREATED }$_cf_unit"
            fi
            _cf_bin="$(command -v cloudflared)"
            cat > "$_cf_unit" << EOF
[Unit]
Description=Cloudflare Tunnel (cloudflared)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=cloudflared
Group=cloudflared
ExecStart=$_cf_bin --no-autoupdate tunnel run --token-file /etc/cloudflared/token
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
EOF
            CLOUDFLARED_SERVICE_CREATED=1
            systemctl daemon-reload >/dev/null 2>&1 || true
            systemctl enable --now cloudflared.service >/dev/null 2>&1 || true
            ok cf_configured
            sleep 2
            if systemctl is-active --quiet cloudflared; then
                ok cf_running
            else
                warn cf_not_running
            fi
        fi
    fi
fi

# =============================================================================
# Шаг 17: Tailscale / Headscale (опционально)
# =============================================================================
if [ "$ENABLE_TAILSCALE" = "y" ]; then
    step 17 step17
    if ! command -v tailscale >/dev/null 2>&1; then
        TAILSCALE_NEW=1
        info ts_preparing_repo
        _ts_os_id=""
        _ts_codename=""
        _ts_ver=""
        if [ -r /etc/os-release ]; then
            # shellcheck disable=SC1091
            . /etc/os-release
            _ts_os_id="${ID:-}"
            _ts_codename="${VERSION_CODENAME:-}"
            _ts_ver="${VERSION_ID:-}"
        fi
        _ts_tmp="$(mktemp)"
        _ts_repo_ok=0
        if command -v apt-get >/dev/null 2>&1; then
            if [ "$_ts_os_id" = "ubuntu" ] || [ "$_ts_os_id" = "debian" ]; then
                _ts_base="https://pkgs.tailscale.com/stable/${_ts_os_id}/${_ts_codename}"
                _ts_key="/usr/share/keyrings/tailscale-archive-keyring.gpg"
                _ts_list="/etc/apt/sources.list.d/tailscale.list"
                _ts_key_ok=0
                if [ -n "$_ts_codename" ] && curl -fsSL "${_ts_base}.noarmor.gpg" -o "$_ts_tmp" && [ -s "$_ts_tmp" ]; then
                    case "$(od -An -tx1 -N1 "$_ts_tmp" 2>/dev/null | tr -d ' \n')" in
                        99|c6) _ts_key_ok=1 ;;
                    esac
                    if grep -q "BEGIN PGP PUBLIC KEY BLOCK" "$_ts_tmp" 2>/dev/null; then
                        _ts_key_ok=1
                    fi
                fi
                if [ "$_ts_key_ok" = 1 ]; then
                    mkdir -p /usr/share/keyrings
                    if [ -f "$_ts_key" ]; then
                        backup_file "$_ts_key"
                    else
                        TAILSCALE_FILES_CREATED="${TAILSCALE_FILES_CREATED:+$TAILSCALE_FILES_CREATED }$_ts_key"
                    fi
                    install -m 0644 "$_ts_tmp" "$_ts_key"
                    if [ -f "$_ts_list" ]; then
                        backup_file "$_ts_list"
                    else
                        TAILSCALE_FILES_CREATED="${TAILSCALE_FILES_CREATED:+$TAILSCALE_FILES_CREATED }$_ts_list"
                    fi
                    printf 'deb [signed-by=%s] https://pkgs.tailscale.com/stable/%s %s main\n' "$_ts_key" "$_ts_os_id" "$_ts_codename" > "$_ts_list"
                    APT_UPDATED=0
                    _ts_repo_ok=1
                fi
            fi
        elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
            _ts_repo="/etc/yum.repos.d/tailscale.repo"
            _ts_repo_url=""
            case "$_ts_os_id" in
                fedora) _ts_repo_url="https://pkgs.tailscale.com/stable/fedora/tailscale.repo" ;;
                rhel|centos|rocky|almalinux|ol)
                    _ts_major="${_ts_ver%%.*}"
                    _ts_repo_url="https://pkgs.tailscale.com/stable/rhel/${_ts_major}/tailscale.repo"
                    ;;
            esac
            if [ -n "$_ts_repo_url" ] && curl -fsSL "$_ts_repo_url" -o "$_ts_tmp" && grep -q '\[tailscale-stable\]' "$_ts_tmp"; then
                if [ -f "$_ts_repo" ]; then
                    backup_file "$_ts_repo"
                else
                    TAILSCALE_FILES_CREATED="${TAILSCALE_FILES_CREATED:+$TAILSCALE_FILES_CREATED }$_ts_repo"
                fi
                install -m 0644 "$_ts_tmp" "$_ts_repo"
                _ts_repo_ok=1
            fi
        fi
        rm -f "$_ts_tmp"
        if [ "$_ts_repo_ok" = 1 ]; then
            info ts_installing
            pkg_install tailscale >/dev/null 2>&1 || true
        else
            warn ts_repo_failed
        fi
    fi
    if ! command -v tailscale >/dev/null 2>&1; then
        warn ts_install_failed
    else
        TAILSCALE_INSTALLED=1
        ok ts_installed "$(tailscale version 2>/dev/null | head -n 1 || echo ok)"
        if systemctl cat tailscaled.service >/dev/null 2>&1; then
            systemctl enable --now tailscaled >/dev/null 2>&1 || true
        fi
        if systemctl is-active --quiet tailscaled 2>/dev/null; then
            ok ts_service_running
        else
            warn ts_service_not_running
        fi
        if [ -z "$TAILSCALE_AUTH_KEY" ]; then
            info ts_no_key
        else
            TS_KEY_TMP="$( (umask 077; mktemp /root/.dss-ts-key.XXXXXX) 2>/dev/null || true )"
            if [ -n "$TS_KEY_TMP" ]; then
                printf '%s' "$TAILSCALE_AUTH_KEY" > "$TS_KEY_TMP"
                chmod 600 "$TS_KEY_TMP" 2>/dev/null || true
                _ts_up_ok=0
                _ts_up_args=(up "--auth-key=file:${TS_KEY_TMP}")
                if [ -n "$TAILSCALE_LOGIN_SERVER" ]; then
                    _ts_up_args+=("--login-server" "$TAILSCALE_LOGIN_SERVER")
                fi
                if command -v timeout >/dev/null 2>&1; then
                    if timeout 60 tailscale "${_ts_up_args[@]}"; then
                        _ts_up_ok=1
                    fi
                else
                    if tailscale "${_ts_up_args[@]}"; then
                        _ts_up_ok=1
                    fi
                fi
                rm -f "$TS_KEY_TMP"
                TS_KEY_TMP=""
                if [ "$_ts_up_ok" = 1 ]; then
                    TAILSCALE_CONNECTED=1
                    ok ts_connected
                else
                    warn ts_up_failed
                fi
            else
                warn ts_up_failed
            fi
        fi
    fi
fi

# =============================================================================
# Шаг 18: ZeroTier (опционально)
# =============================================================================
if [ "$ENABLE_ZEROTIER" = "y" ]; then
    step 18 step18
    if ! command -v zerotier-cli >/dev/null 2>&1 && ! command -v zerotier-one >/dev/null 2>&1; then
        ZEROTIER_NEW=1
        info zt_preparing_repo
        _zt_os_id=""
        _zt_codename=""
        _zt_ver=""
        if [ -r /etc/os-release ]; then
            # shellcheck disable=SC1091
            . /etc/os-release
            _zt_os_id="${ID:-}"
            _zt_codename="${VERSION_CODENAME:-}"
            _zt_ver="${VERSION_ID:-}"
        fi
        _zt_tmp="$(mktemp)"
        _zt_repo_ok=0
        if command -v apt-get >/dev/null 2>&1; then
            if [ "$_zt_os_id" = "ubuntu" ] || [ "$_zt_os_id" = "debian" ]; then
                _zt_key="/usr/share/keyrings/zerotier-debian-package-key.gpg"
                _zt_list="/etc/apt/sources.list.d/zerotier.list"
                _zt_key_ok=0
                if [ -n "$_zt_codename" ] && curl -fsSL "https://download.zerotier.com/contact%40zerotier.com.gpg" -o "$_zt_tmp" && [ -s "$_zt_tmp" ]; then
                    case "$(od -An -tx1 -N1 "$_zt_tmp" 2>/dev/null | tr -d ' \n')" in
                        99|c6) _zt_key_ok=1 ;;
                    esac
                    if grep -q "BEGIN PGP PUBLIC KEY BLOCK" "$_zt_tmp" 2>/dev/null; then
                        _zt_key_ok=1
                    fi
                fi
                if [ "$_zt_key_ok" = 1 ]; then
                    # Ключ ZeroTier отдаётся в ASCII-armored виде; apt нужен бинарный keyring
                    if ! command -v gpg >/dev/null 2>&1; then
                        pkg_install gnupg >/dev/null 2>&1 || pkg_install gpg >/dev/null 2>&1 || true
                    fi
                    _zt_bin="$(mktemp)"
                    if command -v gpg >/dev/null 2>&1; then
                        gpg --dearmor < "$_zt_tmp" > "$_zt_bin" 2>/dev/null || true
                    fi
                    if [ ! -s "$_zt_bin" ]; then
                        cp "$_zt_tmp" "$_zt_bin"
                    fi
                    _zt_magic="$(od -An -tx1 -N1 "$_zt_bin" 2>/dev/null | tr -d ' \n')"
                    if [ "$_zt_magic" = "99" ] || [ "$_zt_magic" = "c6" ]; then
                        mkdir -p /usr/share/keyrings
                        if [ -f "$_zt_key" ]; then
                            backup_file "$_zt_key"
                        else
                            ZEROTIER_FILES_CREATED="${ZEROTIER_FILES_CREATED:+$ZEROTIER_FILES_CREATED }$_zt_key"
                        fi
                        install -m 0644 "$_zt_bin" "$_zt_key"
                        if [ -f "$_zt_list" ]; then
                            backup_file "$_zt_list"
                        else
                            ZEROTIER_FILES_CREATED="${ZEROTIER_FILES_CREATED:+$ZEROTIER_FILES_CREATED }$_zt_list"
                        fi
                        printf 'deb [signed-by=%s] https://download.zerotier.com/debian/%s %s main\n' "$_zt_key" "$_zt_codename" "$_zt_codename" > "$_zt_list"
                        APT_UPDATED=0
                        _zt_repo_ok=1
                    fi
                    rm -f "$_zt_bin"
                fi
            fi
        elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
            _zt_base=""
            case "$_zt_os_id" in
                fedora) _zt_base="https://download.zerotier.com/redhat/fc/${_zt_ver}" ;;
                rhel|centos|rocky|almalinux|ol)
                    _zt_major="${_zt_ver%%.*}"
                    _zt_base="https://download.zerotier.com/redhat/el/${_zt_major}"
                    ;;
            esac
            if [ -n "$_zt_base" ] && curl -fsSL "https://download.zerotier.com/contact%40zerotier.com.gpg" -o "$_zt_tmp" && [ -s "$_zt_tmp" ]; then
                _zt_gpg="/etc/pki/rpm-gpg/RPM-GPG-KEY-zerotier"
                _zt_repo="/etc/yum.repos.d/zerotier.repo"
                mkdir -p /etc/pki/rpm-gpg
                if [ -f "$_zt_gpg" ]; then
                    backup_file "$_zt_gpg"
                else
                    ZEROTIER_FILES_CREATED="${ZEROTIER_FILES_CREATED:+$ZEROTIER_FILES_CREATED }$_zt_gpg"
                fi
                install -m 0644 "$_zt_tmp" "$_zt_gpg"
                rpm --import "$_zt_gpg" >/dev/null 2>&1 || true
                if [ -f "$_zt_repo" ]; then
                    backup_file "$_zt_repo"
                else
                    ZEROTIER_FILES_CREATED="${ZEROTIER_FILES_CREATED:+$ZEROTIER_FILES_CREATED }$_zt_repo"
                fi
                cat > "$_zt_repo" << EOF
[zerotier]
name=ZeroTier
baseurl=${_zt_base}
enabled=1
gpgcheck=1
gpgkey=file://${_zt_gpg}
EOF
                _zt_repo_ok=1
            fi
        fi
        rm -f "$_zt_tmp"
        if [ "$_zt_repo_ok" = 1 ]; then
            info zt_installing
            pkg_install zerotier-one >/dev/null 2>&1 || true
        else
            warn zt_repo_failed
        fi
    fi
    if ! command -v zerotier-cli >/dev/null 2>&1; then
        warn zt_install_failed
    else
        ZEROTIER_INSTALLED=1
        if systemctl cat zerotier-one.service >/dev/null 2>&1; then
            systemctl enable --now zerotier-one >/dev/null 2>&1 || true
        fi
        sleep 2
        ok zt_installed "$(zerotier-cli info 2>/dev/null | head -n 1 || echo ok)"
        if systemctl is-active --quiet zerotier-one 2>/dev/null; then
            ok zt_service_running
        else
            warn zt_service_not_running
        fi
        if [ -z "$ZEROTIER_NETWORK_ID" ]; then
            info zt_no_network
        else
            if zerotier-cli join "$ZEROTIER_NETWORK_ID" >/dev/null 2>&1; then
                ZEROTIER_JOINED=1
                ok zt_joined "$ZEROTIER_NETWORK_ID"
            else
                warn zt_join_failed "$ZEROTIER_NETWORK_ID"
            fi
        fi
    fi
fi

# =============================================================================
# Итог
# =============================================================================
write_rollback_meta
LAST_STEP="$(t step_summary)"
echo ""
printf '%s━━━ %s ━━━%s\n' "$C_BOLD$C_CYAN" "$(t sum_title)" "$C_RESET"
_KV_WIDTH_SAVED="${KV_WIDTH:-}"
KV_WIDTH=0
for _k in label_host label_ssh_port label_login label_password_sudo label_root_login \
          label_root_password_console label_backups sum_access sum_2fa_label sum_firewall \
          sum_netbird sum_netbird_ports sum_cloudflare sum_tailscale sum_zerotier sum_os_update; do
    _kw="$(display_width "$(t "$_k")")"
    if [ "$_kw" -gt "$KV_WIDTH" ]; then
        KV_WIDTH="$_kw"
    fi
done
KV_WIDTH=$((KV_WIDTH + 2))
kv label_host "$(hostname)"
kv label_ssh_port "$NEW_SSH_PORT"
kv label_login "$NEW_USER_NAME"
kv label_password_sudo "${USER_PASSWORD:-$(t value_unchanged)}"
kv label_root_login "root"
kv label_root_password_console "${ROOT_PASSWORD:-$(t value_unchanged)}"
kv label_backups "$BACKUP_DIR"
if [ "$ENABLE_2FA" = "y" ] && [ "$TFA_OK" = 1 ]; then
    kv sum_access "$(t sum_mode_key_otp)"
    kv sum_2fa_label "$(t sum_2fa_on)"
elif [ "$ENABLE_2FA" = "y" ]; then
    kv sum_access "$(t sum_mode_key_only)"
    kv sum_2fa_label "$(t sum_2fa_not_set)"
else
    kv sum_access "$(t sum_mode_key_only)"
    kv sum_2fa_label "$(t sum_2fa_off)"
fi
kv sum_firewall "${FIREWALL:-$(t sum_not_configured)}"
if [ "$ENABLE_NETBIRD" = "y" ]; then
    kv sum_netbird "$(t sum_installed)"
    kv sum_netbird_ports "$NETBIRD_PORTS_LIST"
    if [ -z "$NETBIRD_SETUP_KEY" ]; then note sum_run_netbird; fi
fi
if [ "$ENABLE_CLOUDFLARE" = "y" ]; then
    if [ "$CLOUDFLARE_INSTALLED" = 1 ]; then
        kv sum_cloudflare "$(t sum_installed)"
    else
        kv sum_cloudflare "$(t status_error)"
    fi
fi
if [ "$ENABLE_TAILSCALE" = "y" ]; then
    if [ "$TAILSCALE_INSTALLED" = 1 ]; then
        kv sum_tailscale "$(t sum_installed)"
    else
        kv sum_tailscale "$(t status_error)"
    fi
fi
if [ "$ENABLE_ZEROTIER" = "y" ]; then
    if [ "$ZEROTIER_INSTALLED" = 1 ]; then
        kv sum_zerotier "$(t sum_installed)"
    else
        kv sum_zerotier "$(t status_error)"
    fi
fi
kv sum_os_update "$(t "status_$UPGRADE_STATUS")"
KV_WIDTH="$_KV_WIDTH_SAVED"
if [ "$NEED_REBOOT" = 1 ]; then
    warn sum_reboot_needed
fi
echo ""
printf '  %s%s:%s %s\n' "$C_DIM" "$(t sum_connect)" "$C_RESET" "$(t final_ssh_cmd "$NEW_SSH_PORT" "$NEW_USER_NAME")"
echo ""
if [ "$ENABLE_NETBIRD" = "y" ]; then
    msg sum_provider_fw
    printf '    %s/tcp, %s\n' "$NEW_SSH_PORT" "$NETBIRD_PORTS_LIST"
else
    msg sum_provider_fw
    printf '    %s/tcp\n' "$NEW_SSH_PORT"
fi
CREDS_SHOWN=1
save_credentials
save_state

# =============================================================================
# Автопроверка доступа, отчёт, финальная проверка
# =============================================================================
auto_verify_access
write_report

if [ "$AUTO_CHECK_OK" = 1 ]; then
    echo ""
    ok final_auto_ok
    if [ "$NEED_REBOOT" = 1 ]; then
        warn final_can_reboot
    fi
else
    echo ""
    printf '\n%s━━━ %s ━━━%s\n' "$C_BOLD$C_YELLOW" "$(t final_title)" "$C_RESET"
    msg final_open_new
    printf '    %s%s%s\n' "$C_BOLD" "$(t final_ssh_cmd "$NEW_SSH_PORT" "$NEW_USER_NAME")" "$C_RESET"
    if [ "$TFA_OK" = 1 ]; then
        msg final_expect_code
    fi
    msg final_then_sudo
    msg final_check_root
    echo ""
    prompt final_prompt
    ask INPUT_CHECK
    case "${INPUT_CHECK,,}" in
        n|no|н|нет|not|否|不)
            rollback_ssh
            echo ""
            warn final_rollback_done
            warn final_passwords_remain
            ;;
        *)
            ok final_confirmed
            if [ "$NEED_REBOOT" = 1 ]; then
                warn final_can_reboot
            fi
            ;;
    esac
fi

echo ""
if build_secrets_archive; then
    serve_secrets_archive || true
fi
echo ""
printf '%s>>>%s %s\n' "$C_GREEN" "$C_RESET" "$(t final_all_done "$(hostname)")"
printf '%s>>>%s %s\n' "$C_GREEN" "$C_RESET" "$(t final_script_done "$SCRIPT_VERSION")"

# Удалить локальную копию скрипта
SCRIPT_PATH=""
if [ -n "${BASH_SOURCE[0]}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)/$(basename "${BASH_SOURCE[0]}")"
elif [ -n "$0" ] && [ "$0" != "bash" ] && [ -f "$0" ]; then
    SCRIPT_PATH="$(cd "$(dirname "$0")" 2>/dev/null && pwd)/$(basename "$0")"
fi
if [ -z "${DSS_KEEP_SCRIPT:-}" ] && [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ] && [ -w "$SCRIPT_PATH" ]; then
    rm -f "$SCRIPT_PATH"
    ok script_removed
fi
exit 0
