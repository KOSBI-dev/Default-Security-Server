#!/bin/bash
# =============================================================================
# Готовый скрипт по гайду How-To-Secure-A-Linux-Server.
# Запуск ТОЛЬКО на целевом Linux-сервере: sudo bash dss.sh
# Если падает с "command not found" — на сервере выполни: sed -i 's/\r$//' dss.sh
# Репозиторий: https://github.com/KOSBI-dev/Default-Security-Server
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

set -e
set -E
[ -n "${DEBUG:-}" ] && set -x

# =============================================================================
# Глобальные переменные
# =============================================================================
SCRIPT_VERSION="v6.6.2"
LAST_STEP="Preparation"
TS="$(date +%Y%m%d%H%M%S)"
BACKUP_DIR="/root/dss-backup-$TS"
SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_CONFIG_D="/etc/ssh/sshd_config.d"
PAM_SSHD="/etc/pam.d/sshd"
SUDOERS_FILE="/etc/sudoers.d/99-sudousers"
TOTAL_STEPS=13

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
SSHD_KEYS="port allowgroups allowusers permitrootlogin passwordauthentication pubkeyauthentication permitemptypasswords hostkey kexalgorithms ciphers macs loglevel x11forwarding allowtcpforwarding allowagentforwarding allowstreamlocalforwarding gatewayports permittunnel permituserenvironment ignorerhosts hostbasedauthentication kerberosauthentication gssapiauthentication logingracetime maxstartups maxauthtries clientaliveinterval clientalivecountmax usepam challengeresponseauthentication kbdinteractiveauthentication authenticationmethods"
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
        MSG[prompt_netbird]='Устанавливать NetBird? (y/n) [n]: '
        MSG[prompt_netbird_key]='Setup key NetBird (Enter — только установить, без netbird up): '
        MSG[err_port_range]='NEW_SSH_PORT должен быть числом 1024–65535'
        MSG[err_port_busy]='Порт %s уже занят другим процессом'
        MSG[err_no_free_port]='Не удалось подобрать свободный порт'
        MSG[summary_selected]='Пользователь: %s, порт SSH: %s, 2FA: %s, NetBird: %s'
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
        MSG[installing_oathtool]='Устанавливаю oathtool (проверка OTP-кода)...'
        MSG[oathtool_present]='oathtool есть'
        MSG[oathtool_missing]='oathtool не установился — код 2FA не будет проверяться перед включением'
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
        MSG[ga_error]='google-authenticator завершился с ошибкой'
        MSG[ga_file_missing]='Файл %s не создан'
        MSG[oathtool_missing_tfa]='oathtool нет — код не проверяю, считаю 2FA настроенной'
        MSG[prompt_otp]='Введи текущий 6-значный код из приложения для проверки: '
        MSG[otp_ok]='Код верный'
        MSG[otp_wrong]='Код неверный. Проверь время на телефоне и сервере (timedatectl). Создаю заново...'
        MSG[otp_wrong_hint]='(удали старую запись этого сервера в приложении перед новым сканированием)'
        MSG[tfa_mandatory]='2FA обязательна (nullok убран из %s)'
        MSG[tfa_nullok_remove_failed]='Не удалось убрать nullok — проверь %s вручную'
        MSG[tfa_not_configured_title]='2FA НЕ НАСТРОЕНА — сейчас вход ТОЛЬКО ПО КЛЮЧУ'
        MSG[tfa_fix_manually]='Исправь вручную:'
        MSG[tfa_fix_cmd1]='sudo -H -u %s google-authenticator -t -d -f -r 3 -R 30 -w 17'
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
        MSG[script_removed]='Локальная копия скрипта удалена.'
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
        MSG[prompt_netbird]='Install NetBird? (y/n) [n]: '
        MSG[prompt_netbird_key]='NetBird setup key (Enter — install only, no netbird up): '
        MSG[err_port_range]='NEW_SSH_PORT must be a number 1024–65535'
        MSG[err_port_busy]='Port %s is already in use'
        MSG[err_no_free_port]='Could not find a free port'
        MSG[summary_selected]='User: %s, SSH port: %s, 2FA: %s, NetBird: %s'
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
        MSG[installing_oathtool]='Installing oathtool (OTP verification)...'
        MSG[oathtool_present]='oathtool is available'
        MSG[oathtool_missing]='oathtool failed to install — 2FA code will not be verified before enabling'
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
        MSG[ga_error]='google-authenticator exited with an error'
        MSG[ga_file_missing]='File %s was not created'
        MSG[oathtool_missing_tfa]='oathtool not available — code not verified, assuming 2FA is configured'
        MSG[prompt_otp]='Enter the current 6-digit code from the app to verify: '
        MSG[otp_ok]='Code is correct'
        MSG[otp_wrong]='Wrong code. Check time on phone and server (timedatectl). Regenerating...'
        MSG[otp_wrong_hint]='(delete the old server entry in your app before scanning again)'
        MSG[tfa_mandatory]='2FA is mandatory (nullok removed from %s)'
        MSG[tfa_nullok_remove_failed]='Failed to remove nullok — check %s manually'
        MSG[tfa_not_configured_title]='2FA IS NOT CONFIGURED — login is KEY-ONLY now'
        MSG[tfa_fix_manually]='Fix manually:'
        MSG[tfa_fix_cmd1]='sudo -H -u %s google-authenticator -t -d -f -r 3 -R 30 -w 17'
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
        MSG[script_removed]='Local copy of the script removed.'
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
        MSG[prompt_netbird]='是否安装 NetBird？(y/n) [n]：'
        MSG[prompt_netbird_key]='NetBird Setup Key（回车 — 仅安装，不执行 netbird up）：'
        MSG[err_port_range]='NEW_SSH_PORT 必须是 1024–65535 之间的数字'
        MSG[err_port_busy]='端口 %s 已被其他进程占用'
        MSG[err_no_free_port]='无法找到空闲端口'
        MSG[summary_selected]='用户：%s，SSH 端口：%s，2FA：%s，NetBird：%s'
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
        MSG[installing_oathtool]='正在安装 oathtool（用于验证 OTP 验证码）...'
        MSG[oathtool_present]='oathtool 可用'
        MSG[oathtool_missing]='oathtool 安装失败 — 启用前不会验证 2FA 验证码'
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
        MSG[ga_error]='google-authenticator 执行出错'
        MSG[ga_file_missing]='文件 %s 未创建'
        MSG[oathtool_missing_tfa]='没有 oathtool — 不验证验证码，视为 2FA 已配置'
        MSG[prompt_otp]='请输入应用中的当前 6 位验证码以确认：'
        MSG[otp_ok]='验证码正确'
        MSG[otp_wrong]='验证码错误。请检查手机和服务器时间（timedatectl）。正在重新生成...'
        MSG[otp_wrong_hint]='（重新扫描前请在应用中删除该服务器的旧条目）'
        MSG[tfa_mandatory]='2FA 已设为强制（已从 %s 移除 nullok）'
        MSG[tfa_nullok_remove_failed]='未能移除 nullok — 请手动检查 %s'
        MSG[tfa_not_configured_title]='2FA 未配置 — 当前仅允许密钥登录'
        MSG[tfa_fix_manually]='请手动修复：'
        MSG[tfa_fix_cmd1]='sudo -H -u %s google-authenticator -t -d -f -r 3 -R 30 -w 17'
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
        MSG[script_removed]='脚本的本地副本已删除。'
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
        printf '%s' "$fmt"
    fi
}

msg() {
    printf '%s\n' "$(t "$@")"
}

prompt() {
    printf '%s' "$(t "$@")"
}

heading() {
    printf '\n%s%s%s\n' "$C_BOLD" "$(t "$@")" "$C_RESET"
}

info() {
    printf '%s[*]%s %s\n' "$C_CYAN" "$C_RESET" "$(t "$@")"
}

ok() {
    printf '%s[+]%s %s\n' "$C_GREEN" "$C_RESET" "$(t "$@")"
}

warn() {
    printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$(t "$@")"
}

err() {
    printf '%s[✗]%s %s\n' "$C_RED" "$C_RESET" "$(t "$@")"
}

note() {
    printf '    %s\n' "$(t "$@")"
}

ok_i() {
    printf '    %s[+]%s %s\n' "$C_GREEN" "$C_RESET" "$(t "$@")"
}

warn_i() {
    printf '    %s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$(t "$@")"
}

kv() {
    printf '  %s%-26s%s %s\n' "$C_DIM" "$(t "$1")" "$C_RESET" "$2"
}

banner() {
    printf '\n%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$C_CYAN" "$C_RESET"
    printf '  %s%s%s\n' "$C_BOLD" "$(t app_title "$SCRIPT_VERSION")" "$C_RESET"
    printf '  %s\n' "$(t banner_tagline)"
    printf '  %s%s%s: %s\n' "$C_DIM" "$(t label_host)" "$C_RESET" "$(hostname)"
    printf '%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n\n' "$C_CYAN" "$C_RESET"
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

# =============================================================================
# Функции
# =============================================================================

# Заголовок шага с прогрессом + запоминание для сообщений об ошибке
step() {
    local num="$1" key="$2" title
    title="$(t "$key")"
    LAST_STEP="$title"
    printf '\n%s━━━ [%02d/%02d] %s ━━━%s\n' "$C_BOLD$C_GREEN" "$num" "$TOTAL_STEPS" "$title" "$C_RESET"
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

# Откат конфигурации SSH/PAM/socket к исходному состоянию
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
#  - удаляем временную копию скрипта, созданную при перезапуске через pipe
on_exit() {
    local rc=$?
    trap - ERR
    if [ "$rc" -ne 0 ] && [ "$SSH_CHANGED" = 1 ] && [ "$SSH_APPLIED_OK" != 1 ]; then
        rollback_ssh
    fi
    emergency_creds
    if [ "${DSS_REEXEC:-}" = 1 ] && [ -z "${DSS_KEEP_SCRIPT:-}" ]; then
        case "${BASH_SOURCE[0]:-}" in
            /tmp/dss.*.sh) rm -f "${BASH_SOURCE[0]}" 2>/dev/null || true ;;
        esac
    fi
}

trap on_error ERR
trap on_exit EXIT

# Всегда читаем с TTY
ask() {
    local _v=""
    if [ -c /dev/tty ] && [ -r /dev/tty ]; then
        # readline (-e): Backspace/Delete/стрелки работают корректно,
        # даже если терминал шлёт ^H вместо ^?
        read -e -r _v </dev/tty || _v=""
    elif [ -t 0 ]; then
        read -e -r _v || _v=""
    else
        echo "[!] No TTY / Нет TTY / 没有 TTY: sudo bash dss.sh (not via pipe / не через pipe / 不要通过管道)"
        exit 1
    fi
    printf -v "$1" '%s' "$_v"
}

# Выбор языка (1/2/3 или DSS_LANG=ru|en|zh)
choose_language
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

if ! command -v useradd &>/dev/null || ! command -v groupadd &>/dev/null; then
    err err_usergroup
    exit 1
fi

if ! command -v systemctl &>/dev/null; then
    err err_systemd
    exit 1
fi

banner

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

prompt prompt_user
ask INPUT_USER
NEW_USER_NAME="${INPUT_USER:-userssh}"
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

prompt prompt_2fa
ask INPUT_2FA
case "${INPUT_2FA,,}" in
    n|no) ENABLE_2FA="n" ;;
    *)    ENABLE_2FA="y" ;;
esac

prompt prompt_netbird
ask INPUT_NETBIRD
case "${INPUT_NETBIRD,,}" in
    y|yes) ENABLE_NETBIRD="y" ;;
    *)     ENABLE_NETBIRD="n" ;;
esac

NETBIRD_SETUP_KEY=""
if [ "$ENABLE_NETBIRD" = "y" ]; then
    prompt prompt_netbird_key
    ask NETBIRD_SETUP_KEY
    NETBIRD_SETUP_KEY="${NETBIRD_SETUP_KEY// /}"
fi

PUBKEY="${1:-${PUBKEY:-}}"

if [ -n "$NEW_SSH_PORT" ]; then
    if ! [[ "$NEW_SSH_PORT" =~ ^[0-9]+$ ]] || [ "$NEW_SSH_PORT" -lt 1024 ] || [ "$NEW_SSH_PORT" -gt 65535 ]; then
        err err_port_range
        exit 1
    fi
    if port_listening "$NEW_SSH_PORT"; then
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

ok summary_selected "$NEW_USER_NAME" "$NEW_SSH_PORT" "$ENABLE_2FA" "$ENABLE_NETBIRD"
if [ "$ENABLE_NETBIRD" = "y" ]; then
    ok netbird_ports_open "$NETBIRD_PORTS_LIST"
    if [ "${NETBIRD_OPEN_WEB:-0}" != "1" ]; then
        note netbird_ports_note
    fi
fi
ok root_password_will_change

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
    if ! command -v oathtool &>/dev/null; then
        info installing_oathtool
        pkg_install oathtool >/dev/null 2>&1 || true
    fi
    if command -v oathtool &>/dev/null; then
        ok oathtool_present
    else
        warn oathtool_missing
    fi
    # Время должно быть синхронизировано, иначе коды OTP будут неверными
    if command -v timedatectl &>/dev/null; then
        timedatectl set-ntp true >/dev/null 2>&1 || true
        if timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -qi yes; then
            ok ntp_synced
        else
            warn ntp_not_synced
        fi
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

_up="$(gen_password)"
_rp="$(gen_password)"
_tries=0
while [ "$_rp" = "$_up" ] && [ "$_tries" -lt 5 ]; do
    _rp="$(gen_password)"
    _tries=$((_tries + 1))
done
if [ "${#_up}" -ne 16 ] || [ "${#_rp}" -ne 16 ] || [ "$_rp" = "$_up" ]; then
    err err_passwords_gen
    exit 1
fi

if id "$NEW_USER_NAME" &>/dev/null; then
    info user_exists_updating "$NEW_USER_NAME"
    usermod -aG sshusers,sudousers "$NEW_USER_NAME"
    echo "${NEW_USER_NAME}:${_up}" | chpasswd
    USER_PASSWORD="$_up"
    ok user_groups_updated
else
    info creating_user "$NEW_USER_NAME"
    useradd -m -s /bin/bash -g sshusers -G sshusers,sudousers "$NEW_USER_NAME"
    echo "${NEW_USER_NAME}:${_up}" | chpasswd
    USER_PASSWORD="$_up"
    ok user_created
fi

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
unset _up _rp
if [ "$_xtrace_was" = 1 ]; then set -x; fi
note shadow_backed_up "$BACKUP_DIR/shadow.orig"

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
if [ -z "$PUBKEY" ]; then
    info prompt_pubkey
    ask PUBKEY
fi
PUBKEY="${PUBKEY//$'\r'/}"
if [ -z "$PUBKEY" ]; then
    err pubkey_empty
    exit 1
fi
case "$PUBKEY" in
    *$'\n'*)
        err pubkey_multiline
        exit 1
        ;;
esac
if printf '%s' "$PUBKEY" | grep -q "PRIVATE KEY"; then
    err pubkey_private
    exit 1
fi
case "${PUBKEY%% *}" in
    ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com|ssh-dss)
        ;;
    *)
        err pubkey_unknown_type "${PUBKEY%% *}"
        note pubkey_expected_format
        exit 1
        ;;
esac
_kt="$(mktemp)"
printf '%s\n' "$PUBKEY" > "$_kt"
if ! ssh-keygen -l -f "$_kt" >/dev/null 2>&1; then
    rm -f "$_kt"
    err pubkey_invalid
    exit 1
fi
ok pubkey_valid "$(ssh-keygen -l -f "$_kt" 2>/dev/null)"
rm -f "$_kt"

USER_HOME="$(getent passwd "$NEW_USER_NAME" | cut -d: -f6)"
USER_GROUP="$(id -gn "$NEW_USER_NAME" 2>/dev/null || echo sshusers)"
mkdir -p "${USER_HOME}/.ssh"
touch "${USER_HOME}/.ssh/authorized_keys"
if grep -qxF "$PUBKEY" "${USER_HOME}/.ssh/authorized_keys"; then
    ok pubkey_already_present
else
    printf '%s\n' "$PUBKEY" >> "${USER_HOME}/.ssh/authorized_keys"
    ok pubkey_written "${USER_HOME}/.ssh/authorized_keys"
fi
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

KEX_WANT="mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256"
KEX_FALLBACK="curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256"
CIPHERS_WANT="chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
MACS_WANT="hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256"
KEX="$(filter_algos kex "$KEX_WANT" "$KEX_FALLBACK")"
CIPHERS="$(filter_algos cipher "$CIPHERS_WANT" "$CIPHERS_WANT")"
MACS="$(filter_algos mac "$MACS_WANT" "$MACS_WANT")"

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
            if semanage port -a -t ssh_port_t -p tcp "$NEW_SSH_PORT" 2>/dev/null || semanage port -m -t ssh_port_t -p tcp "$NEW_SSH_PORT" 2>/dev/null; then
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
if systemctl is-active --quiet firewalld 2>/dev/null; then
    FIREWALL="firewalld"
    info firewalld_active
    firewall-cmd --permanent --add-port="$NEW_SSH_PORT/tcp"
    if [ "$ENABLE_NETBIRD" = "y" ]; then
        for _r in "${NETBIRD_PORTS[@]}"; do
            _nb_port="${_r%%:*}"
            _nb_cmt="${_r#*:}"
            firewall-cmd --permanent --add-port="$_nb_port" >/dev/null
            ok firewalld_opened "$_nb_port" "$_nb_cmt"
        done
    fi
    firewall-cmd --reload
    ok firewalld_ssh_opened "$NEW_SSH_PORT"
else
    if ! command -v ufw &>/dev/null; then
        info installing_ufw
        if ! command -v apt-get &>/dev/null; then ensure_epel; fi
        pkg_install ufw || true
    fi
    if command -v ufw &>/dev/null; then
        FIREWALL="ufw"
        ufw default deny incoming
        ufw default allow outgoing
        ufw logging on
        ufw logging high
        ufw allow "$NEW_SSH_PORT/tcp" comment "SSH"
        if [ "$ENABLE_NETBIRD" = "y" ]; then
            info ufw_opening_netbird
            for _r in "${NETBIRD_PORTS[@]}"; do
                _nb_port="${_r%%:*}"
                _nb_cmt="${_r#*:}"
                ufw allow "$_nb_port" comment "$_nb_cmt"
            done
        fi
        if ufw status 2>/dev/null | grep -q "Status: active"; then
            ok ufw_already_active
        else
            ufw --force enable
            ok ufw_enabled
        fi
        if ufw status 2>/dev/null | grep -qE "^${NEW_SSH_PORT}/tcp[[:space:]]+ALLOW"; then
            ok ufw_ssh_rule_ok "$NEW_SSH_PORT"
        else
            warn ufw_ssh_rule_missing "$NEW_SSH_PORT"
            ufw --force disable || true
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
    if [ "$FIREWALL" = "ufw" ]; then
        command -v ipset &>/dev/null || pkg_install ipset >/dev/null 2>&1 || true
        if command -v ipset &>/dev/null; then
            F2B_BANACTION="iptables-ipset-proto6-allports"
        else
            warn ipset_fallback
            F2B_BANACTION="iptables-allports"
        fi
    elif [ "$FIREWALL" = "firewalld" ]; then
        F2B_BANACTION="firewallcmd-allports"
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
    else
        SSHD_SRC="logpath = %(sshd_log)s"
        ALLPORTS_SRC="logpath = /var/log/ufw.log"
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
    prompt prompt_ignoreip
    ask INPUT_IGNOREIP
    INPUT_IGNOREIP="${INPUT_IGNOREIP//,/ }"
    INPUT_IGNOREIP="$(printf '%s' "$INPUT_IGNOREIP" | tr -cd '0-9A-Fa-f.:/ ' || true)"
    read -ra _ign_arr <<< "$INPUT_IGNOREIP"
    INPUT_IGNOREIP="${_ign_arr[*]}"
    IGNOREIP="$IGNOREIP_BASE${INPUT_IGNOREIP:+ $INPUT_IGNOREIP}"
    ok ignoreip_set "$IGNOREIP"

    F2B_HAD_JAIL=0
    if [ -f /etc/fail2ban/jail.local ]; then
        cp -a /etc/fail2ban/jail.local "$BACKUP_DIR/jail.local.orig"
        F2B_HAD_JAIL=1
    fi
    ALLPORTS_ENABLED="false"
    if [ "$FIREWALL" = "ufw" ]; then ALLPORTS_ENABLED="true"; fi

    cat > /etc/fail2ban/jail.local << EOF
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
EOF

    if fail2ban-client -t >/dev/null 2>&1; then
        ok f2b_valid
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
        if [ "$F2B_HAD_JAIL" = 1 ]; then
            cp -a "$BACKUP_DIR/jail.local.orig" /etc/fail2ban/jail.local
            warn f2b_restored_old
        else
            rm -f /etc/fail2ban/jail.local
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
        if ! sudo -H -u "$NEW_USER_NAME" google-authenticator -t -d -f -r 3 -R 30 -w 17 -s "$GA_FILE"; then
            err ga_error
            continue
        fi
        if [ ! -s "$GA_FILE" ]; then
            err ga_file_missing "$GA_FILE"
            continue
        fi
        if ! command -v oathtool &>/dev/null; then
            warn oathtool_missing_tfa
            TFA_OK=1
            break
        fi
        _secret="$(head -n 1 "$GA_FILE")"
        echo ""
        prompt prompt_otp
        ask _otp
        _otp="${_otp//[^0-9]/}"
        if [ -n "$_otp" ] && oathtool --totp -b -w 4 "$_secret" "$_otp" >/dev/null 2>&1; then
            ok otp_ok
            TFA_OK=1
            break
        fi
        warn otp_wrong
        note otp_wrong_hint
    done
    unset _secret _otp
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
            if SKIP_UI_APP=true sh "$_nb_installer" >"$_nb_log" 2>&1; then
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
        systemctl enable --now netbird >/dev/null 2>&1 || netbird service start >/dev/null 2>&1 || true
        if systemctl is-active --quiet netbird; then
            ok netbird_service_running
        else
            warn netbird_service_not_running
        fi
        if [ -n "$NETBIRD_SETUP_KEY" ]; then
            if netbird up --setup-key "$NETBIRD_SETUP_KEY"; then
                ok netbird_connected
            else
                warn netbird_up_failed
            fi
        else
            info netbird_no_key
        fi
    fi
fi

# =============================================================================
# Итог
# =============================================================================
LAST_STEP="$(t step_summary)"
echo ""
printf '%s━━━ %s ━━━%s\n' "$C_BOLD$C_CYAN" "$(t sum_title)" "$C_RESET"
kv label_host "$(hostname)"
kv label_ssh_port "$NEW_SSH_PORT"
kv label_login "$NEW_USER_NAME"
kv label_password_sudo "$USER_PASSWORD"
kv label_root_login "root"
kv label_root_password_console "$ROOT_PASSWORD"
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
else
    kv sum_netbird "$(t sum_no)"
fi
kv sum_os_update "$(t "status_$UPGRADE_STATUS")"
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

# =============================================================================
# Финальная проверка входа с возможностью отката
# =============================================================================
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
