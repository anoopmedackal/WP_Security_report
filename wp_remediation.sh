#!/bin/bash
# =============================================================================
#  WordPress Malware Remediation Script — Multi-User Edition
#  Scans, verifies, and remediates WordPress installations under cPanel accounts
#  Supports: cPanel, DirectAdmin, Plesk, InterWorx, CyberPanel, VestaCP/HestiaCP
#            and plain Linux (no panel)
# =============================================================================

# ── Color Palette ─────────────────────────────────────────────────────────────
RESET="\e[0m"
BOLD="\e[1m"
DIM="\e[2m"

C_WHITE="\e[97m"
C_CYAN="\e[96m"
C_BLUE="\e[94m"
C_GREEN="\e[92m"
C_YELLOW="\e[93m"
C_RED="\e[91m"
C_MAGENTA="\e[95m"
C_ORANGE="\e[38;5;214m"
C_GRAY="\e[38;5;245m"

BG_BLUE="\e[44m"
BG_DARK="\e[48;5;235m"

# ── Report File Setup ──────────────────────────────────────────────────────────
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
REPORT_DIR="/root/wp_remediation_reports"
mkdir -p "$REPORT_DIR"
REPORT_FILE="$REPORT_DIR/wp_report_${TIMESTAMP}.txt"
HTML_FILE="$REPORT_DIR/wp_report_${TIMESTAMP}.html"
ANSI_LOG=$(mktemp)

# ── Tee: terminal  +  plain txt (ANSI stripped)  +  raw ANSI log for HTML ─────
# Save the real terminal stdout as fd 3 so _drain_and_build can restore it
# before reading ANSI_LOG. Without this the EXIT trap fires while stdout is
# still the tee pipeline — its subshells haven't flushed yet, leaving
# ANSI_LOG empty when Python reads it.
exec 3>&1
exec > >(tee \
    >(sed 's/\x1b\[[0-9;]*m//g' >> "$REPORT_FILE") \
    >(cat >> "$ANSI_LOG") \
) 2>&1

# Cleanup: drain pipeline then build HTML
trap '_drain_and_build; rm -f "$ANSI_LOG" "$_SITE_COUNT_FILE"' EXIT

_drain_and_build() {
    # Restore stdout to the real terminal — this sends EOF to the tee
    # pipeline subshells, causing them to flush and exit cleanly.
    # _build_html output must NOT flow back into ANSI_LOG.
    exec 1>&3 2>&3
    exec 3>&-
    # Wait for all pipeline background jobs to finish draining
    wait
    _build_html
}

# ── HTML Builder — called after stdout is restored and pipeline has drained ───
_build_html() {
    local gen_time
    gen_time=$(date '+%Y-%m-%d %H:%M:%S')

    # Write HTML header
    cat > "$HTML_FILE" << HTMLHEAD
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>WP Remediation Report — ${gen_time}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:ital,wght@0,300;0,400;0,700;1,400&family=Inter:wght@400;500;600;700&display=swap');

  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  body {
    background: #0d1117;
    color: #c9d1d9;
    font-family: 'JetBrains Mono', 'Courier New', monospace;
    font-size: 13.5px;
    line-height: 1.75;
  }

  .page-wrap {
    max-width: 1140px;
    margin: 0 auto;
    padding: 36px 28px 80px;
  }

  /* ── Top header bar ── */
  .report-header {
    background: linear-gradient(135deg, #1a2332 0%, #161b22 100%);
    border: 1px solid #30363d;
    border-radius: 12px;
    padding: 24px 28px;
    margin-bottom: 28px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
  }
  .report-header-left h1 {
    font-family: 'Inter', sans-serif;
    font-size: 18px;
    font-weight: 700;
    color: #f0f6fc;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .report-header-left h1 .shield { font-size: 22px; }
  .report-header-left p {
    font-family: 'Inter', sans-serif;
    font-size: 12px;
    color: #8b949e;
    margin-top: 4px;
  }
  .report-header-right {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 6px;
  }
  .badge {
    font-family: 'Inter', sans-serif;
    font-size: 11px;
    font-weight: 500;
    background: #21262d;
    border: 1px solid #30363d;
    border-radius: 20px;
    padding: 4px 14px;
    color: #8b949e;
    white-space: nowrap;
  }
  .badge.ok    { background:#122312; border-color:#238636; color:#3fb950; }
  .badge.warn  { background:#2d1e00; border-color:#9e6a03; color:#e3b341; }
  .badge.info  { background:#0c2a45; border-color:#1f6feb; color:#58a6ff; }

  /* ── Terminal block ── */
  .terminal-wrap {
    background: #161b22;
    border: 1px solid #21262d;
    border-radius: 12px;
    overflow: hidden;
  }
  .terminal-titlebar {
    background: #21262d;
    border-bottom: 1px solid #30363d;
    padding: 10px 16px;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .dot { width:12px; height:12px; border-radius:50%; display:inline-block; }
  .dot-red    { background:#f85149; }
  .dot-yellow { background:#e3b341; }
  .dot-green  { background:#3fb950; }
  .terminal-label {
    font-family: 'Inter', sans-serif;
    font-size: 11px;
    color: #8b949e;
    margin-left: 6px;
  }
  pre {
    padding: 24px 28px;
    white-space: pre-wrap;
    word-break: break-word;
    line-height: 1.78;
    tab-size: 4;
  }

  /* ── ANSI color classes ── */
  .b  { font-weight: 700; }
  .d  { opacity: 0.5; }
  .fw { color: #f0f6fc; }
  .fc { color: #39d5e0; }
  .fb { color: #58a6ff; }
  .fg { color: #3fb950; }
  .fy { color: #e3b341; }
  .fr { color: #f85149; }
  .fm { color: #bc8cff; }
  .fo { color: #f0883e; }
  .fz { color: #8b949e; }
  .bgb { background:#1f3a5c; border-radius:3px; padding:1px 5px; }
  .bgd { background:#1c2128; border-radius:3px; padding:1px 5px; }

  /* ── Footer ── */
  .footer {
    margin-top: 32px;
    text-align: center;
    font-family: 'Inter', sans-serif;
    font-size: 11px;
    color: #484f58;
  }

  /* Scrollbar */
  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-track { background: #0d1117; }
  ::-webkit-scrollbar-thumb { background: #30363d; border-radius: 4px; }
  ::-webkit-scrollbar-thumb:hover { background: #484f58; }
</style>
</head>
<body>
<div class="page-wrap">

  <div class="report-header">
    <div class="report-header-left">
      <h1><span class="shield">🛡</span> WordPress Remediation Report</h1>
      <p>Automated malware scan &amp; remediation — Multi-User Edition</p>
    </div>
    <div class="report-header-right">
      <span class="badge info">Generated: ${gen_time}</span>
      <span class="badge">Report: wp_report_${TIMESTAMP}.html</span>
    </div>
  </div>

  <div class="terminal-wrap">
    <div class="terminal-titlebar">
      <span class="dot dot-red"></span>
      <span class="dot dot-yellow"></span>
      <span class="dot dot-green"></span>
      <span class="terminal-label">bash — wp_remediation.sh</span>
    </div>
    <pre>
HTMLHEAD


    # ── ANSI → HTML conversion via Python3 ──────────────────────────────────
    # FIX 1: Write the converter to a temp file instead of using a heredoc
    #         on the same command as >>. Bash competing for stdin in that form
    #         (python3 - arg >> file << HEREDOC) silently drops the script
    #         body on some environments, producing zero output — exactly the
    #         "header only" symptom seen with large user lists.
    #
    # FIX 2: Process ANSI_LOG line-by-line instead of f.read() + one giant
    #         string. For large multi-user runs the log can be many MB;
    #         reading it all at once + building one huge converted string can
    #         exhaust RAM and get OOM-killed, again leaving the HTML empty.
    local _py_conv
    _py_conv=$(mktemp /tmp/wp_ansi_conv_XXXXXX.py)
    cat > "$_py_conv" << 'INNEREOF'
import sys, re, html as htmllib, io

CODE_MAP = {
    '1':        'b',
    '2':        'd',
    '97':       'fw',
    '96':       'fc',
    '94':       'fb',
    '92':       'fg',
    '93':       'fy',
    '91':       'fr',
    '95':       'fm',
    '38;5;214': 'fo',
    '38;5;245': 'fz',
    '44':       'bgb',
    '48;5;235': 'bgd',
}

ESC_RE = re.compile(r'\[([0-9;]+)m')

def convert_line(text, depth):
    """Convert one line; carry open-span depth across lines."""
    out = []
    last = 0
    for m in ESC_RE.finditer(text):
        out.append(htmllib.escape(text[last:m.start()]))
        code = m.group(1)
        if code == '0':
            out.append('</span>' * depth)
            depth = 0
        else:
            cls = CODE_MAP.get(code)
            if cls:
                out.append(f'<span class="{cls}">')
                depth += 1
        last = m.end()
    out.append(htmllib.escape(text[last:]))
    return ''.join(out), depth

out = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', write_through=False)
depth = 0
with open(sys.argv[1], 'r', errors='replace', buffering=65536) as f:
    for line in f:
        converted, depth = convert_line(line, depth)
        out.write(converted)
out.flush()
INNEREOF

    python3 "$_py_conv" "$ANSI_LOG" >> "$HTML_FILE"
    local _py_exit=$?
    rm -f "$_py_conv"
    [[ $_py_exit -ne 0 ]] && \
        echo "<!-- wp_remediation: ANSI->HTML conversion failed (exit ${_py_exit}) -->" >> "$HTML_FILE"


    # ── Close HTML ────────────────────────────────────────────────────────────
    cat >> "$HTML_FILE" << HTMLFOOT
</pre>
  </div>

  <div class="footer">
    Generated by wp_remediation.sh &nbsp;•&nbsp; ${gen_time}
  </div>

</div>
</body>
</html>
HTMLFOOT
}

# ══════════════════════════════════════════════════════════════════════════════
#  PRINT HELPERS
# ══════════════════════════════════════════════════════════════════════════════

print_banner() {
    echo -e ""
    echo -e "${BOLD}${BG_BLUE}${C_WHITE}                                                                    ${RESET}"
    echo -e "${BOLD}${BG_BLUE}${C_WHITE}      WordPress Malware Remediation Script — Multi-User Edition      ${RESET}"
    echo -e "${BOLD}${BG_BLUE}${C_WHITE}                                                                    ${RESET}"
    echo -e "${DIM}${C_GRAY}  TXT Report : ${REPORT_FILE}${RESET}"
    echo -e "${DIM}${C_GRAY}  HTML Report: ${HTML_FILE}${RESET}"
    echo -e "${DIM}${C_GRAY}  Started    : $(date '+%Y-%m-%d %H:%M:%S')${RESET}"
    echo -e ""
}

print_section()    { echo -e "  ${BOLD}${C_CYAN}$1${RESET}${C_WHITE} $2${RESET}"; }
print_ok()         { echo -e "    ${C_GREEN}✔  ${RESET}$1"; }
print_warn()       { echo -e "    ${C_YELLOW}⚠  ${RESET}$1"; }
print_info()       { echo -e "    ${C_BLUE}ℹ  ${RESET}$1"; }
print_error()      { echo -e "    ${C_RED}✖  ${RESET}$1"; }
print_item()       { echo -e "    ${C_GRAY}•  ${RESET}$1"; }
print_action()     { echo -e "    ${C_MAGENTA}→  ${RESET}$1"; }

print_subheading() {
    echo -e ""
    echo -e "    ${BOLD}${C_YELLOW}$1${RESET}"
    echo -e "    ${C_GRAY}$(printf '·%.0s' {1..60})${RESET}"
}

print_user_header() {
    local user=$1
    echo -e ""
    echo -e "${BOLD}${C_ORANGE}╔══════════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${BOLD}${C_ORANGE}║  User: ${C_WHITE}${user}$(printf '%*s' $((59 - ${#user})) '')${C_ORANGE}║${RESET}"
    echo -e "${BOLD}${C_ORANGE}╚══════════════════════════════════════════════════════════════════╝${RESET}"
}

print_site_header() {
    echo -e ""
    echo -e "  ${BOLD}${BG_DARK}${C_CYAN}  ▌ Installation [$2/$3]: ${C_WHITE}$1  ${RESET}"
    echo -e "  ${C_GRAY}$(printf '─%.0s' {1..66})${RESET}"
}

print_user_summary() {
    echo -e ""
    echo -e "  ${C_GRAY}$(printf '─%.0s' {1..66})${RESET}"
    echo -e "  ${BOLD}${C_GREEN}✔  Finished scanning $2 installation(s) for user: ${C_WHITE}$1${RESET}"
}

print_final_summary() {
    echo -e ""
    echo -e "${BOLD}${C_ORANGE}╔══════════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${BOLD}${C_ORANGE}║                        SCAN COMPLETE                            ║${RESET}"
    echo -e "${BOLD}${C_ORANGE}╚══════════════════════════════════════════════════════════════════╝${RESET}"
    echo -e ""
    print_section "Control Panel   :" "${DETECTED_PANEL} (PHP: ${DETECTED_PHP_BIN})"
    print_section "Users Processed :" "$1"
    print_section "Total WP Sites  :" "$2"
    print_section "TXT Report      :" "${REPORT_FILE}"
    print_section "HTML Report     :" "${HTML_FILE}"
    echo -e "  ${DIM}${C_GRAY}Finished: $(date '+%Y-%m-%d %H:%M:%S')${RESET}"
    echo -e ""
}

# ══════════════════════════════════════════════════════════════════════════════
#  CONTROL PANEL & PHP DETECTION
#
#  Detection order (first match wins):
#    1. cPanel       — /usr/local/cpanel exists
#    2. DirectAdmin  — /usr/local/directadmin exists
#    3. Plesk        — /usr/local/psa exists
#    4. InterWorx    — /home/interworx exists
#    5. CyberPanel   — /usr/local/CyberCP exists
#    6. VestaCP      — /usr/local/vesta exists
#    7. HestiaCP     — /usr/local/hestia exists
#    8. None         — plain Linux, search common paths
#
#  Within each panel, we prefer the highest available PHP CLI that can
#  actually run WP-CLI (php >= 5.6). The chosen binary is exported as
#  WP_PHP_BIN and injected into the WP-CLI env via WP_CLI_PHP.
# ══════════════════════════════════════════════════════════════════════════════

DETECTED_PANEL="unknown"
DETECTED_PHP_BIN=""

# -- Helper: given a list of candidate paths, return the first executable ------
_first_executable() {
    for p in "$@"; do
        if [[ -x "$p" ]]; then
            echo "$p"
            return 0
        fi
    done
    return 1
}

# -- Helper: given a glob pattern, return highest version match ----------------
# Usage: _highest_glob "/opt/remi/php*/root/usr/bin/php"
_highest_glob() {
    local pattern="$1"
    # Sort descending so php83 > php82 > php81 …
    # shellcheck disable=SC2086
    local best
    best=$(ls -d $pattern 2>/dev/null | sort -rV | head -1)
    [[ -x "$best" ]] && echo "$best"
}

# -- cPanel: EA-PHP binaries live under /opt/cpanel/ea-phpXX/root/usr/bin/php --
_detect_cpanel_php() {
    local bin
    # Prefer EA-PHP (highest version first)
    bin=$(_highest_glob "/opt/cpanel/ea-php*/root/usr/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    # Fallback: system php
    command -v php 2>/dev/null
}

# -- DirectAdmin: uses Remi SCL or the system php. DA's custom paths: ----------
#    /usr/local/php<NN>/bin/php   (CentOS DA stacks, e.g. CustomBuild 2)
#    /opt/remi/phpXX/root/usr/bin/php  (Remi SCL on RHEL/CentOS)
#    /usr/bin/phpXX                    (Ubuntu/Debian DA stacks)
_detect_directadmin_php() {
    local bin
    # CustomBuild 2 local stacks
    bin=$(_highest_glob "/usr/local/php*/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    # Remi SCL
    bin=$(_highest_glob "/opt/remi/php*/root/usr/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    # Ubuntu versioned binaries
    bin=$(_highest_glob "/usr/bin/php[0-9]*.[0-9]*")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    command -v php 2>/dev/null
}

# -- Plesk: uses Plesk-managed PHP under /opt/plesk/php<NN>/bin/php -----------
_detect_plesk_php() {
    local bin
    bin=$(_highest_glob "/opt/plesk/php*/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    # Remi SCL fallback (common on CentOS Plesk installs)
    bin=$(_highest_glob "/opt/remi/php*/root/usr/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    command -v php 2>/dev/null
}

# -- InterWorx: typically uses Remi SCL on RHEL/CentOS, or system php on Debian
_detect_interworx_php() {
    local bin
    # Remi SCL (most common on IWorx CentOS stacks)
    bin=$(_highest_glob "/opt/remi/php*/root/usr/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    # System versioned (Debian/Ubuntu IWorx)
    bin=$(_highest_glob "/usr/bin/php[0-9]*.[0-9]*")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    command -v php 2>/dev/null
}

# -- CyberPanel: uses OpenLiteSpeed's bundled PHP (/usr/local/lsws/lsphpXX/bin/php)
_detect_cyberpanel_php() {
    local bin
    bin=$(_highest_glob "/usr/local/lsws/lsphp*/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    # Remi SCL fallback
    bin=$(_highest_glob "/opt/remi/php*/root/usr/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    command -v php 2>/dev/null
}

# -- VestaCP / HestiaCP: usually system php or Remi SCL -----------------------
_detect_vesta_hestia_php() {
    local bin
    bin=$(_highest_glob "/opt/remi/php*/root/usr/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    bin=$(_highest_glob "/usr/bin/php[0-9]*.[0-9]*")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    command -v php 2>/dev/null
}

# -- Generic / no panel --------------------------------------------------------
_detect_generic_php() {
    local bin
    # Try every common location, highest version first
    bin=$(_highest_glob "/opt/remi/php*/root/usr/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    bin=$(_highest_glob "/opt/cpanel/ea-php*/root/usr/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    bin=$(_highest_glob "/opt/plesk/php*/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    bin=$(_highest_glob "/usr/local/lsws/lsphp*/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    bin=$(_highest_glob "/usr/local/php*/bin/php")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    bin=$(_highest_glob "/usr/bin/php[0-9]*.[0-9]*")
    [[ -n "$bin" ]] && { echo "$bin"; return; }
    command -v php 2>/dev/null
}

detect_panel_and_php() {
    print_subheading "CONTROL PANEL & PHP DETECTION"

    if   [[ -d /usr/local/cpanel ]]; then
        DETECTED_PANEL="cPanel"
        DETECTED_PHP_BIN=$(_detect_cpanel_php)

    elif [[ -d /usr/local/directadmin ]]; then
        DETECTED_PANEL="DirectAdmin"
        DETECTED_PHP_BIN=$(_detect_directadmin_php)

    elif [[ -d /usr/local/psa ]]; then
        DETECTED_PANEL="Plesk"
        DETECTED_PHP_BIN=$(_detect_plesk_php)

    elif [[ -d /home/interworx ]]; then
        DETECTED_PANEL="InterWorx"
        DETECTED_PHP_BIN=$(_detect_interworx_php)

    elif [[ -d /usr/local/CyberCP ]]; then
        DETECTED_PANEL="CyberPanel"
        DETECTED_PHP_BIN=$(_detect_cyberpanel_php)

    elif [[ -d /usr/local/hestia ]]; then
        DETECTED_PANEL="HestiaCP"
        DETECTED_PHP_BIN=$(_detect_vesta_hestia_php)

    elif [[ -d /usr/local/vesta ]]; then
        DETECTED_PANEL="VestaCP"
        DETECTED_PHP_BIN=$(_detect_vesta_hestia_php)

    else
        DETECTED_PANEL="None (plain Linux)"
        DETECTED_PHP_BIN=$(_detect_generic_php)
    fi

    # ── Validate the chosen binary actually works ──────────────────────────
    if [[ -z "$DETECTED_PHP_BIN" ]] || ! "$DETECTED_PHP_BIN" -r 'echo 1;' &>/dev/null; then
        print_error "No working PHP binary found. Install PHP or set WP_PHP_BIN manually."
        print_info  "  export WP_PHP_BIN=/path/to/php  # then re-run the script"
        exit 1
    fi

    local php_ver
    php_ver=$("$DETECTED_PHP_BIN" -r 'echo PHP_VERSION;' 2>/dev/null)

    print_ok "Panel    : ${DETECTED_PANEL}"
    print_ok "PHP bin  : ${DETECTED_PHP_BIN}"
    print_ok "PHP ver  : ${php_ver}"

    # Locate WP-CLI binary — must be a real file, not a shell alias
    WP_BIN=$(command -v wp 2>/dev/null || echo "/usr/local/bin/wp")
    if [[ ! -f "$WP_BIN" ]]; then
        print_error "WP-CLI not found at '${WP_BIN}'. Install it or symlink to /usr/local/bin/wp."
        exit 1
    fi
    print_ok "WP-CLI bin : ${WP_BIN}"

    export WP_PHP_BIN="$DETECTED_PHP_BIN"
}

# ══════════════════════════════════════════════════════════════════════════════
#  HOME DIRECTORY RESOLUTION
#
#  Each control panel keeps user home dirs in different places.
#    cPanel / VestaCP / HestiaCP  → /home/<user>
#    DirectAdmin                   → /home/<user>  (same)
#    Plesk                         → /var/www/vhosts/<user>  (or /home/<user>)
#    InterWorx                     → /home/<user>
#    CyberPanel                    → /home/<user>
#
#  We use the OS-level home dir (getent passwd) as the canonical source so
#  this works regardless of the panel layout.
# ══════════════════════════════════════════════════════════════════════════════

get_user_home() {
    local user="$1"
    getent passwd "$user" 2>/dev/null | cut -d: -f6
}

# ══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════════════════════

validate_user() {
    if ! id -u "$1" >/dev/null 2>&1; then
        print_error "Invalid username: '${1}' — skipping."
        return 1
    fi
    return 0
}

is_cache_path() {
    local path="$1"
    local cache_patterns=(
        "wp-content/cache"
        "wp-content/w3tc-cache"
        "wp-content/wp-rocket-config"
        "wp-content/litespeed"
        "wp-content/wpo-cache"
        "wp-content/breeze-config"
        "/cache/"
    )
    for pattern in "${cache_patterns[@]}"; do
        [[ "$path" == *"$pattern"* ]] && return 0
    done
    return 1
}

# ── WP-CLI wrapper ────────────────────────────────────────────────────────────
# Invokes: PHP_BIN WP_BIN --path=DOCROOT <args>
#
# WHY this form and not "WP_CLI_PHP=... wp ..."?
#   su - resets the environment (login shell). Any variable you prepend to the
#   -c string is set inside the child shell, but WP-CLI may still re-exec under
#   the PATH-resolved php if it initialises before the env var is visible.
#   Calling the PHP binary explicitly with the phar path is unambiguous:
#   there is no PATH lookup, no env var inheritance issue, no cd needed.
#
# WHY --path instead of cd?
#   If cd silently fails (permissions, broken symlink), wp runs from $HOME and
#   finds no WP install. --path is validated by WP-CLI itself and errors loudly.
#
# Usage: run_wp <cpuser> <docroot> <wp subcommand and flags...>
run_wp() {
    local cpuser="$1" docroot="$2"
    shift 2
    # $* is intentional here: the caller passes a single pre-built string of
    # flags that must not be word-split again inside the remote shell.
    su - "$cpuser" -s /bin/bash -c \
        "\"${WP_PHP_BIN}\" \"${WP_BIN}\" --path=\"${docroot}\" $*"
}

# ══════════════════════════════════════════════════════════════════════════════
#  SCAN A SINGLE WP INSTALLATION
# ══════════════════════════════════════════════════════════════════════════════

scan_wp_installation() {
    local docroot="$1" cpuser="$2" idx="$3" total="$4"

    print_site_header "$docroot" "$idx" "$total"

    # ── WP Version ────────────────────────────────────────────────────────────
    local version
    version=$(grep -s '^\$wp_version' "${docroot}/wp-includes/version.php" 2>/dev/null | cut -d\' -f2)
    if [[ -z "$version" ]]; then
        print_warn "Could not detect WordPress version. Skipping."
        return
    fi
    print_section "WordPress Version :" "$version"

    # ── Core Checksum ─────────────────────────────────────────────────────────
    print_subheading "CORE FILE INTEGRITY"
    local checksum_output unwanted_files modified_files
    checksum_output=$(run_wp "$cpuser" "$docroot" "core verify-checksums 2>&1")
    unwanted_files=$(echo "$checksum_output" | grep 'File should not exist' | awk '{print $6}')
    modified_files=$(echo "$checksum_output"  | grep 'File was modified'    | awk '{print $5}')

    if [[ -z "$unwanted_files" && -z "$modified_files" ]]; then
        print_ok "Core checksum passed — no unexpected or modified files found."
    else
        if [[ -n "$unwanted_files" ]]; then
            print_warn "Files that should NOT exist in core:"
            while IFS= read -r f; do
                [[ -z "$f" ]] && continue
                print_item "${C_RED}${f}${RESET}"
            done <<< "$unwanted_files"
        fi
        if [[ -n "$modified_files" ]]; then
            print_warn "Core files that have been modified:"
            while IFS= read -r f; do
                [[ -z "$f" ]] && continue
                print_item "${C_YELLOW}${f}${RESET}"
            done <<< "$modified_files"
        fi
    fi

    # ── PHP Files in Uploads ───────────────────────────────────────────────────
    print_subheading "PHP FILES IN UPLOADS DIRECTORY"
    local php_uploads
    # Plain find — no WP-CLI needed here, run as root to avoid su overhead
    php_uploads=$(find "${docroot}/wp-content/uploads/" -type f -iname '*.php' 2>/dev/null)

    if [[ -z "$php_uploads" ]]; then
        print_ok "No PHP files found in uploads."
    else
        print_error "PHP files found in uploads (should not exist):"
        while IFS= read -r f; do
            [[ -z "$f" ]] && continue
            print_item "${C_RED}${f}${RESET}"
        done <<< "$php_uploads"
    fi

    # ── Plugin Status ─────────────────────────────────────────────────────────
    print_subheading "PLUGIN STATUS"

    local plugin_checksum_fail
    plugin_checksum_fail=$(run_wp "$cpuser" "$docroot" \
        "plugin verify-checksums --all --format=csv 2>/dev/null \
         | grep 'File was added' | cut -d, -f1 | sort -u")

    if [[ -z "$plugin_checksum_fail" ]]; then
        print_ok "All plugins passed checksum verification."
    else
        print_warn "Plugins with extra/added files (manual review recommended):"
        while IFS= read -r p; do
            [[ -z "$p" ]] && continue
            print_item "${C_YELLOW}${p}${RESET}"
        done <<< "$plugin_checksum_fail"
    fi

    local plugin_updates
    plugin_updates=$(run_wp "$cpuser" "$docroot" \
        "plugin list --update=available \
         --fields=name,version,update_version --format=csv 2>/dev/null | tail -n +2")

    if [[ -z "$plugin_updates" ]]; then
        print_ok "All plugins are up to date."
    else
        print_warn "Plugins with available updates:"
        printf "    ${BOLD}${C_GRAY}%-35s %-15s %-15s${RESET}\n" "Plugin" "Current" "Available"
        printf "    ${C_GRAY}%-35s %-15s %-15s${RESET}\n" \
            "$(printf '─%.0s' {1..33})" "$(printf '─%.0s' {1..13})" "$(printf '─%.0s' {1..13})"
        while IFS=',' read -r name cur avail; do
            printf "    ${C_WHITE}%-35s${RESET} ${C_YELLOW}%-15s${RESET} ${C_GREEN}%-15s${RESET}\n" \
                "$name" "$cur" "$avail"
        done <<< "$plugin_updates"
    fi

    # ── Theme Status ──────────────────────────────────────────────────────────
    print_subheading "THEME STATUS"

    local theme_updates
    theme_updates=$(run_wp "$cpuser" "$docroot" \
        "theme list --update=available \
         --fields=name,version,update_version --format=csv 2>/dev/null | tail -n +2")

    if [[ -z "$theme_updates" ]]; then
        print_ok "All themes are up to date."
    else
        print_warn "Themes with available updates:"
        printf "    ${BOLD}${C_GRAY}%-35s %-15s %-15s${RESET}\n" "Theme" "Current" "Available"
        printf "    ${C_GRAY}%-35s %-15s %-15s${RESET}\n" \
            "$(printf '─%.0s' {1..33})" "$(printf '─%.0s' {1..13})" "$(printf '─%.0s' {1..13})"
        while IFS=',' read -r name cur avail; do
            printf "    ${C_WHITE}%-35s${RESET} ${C_YELLOW}%-15s${RESET} ${C_GREEN}%-15s${RESET}\n" \
                "$name" "$cur" "$avail"
        done <<< "$theme_updates"
    fi

    # ── Admin Users ───────────────────────────────────────────────────────────
    print_subheading "ADMINISTRATOR ACCOUNTS"
    local admins
    admins=$(run_wp "$cpuser" "$docroot" \
        "user list --role=administrator \
         --fields=ID,user_login,user_email,user_registered --format=csv 2>/dev/null | tail -n +2")

    if [[ -z "$admins" ]]; then
        print_warn "No administrator accounts found (or WP-CLI could not connect)."
    else
        printf "    ${BOLD}${C_GRAY}%-6s %-25s %-35s %-20s${RESET}\n" \
            "ID" "Username" "Email" "Registered"
        printf "    ${C_GRAY}%-6s %-25s %-35s %-20s${RESET}\n" \
            "$(printf '─%.0s' {1..4})" "$(printf '─%.0s' {1..23})" \
            "$(printf '─%.0s' {1..33})" "$(printf '─%.0s' {1..18})"
        while IFS=',' read -r id login email reg; do
            printf "    ${C_WHITE}%-6s${RESET} ${C_CYAN}%-25s${RESET} ${C_GRAY}%-35s %-20s${RESET}\n" \
                "$id" "$login" "$email" "$reg"
        done <<< "$admins"
    fi

    # ── Remediation Actions ───────────────────────────────────────────────────
    print_subheading "REMEDIATION ACTIONS"

    print_action "Re-downloading WordPress core v${version} (force overwrite)..."
    run_wp "$cpuser" "$docroot" \
        "core download --force --version=\"${version}\" --quiet 2>&1" \
        && print_ok "Core files restored." \
        || print_error "Core download failed."

    print_action "Setting PHP file permissions to 644..."
    find "$docroot" -type f -iname '*.php' -exec chmod 644 {} \; 2>/dev/null \
        && print_ok "Permissions updated." \
        || print_error "Permission update failed."

    print_action "Updating WordPress database..."
    run_wp "$cpuser" "$docroot" "core update-db --quiet 2>&1" \
        && print_ok "Database updated." \
        || print_error "Database update failed."

    print_action "Shuffling wp-config salts..."
    run_wp "$cpuser" "$docroot" "config shuffle-salts 2>&1" \
        && print_ok "Salts refreshed." \
        || print_error "Salt shuffle failed."

    echo -e ""
}

# ══════════════════════════════════════════════════════════════════════════════
#  PROCESS ALL INSTALLATIONS FOR ONE USER
# ══════════════════════════════════════════════════════════════════════════════

process_user() {
    local cpuser="$1"
    print_user_header "$cpuser"

    # Resolve the user's actual home directory from the OS (panel-agnostic)
    local user_home
    user_home=$(get_user_home "$cpuser")

    if [[ -z "$user_home" || ! -d "$user_home" ]]; then
        print_error "Cannot determine home directory for user '${cpuser}'. Skipping."
        return
    fi

    print_info "Home directory: ${user_home}"

    local doctroots=()
    while IFS= read -r wpdir; do
        local dir
        dir=$(dirname "$wpdir")
        if is_cache_path "$dir"; then
            print_info "Skipping cache path: $dir"
            continue
        fi
        doctroots+=("$dir")
    done < <(find "$user_home" -type d -name 'wp-content' 2>/dev/null | sort -u)

    local total=${#doctroots[@]}

    if [[ $total -eq 0 ]]; then
        print_warn "No WordPress installations found for user: ${cpuser}"
        print_user_summary "$cpuser" 0
        echo 0 >> "$_SITE_COUNT_FILE"
        return
    fi

    print_info "Found ${total} WordPress installation(s). Starting scan..."

    local idx=0
    for docroot in "${doctroots[@]}"; do
        idx=$((idx + 1))
        scan_wp_installation "$docroot" "$cpuser" "$idx" "$total"
    done

    print_user_summary "$cpuser" "$total"
    echo "$total" >> "$_SITE_COUNT_FILE"
}

# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

print_banner

# ── Allow manual PHP override via env variable ────────────────────────────────
# e.g.:  WP_PHP_BIN=/opt/remi/php82/root/usr/bin/php ./wp_remediation user1
if [[ -n "$WP_PHP_BIN" ]]; then
    if [[ ! -x "$WP_PHP_BIN" ]]; then
        echo -e "  ${C_RED}✖  WP_PHP_BIN='${WP_PHP_BIN}' is not executable. Exiting.${RESET}"
        exit 1
    fi
    DETECTED_PANEL="manual override"
    DETECTED_PHP_BIN="$WP_PHP_BIN"
    # Still need WP_BIN resolved
    WP_BIN=$(command -v wp 2>/dev/null || echo "/usr/local/bin/wp")
    if [[ ! -f "$WP_BIN" ]]; then
        echo -e "  ${C_RED}✖  WP-CLI not found at '${WP_BIN}'. Exiting.${RESET}"
        exit 1
    fi
    print_info "PHP binary (manual): ${WP_PHP_BIN}"
    print_info "WP-CLI bin         : ${WP_BIN}"
else
    detect_panel_and_php
fi

_SITE_COUNT_FILE=$(mktemp)

# ── Accept usernames ──────────────────────────────────────────────────────────
# Mode 1: ./script.sh user1 user2 user3 ...
# Mode 2: run with no args → paste usernames (space or newline separated), Ctrl+D when done
cpusers=()

if [[ $# -gt 0 ]]; then
    cpusers=("$@")
else
    echo -e "${BOLD}${C_CYAN}Enter username(s).${RESET}"
    echo -e "${C_GRAY}  Space-separated on one line, or paste a block then press Ctrl+D:${RESET}"
    while IFS= read -r line; do
        for token in $line; do
            cpusers+=("$token")
        done
    done
fi

if [[ ${#cpusers[@]} -eq 0 ]]; then
    print_error "No usernames provided. Exiting."
    exit 1
fi

print_info "Total usernames received: ${#cpusers[@]}"

# ── Process each user ─────────────────────────────────────────────────────────
total_users_processed=0

for cpuser in "${cpusers[@]}"; do
    cpuser=$(echo "$cpuser" | tr -d '[:space:]\r')
    [[ -z "$cpuser" ]] && continue
    if ! validate_user "$cpuser"; then
        continue
    fi
    process_user "$cpuser"
    total_users_processed=$((total_users_processed + 1))
done

# ── Grand total ───────────────────────────────────────────────────────────────
grand_total_sites=0
while IFS= read -r n; do
    grand_total_sites=$((grand_total_sites + n))
done < "$_SITE_COUNT_FILE"

print_final_summary "$total_users_processed" "$grand_total_sites"
# EXIT trap fires here → _build_html runs → HTML file is written
