#!/bin/bash
# =============================================================================
#  WordPress Malware Remediation Script — Multi-Panel Edition
#  Supports: cPanel/WHM, Plesk and InterWorx servers
#  Scans, verifies, and remediates WordPress installations across panel accounts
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

# ── Argument parsing: flags first, everything else is an account username ─────
usage() {
cat << 'USAGE'
Usage:
  wp_remediation.sh [user1 user2 ...]
        Scan WordPress sites for the given accounts (prompts for names if none given).
        Writes a .txt report, an .html report and a version inventory (.tsv).

  wp_remediation.sh --llm-prompt [--report FILE] [user1 user2 ...]
        Build LLM vulnerability-review prompts from an EXISTING scan. No scan is run
        and nothing on any site is changed.
          --report FILE   A wp_report_*.txt or wp_inventory_*.tsv (name or full path).
                          Default: choose from the latest reports (Enter = newest).
          user ...        Only build prompts for these accounts (default: all in the report).

Environment:
  LLM_SEVERITY_SCOPE="Medium, High and Critical"   severities the LLM should report
  WP_PHP_BIN=/path/to/php                          force one PHP binary for WP-CLI
  REPORT_DIR=/root/wp_remediation_reports          where reports/inventories/prompts live
USAGE
}

MODE="scan"; REPORT_ARG=""; _args=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --llm-prompt)  MODE="llm" ;;
        --report)      REPORT_ARG="${2:-}"; shift ;;
        --report=*)    REPORT_ARG="${1#--report=}" ;;
        -h|--help)     usage; exit 0 ;;
        -*)            echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
        *)             _args+=("$1") ;;
    esac
    shift
done
set -- "${_args[@]}"

# ── Paths ──────────────────────────────────────────────────────────────────────
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
REPORT_DIR="${REPORT_DIR:-/root/wp_remediation_reports}"
mkdir -p "$REPORT_DIR"
INVENTORY_FILE="$REPORT_DIR/wp_inventory_${TIMESTAMP}.tsv"
LLM_PROMPT_DIR="$REPORT_DIR/llm_prompts_${TIMESTAMP}"

# ── Scan mode only: write txt/html reports and tee all output ──────────────────
if [[ "$MODE" == "scan" ]]; then
    REPORT_FILE="$REPORT_DIR/wp_report_${TIMESTAMP}.txt"
    HTML_FILE="$REPORT_DIR/wp_report_${TIMESTAMP}.html"
    ANSI_LOG=$(mktemp)

    # Cleanup temp files on exit, then convert ANSI log → HTML
    trap '_build_html; rm -f "$ANSI_LOG" "$_SITE_COUNT_FILE"' EXIT

    # Tee: terminal + plain txt (ANSI stripped) + raw ANSI log for HTML
    exec > >(tee \
        >(sed 's/\x1b\[[0-9;]*m//g' >> "$REPORT_FILE") \
        >(cat >> "$ANSI_LOG") \
    ) 2>&1
fi

# ══════════════════════════════════════════════════════════════════════════════
#  SERVER PANEL DETECTION + PHP/WP-CLI RESOLUTION
# ══════════════════════════════════════════════════════════════════════════════

# Ordered list of PHP binaries to try — Phar must be enabled
PHP_CANDIDATES=(
    "/usr/local/cpanel/3rdparty/bin/php"   # cPanel bundled PHP — Phar always enabled
    "/opt/plesk/php/8.2/bin/php"           # Plesk managed PHP 8.2
    "/opt/plesk/php/8.1/bin/php"           # Plesk managed PHP 8.1
    "/opt/plesk/php/8.0/bin/php"           # Plesk managed PHP 8.0
    "/opt/plesk/php/7.4/bin/php"           # Plesk managed PHP 7.4
    "/usr/bin/php"                          # System PHP fallback
    "/usr/local/bin/php"                   # Alt system PHP fallback
)

WP_BIN_CANDIDATES=(
    "/usr/local/bin/wp"                    # Standard location (cPanel/Plesk)
    "/usr/bin/wp"                          # Alt system location
)

# Detect panel type
detect_panel() {
    if [[ -d /usr/local/cpanel ]]; then
        echo "cpanel"
    elif [[ -d /opt/psa ]] || [[ -d /usr/local/psa ]]; then
        echo "plesk"
    elif [[ -d /usr/local/interworx ]]; then
        echo "interworx"
    else
        echo "unknown"
    fi
}

# Find first PHP binary that has Phar enabled
find_php_bin() {
    # Allow manual override via environment variable
    if [[ -n "${WP_PHP_BIN:-}" ]]; then
        if [[ -x "$WP_PHP_BIN" ]]; then
            echo "$WP_PHP_BIN"
            return 0
        else
            print_error "WP_PHP_BIN is set to '${WP_PHP_BIN}' but it is not executable."
            return 1
        fi
    fi

    for php in "${PHP_CANDIDATES[@]}"; do
        if [[ -x "$php" ]]; then
            # Test that Phar extension is available
            if "$php" -r 'new Phar("");' 2>&1 | grep -q 'Phar'; then
                # Phar threw an error about the empty string — that means Phar IS loaded
                echo "$php"
                return 0
            elif "$php" -m 2>/dev/null | grep -qi 'phar'; then
                echo "$php"
                return 0
            fi
        fi
    done
    return 1
}

# Find WP-CLI binary
find_wp_bin() {
    for wp in "${WP_BIN_CANDIDATES[@]}"; do
        [[ -f "$wp" ]] && echo "$wp" && return 0
    done
    return 1
}

# ── Resolve home directory for a given username (cPanel vs Plesk) ─────────────
get_user_homedir() {
    local user="$1"
    # getent is reliable on both cPanel and Plesk
    getent passwd "$user" | cut -d: -f6
}

# ── HTML Builder ───────────────────────────────────────────────────────────────
_build_html() {
    sleep 1
    local gen_time
    gen_time=$(date '+%Y-%m-%d %H:%M:%S')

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
  body { background: #0d1117; color: #c9d1d9; font-family: 'JetBrains Mono', 'Courier New', monospace; font-size: 13.5px; line-height: 1.75; }
  .page-wrap { max-width: 1140px; margin: 0 auto; padding: 36px 28px 80px; }
  .report-header { background: linear-gradient(135deg, #1a2332 0%, #161b22 100%); border: 1px solid #30363d; border-radius: 12px; padding: 24px 28px; margin-bottom: 28px; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
  .report-header-left h1 { font-family: 'Inter', sans-serif; font-size: 18px; font-weight: 700; color: #f0f6fc; display: flex; align-items: center; gap: 10px; }
  .report-header-left h1 .shield { font-size: 22px; }
  .report-header-left p { font-family: 'Inter', sans-serif; font-size: 12px; color: #8b949e; margin-top: 4px; }
  .report-header-right { display: flex; flex-direction: column; align-items: flex-end; gap: 6px; }
  .badge { font-family: 'Inter', sans-serif; font-size: 11px; font-weight: 500; background: #21262d; border: 1px solid #30363d; border-radius: 20px; padding: 4px 14px; color: #8b949e; white-space: nowrap; }
  .badge.ok   { background:#122312; border-color:#238636; color:#3fb950; }
  .badge.info { background:#0c2a45; border-color:#1f6feb; color:#58a6ff; }
  .terminal-wrap { background: #161b22; border: 1px solid #21262d; border-radius: 12px; overflow: hidden; }
  .terminal-titlebar { background: #21262d; border-bottom: 1px solid #30363d; padding: 10px 16px; display: flex; align-items: center; gap: 8px; }
  .dot { width:12px; height:12px; border-radius:50%; display:inline-block; }
  .dot-red { background:#f85149; } .dot-yellow { background:#e3b341; } .dot-green { background:#3fb950; }
  .terminal-label { font-family: 'Inter', sans-serif; font-size: 11px; color: #8b949e; margin-left: 6px; }
  pre { padding: 24px 28px; white-space: pre-wrap; word-break: break-word; line-height: 1.78; tab-size: 4; }
  .b  { font-weight: 700; } .d  { opacity: 0.5; }
  .fw { color: #f0f6fc; } .fc { color: #39d5e0; } .fb { color: #58a6ff; }
  .fg { color: #3fb950; } .fy { color: #e3b341; } .fr { color: #f85149; }
  .fm { color: #bc8cff; } .fo { color: #f0883e; } .fz { color: #8b949e; }
  .bgb { background:#1f3a5c; border-radius:3px; padding:1px 5px; }
  .bgd { background:#1c2128; border-radius:3px; padding:1px 5px; }
  .footer { margin-top: 32px; text-align: center; font-family: 'Inter', sans-serif; font-size: 11px; color: #484f58; }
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
      <p>Automated malware scan &amp; remediation — Multi-Panel Edition (cPanel, Plesk &amp; InterWorx)</p>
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

    python3 - "$ANSI_LOG" >> "$HTML_FILE" << 'PYEOF'
import sys, re, html as htmllib

CODE_MAP = {
    '1':'b', '2':'d',
    '97':'fw', '96':'fc', '94':'fb', '92':'fg',
    '93':'fy', '91':'fr', '95':'fm',
    '38;5;214':'fo', '38;5;245':'fz',
    '44':'bgb', '48;5;235':'bgd',
}
ESC_RE = re.compile(r'\x1b\[([0-9;]+)m')

def convert(text):
    out, depth, last = [], 0, 0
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
    out.append('</span>' * depth)
    return ''.join(out)

with open(sys.argv[1], 'r', errors='replace') as f:
    print(convert(f.read()), end='')
PYEOF

    cat >> "$HTML_FILE" << HTMLFOOT
</pre>
  </div>
  <div class="footer">Generated by wp_remediation.sh &nbsp;•&nbsp; ${gen_time}</div>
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
    echo -e "${BOLD}${BG_BLUE}${C_WHITE}    WordPress Malware Remediation — Multi-Panel Edition (v2)        ${RESET}"
    echo -e "${BOLD}${BG_BLUE}${C_WHITE}                                                                    ${RESET}"
    echo -e "${DIM}${C_GRAY}  Panel      : ${PANEL_TYPE}${RESET}"
    echo -e "${DIM}${C_GRAY}  PHP Binary : ${PHP_BIN}${RESET}"
    echo -e "${DIM}${C_GRAY}  WP-CLI     : ${WP_BIN}${RESET}"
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
    local label="$1" user="$2"
    echo -e ""
    echo -e "${BOLD}${C_ORANGE}╔══════════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${BOLD}${C_ORANGE}║  ${label}: ${C_WHITE}${user}$(printf '%*s' $((58 - ${#label} - ${#user})) '')${C_ORANGE}║${RESET}"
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
    echo -e "  ${BOLD}${C_GREEN}✔  Finished scanning $2 installation(s) for: ${C_WHITE}$1${RESET}"
}

print_final_summary() {
    echo -e ""
    echo -e "${BOLD}${C_ORANGE}╔══════════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${BOLD}${C_ORANGE}║                        SCAN COMPLETE                            ║${RESET}"
    echo -e "${BOLD}${C_ORANGE}╚══════════════════════════════════════════════════════════════════╝${RESET}"
    echo -e ""
    print_section "Panel Type      :" "${PANEL_TYPE}"
    print_section "PHP Binary      :" "${PHP_BIN}"
    print_section "Users Processed :" "$1"
    print_section "Total WP Sites  :" "$2"
    print_section "TXT Report      :" "${REPORT_FILE}"
    print_section "HTML Report     :" "${HTML_FILE}"
    [[ -s "$INVENTORY_FILE" ]] && print_section "Inventory File   :" "${INVENTORY_FILE}"
    [[ -s "$INVENTORY_FILE" ]] && echo -e "  ${DIM}${C_GRAY}Tip: run  $0 --llm-prompt  to build LLM vulnerability-review prompts from this scan.${RESET}"
    echo -e "  ${DIM}${C_GRAY}Finished: $(date '+%Y-%m-%d %H:%M:%S')${RESET}"
    echo -e ""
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

# ══════════════════════════════════════════════════════════════════════════════
#  WP-CLI RUNNER + PER-ACCOUNT PHP RESOLUTION
# ══════════════════════════════════════════════════════════════════════════════

declare -A USER_PHP=()          # cache: last PHP binary that worked for each account
WP_OUT=""; WP_ERR=""; WP_ERR_ALL=""; WP_RC=0; WP_PHP_USED=""; WP_FAIL_REASON=""

# wp_run <user> <docroot> <timeout-secs> <wp args...>
# Runs WP-CLI as the account user. Sets: WP_OUT (stdout), WP_ERR (first stderr
# line), WP_ERR_ALL (all stderr), WP_RC (exit code). Never hides errors.
wp_run() {
    local cpuser="$1" docroot="$2" tmo="$3"; shift 3
    local errf; errf=$(mktemp)
    WP_OUT=$(timeout --kill-after=10 "$tmo" setsid su - "$cpuser" -s /bin/bash -c \
        "cd \"$docroot\" && ${WP} $*" 2>"$errf" </dev/null)
    WP_RC=$?
    WP_ERR_ALL=$(cat "$errf")
    WP_ERR=$(grep -m1 -v '^[[:space:]]*$' "$errf" | cut -c1-220)
    rm -f "$errf"
    if [[ $WP_RC -eq 124 || $WP_RC -eq 137 ]]; then
        WP_ERR="timed out after ${tmo}s and was killed"
    fi
}

# Find a PHP binary that really works for THIS account/site by testing it as the
# account user (DB connection included), instead of assuming one global PHP.
resolve_wp_for_user() {
    local cpuser="$1" docroot="$2" cand tried=0
    local list=()
    [[ -n "${USER_PHP[$cpuser]:-}" ]] && list+=("${USER_PHP[$cpuser]}")
    list+=("${PHP_TRY[@]}")
    WP_FAIL_REASON=""
    for cand in "${list[@]}"; do
        tried=$((tried + 1))
        WP="${cand} ${PHP_FLAGS} ${WP_BIN}"
        wp_run "$cpuser" "$docroot" 40 option get siteurl --skip-plugins --skip-themes
        if [[ $WP_RC -eq 0 && -n "$WP_OUT" ]]; then
            USER_PHP[$cpuser]="$cand"
            WP_PHP_USED="$cand"
            WP_SITEURL="$WP_OUT"
            return 0
        fi
        [[ -z "$WP_FAIL_REASON" ]] && WP_FAIL_REASON="${cand} → ${WP_ERR:-exit code ${WP_RC}, no output}"
    done
    WP_FAIL_REASON="${WP_FAIL_REASON}  (tried ${tried} PHP binaries)"
    WP=""
    return 1
}

# ══════════════════════════════════════════════════════════════════════════════
#  VERSION INVENTORY  (written by every scan, used by --llm-prompt)
# ══════════════════════════════════════════════════════════════════════════════
# File format (pipe separated):
#   META|<capture date>
#   SITE|<account>|<docroot>|<site url>|<core version>|<wp-cli ok 1/0>
#   PLUGIN|<slug>|<version>|<status>|<update version>     (belongs to the SITE above)
#   THEME|<slug>|<version>|<status>|<update version>
LLM_SEVERITY_SCOPE="${LLM_SEVERITY_SCOPE:-Medium, High and Critical}"
PLUGIN_ROWS=""; THEME_ROWS=""; WP_SITEURL=""
SELECTED_REPORT=""; SELECTED_INV=""

record_inventory() {
    local cpuser="$1" docroot="$2" version="$3" ok="$4" url=""
    [[ $ok -eq 1 ]] && url="$WP_SITEURL"
    [[ -s "$INVENTORY_FILE" ]] || echo "META|$(date +%F)" > "$INVENTORY_FILE"
    {
        echo "SITE|${cpuser}|${docroot}|${url}|${version}|${ok}"
        if [[ $ok -eq 1 ]]; then
            echo "$PLUGIN_ROWS" | awk -F, 'NF>=3 && $2!="dropin" {print "PLUGIN|"$1"|"$3"|"$2"|"$4}'
            echo "$THEME_ROWS"  | awk -F, 'NF>=3 {print "THEME|"$1"|"$3"|"$2"|"$4}'
        fi
    } >> "$INVENTORY_FILE"
}

# ══════════════════════════════════════════════════════════════════════════════
#  LLM PROMPT MODE  (--llm-prompt)
# ══════════════════════════════════════════════════════════════════════════════

# Pull "account|docroot|core version" rows out of a plain-text scan report.
parse_report_sites() {
    awk '
        /^║/ && /(cPanel User|Plesk Account|InterWorx User|System User) *:/ {
            l=$0; sub(/^.*(cPanel User|Plesk Account|InterWorx User|System User) *: */,"",l); sub(/[^A-Za-z0-9_.-].*$/,"",l); user=l; next }
        /Installation \[[0-9]+\/[0-9]+\]:/ {
            d=$0; sub(/.*Installation \[[0-9]+\/[0-9]+\]: */,"",d); sub(/ +$/,"",d); docroot=d; next }
        /WordPress Version :/ {
            v=$0; sub(/.*WordPress Version : */,"",v); sub(/ +$/,"",v)
            if (user!="" && docroot!="") print user "|" docroot "|" v
            docroot="" }
    ' "$1"
}

# Light, read-only pass: versions only. No checksums, no downloads, no chmod, no writes.
rebuild_inventory() {
    local sites="$1" inv="$2" total i=0 user docroot rep_core core ok
    total=$(echo "$sites" | grep -c .)
    init_toolchain
    INVENTORY_FILE="$inv"; : > "$inv"
    while IFS='|' read -r user docroot rep_core; do
        i=$((i + 1))
        if [[ ! -d "$docroot" ]] || ! id -u "$user" >/dev/null 2>&1; then
            print_warn "[${i}/${total}] ${docroot} — no longer exists, skipped"; continue
        fi
        core=$(grep -s '^\$wp_version' "${docroot}/wp-includes/version.php" | cut -d\' -f2)
        core="${core:-$rep_core}"
        PLUGIN_ROWS=""; THEME_ROWS=""; ok=0
        if resolve_wp_for_user "$user" "$docroot"; then
            ok=1
            wp_run "$user" "$docroot" 90 plugin list --fields=name,status,version,update_version --format=csv --skip-plugins --skip-themes
            [[ $WP_RC -eq 0 ]] && PLUGIN_ROWS=$(echo "$WP_OUT" | tail -n +2)
            wp_run "$user" "$docroot" 90 theme list  --fields=name,status,version,update_version --format=csv --skip-plugins --skip-themes
            [[ $WP_RC -eq 0 ]] && THEME_ROWS=$(echo "$WP_OUT" | tail -n +2)
            print_ok "[${i}/${total}] ${docroot}"
        else
            print_warn "[${i}/${total}] ${docroot} — WP-CLI could not run (core version only)"
        fi
        record_inventory "$user" "$docroot" "$core" "$ok"
    done <<< "$sites"
}

# Sets SELECTED_REPORT (.txt, may be empty) and SELECTED_INV (.tsv path).
select_report() {
    SELECTED_REPORT=""; SELECTED_INV=""
    local ts
    if [[ -n "$REPORT_ARG" ]]; then
        local f="$REPORT_ARG"
        [[ -f "$f" ]] || f="${REPORT_DIR}/${REPORT_ARG}"
        [[ -f "$f" ]] || { print_error "File not found: ${REPORT_ARG}"; return 1; }
        if [[ "$f" == *.tsv ]]; then SELECTED_INV="$f"; return 0; fi
        SELECTED_REPORT="$f"
    else
        local reports=() r
        while IFS= read -r r; do reports+=("$r"); done < <(ls -1 "${REPORT_DIR}"/wp_report_*.txt 2>/dev/null | sort -r | head -n 10)
        if [[ ${#reports[@]} -eq 0 ]]; then
            print_error "No scan reports found in ${REPORT_DIR}. Run a scan first."; return 1
        fi
        SELECTED_REPORT="${reports[0]}"
        if [[ -t 0 && ${#reports[@]} -gt 1 ]]; then
            echo -e "\n  ${BOLD}${C_CYAN}Available scan reports (newest first):${RESET}"
            local n=0 tag
            for r in "${reports[@]}"; do
                n=$((n + 1)); ts=$(basename "$r" .txt); ts=${ts#wp_report_}
                if [[ -s "${REPORT_DIR}/wp_inventory_${ts}.tsv" ]]; then tag="${C_GREEN}inventory saved${RESET}"
                else tag="${C_YELLOW}no inventory — will be rebuilt (light, read-only)${RESET}"; fi
                echo -e "    ${C_WHITE}${n})${RESET} ${ts}   ${tag}"
            done
            local choice
            read -r -p "  Select a report [1-${#reports[@]}, Enter = 1 (newest)]: " choice
            if [[ -n "$choice" ]]; then
                if [[ "$choice" =~ ^[0-9]+$ && $choice -ge 1 && $choice -le ${#reports[@]} ]]; then
                    SELECTED_REPORT="${reports[$((choice - 1))]}"
                else
                    print_error "Invalid selection: ${choice}"; return 1
                fi
            fi
        fi
    fi
    ts=$(basename "$SELECTED_REPORT" .txt); ts=${ts#wp_report_}
    SELECTED_INV="${REPORT_DIR}/wp_inventory_${ts}.tsv"
    return 0
}

# build_llm_prompt <account> <inventory file>
build_llm_prompt() {
    local cpuser="$1" inv="$2"
    local out="${LLM_PROMPT_DIR}/${cpuser}_llm_prompt.txt"
    local block; block=$(awk -F'|' -v u="$cpuser" '$1=="SITE"{keep=($2==u)} keep{print}' "$inv")
    [[ -n "$block" ]] || return 1
    local nsites; nsites=$(echo "$block" | grep -c '^SITE|')
    local inv_date; inv_date=$(grep -m1 '^META|' "$inv" | cut -d'|' -f2)
    inv_date="${inv_date:-unknown date}"
    mkdir -p "$LLM_PROMPT_DIR"

    {
    cat << PROMPT_HEAD
You are a WordPress security analyst working for a web hosting provider. Below is a
version inventory captured on ${inv_date} from ${nsites} WordPress site(s) belonging to one
customer. Today's date is $(date +%F); research disclosures as of today. Your job is to
(1) research publicly disclosed vulnerabilities that affect these EXACT versions and
(2) write a clear email to the customer about the ones that matter.

BEFORE YOU START
- You need live web access. If you cannot browse, say so and stop. Do NOT answer from
  memory: vulnerability data changes daily and this goes to a customer.
- Never invent or guess CVE IDs, affected-version ranges, fixed versions or links.
  Every finding must cite a source URL that you actually opened.

WHAT TO REPORT (a finding must meet ALL of these)
1. Severity: ${LLM_SEVERITY_SCOPE} only. (CVSS v3.x: Medium 4.0-6.9, High 7.0-8.9,
   Critical 9.0-10.0.) Ignore Low (below 4.0) and informational issues completely. If
   sources disagree on severity, use the higher published score and say which source.
2. Version match: the installed version is inside the advisory's affected range AND is
   lower than the fixed version (or no fix exists yet). Check the actual range in the
   advisory, not just its title. If installed version >= fixed version, it is NOT affected.
3. Realistically exploitable on a typical site:
   - Include: unauthenticated issues, and ones needing only a low-privilege account
     (subscriber, customer, contributor, author), e.g. RCE, arbitrary file upload or
     deletion, SQL injection, authentication bypass, privilege escalation, stored XSS
     reachable by low-privilege users, and similar.
   - Exclude: issues that require an administrator account (they already have full
     control), non-default or unusual settings, physical or local access, multisite-only
     issues, or purely theoretical chains with no practical attack path.
   - Raise priority and say so if there is a public proof of concept, the issue is
     listed in CISA KEV, or a source reports active exploitation.
4. Inactive plugins/themes: still check them. Many issues can be triggered by requesting
   the file directly even when the plugin is deactivated. Report such findings and
   recommend deleting the unused component.

WHERE TO LOOK
Wordfence Intelligence vulnerability database, Patchstack database, WPScan / WPVulnerability,
NVD, CISA KEV, plus the WordPress.org changelog and vendor security advisories.
Names below are WordPress.org slugs. For premium or custom components that are not on
WordPress.org, check the vendor's changelog and advisories; if you cannot verify, list
them under "Could not verify" in the internal summary and NOT in the customer email.

INVENTORY
PROMPT_HEAD

    local n=0 section="" kind a b c d e
    while IFS='|' read -r kind a b c d e; do
        case "$kind" in
            SITE)   # a=account b=docroot c=url d=core e=wp-cli ok
                n=$((n + 1)); section=""
                echo ""
                echo "------------------------------------------------------------"
                echo "SITE ${n} of ${nsites}: ${c:-(URL unavailable: $(basename "$b"))}"
                echo "WordPress core: ${d}"
                [[ "$e" != "1" ]] && echo "NOTE: plugin/theme inventory unavailable for this site (WP-CLI could not run). Core version only."
                ;;
            PLUGIN) # a=slug b=version c=status d=update
                [[ "$section" != "plugins" ]] && { echo "Plugins:"; section="plugins"; }
                echo "- ${a} (installed ${b}, ${c}, newer version available: ${d:-none})"
                ;;
            THEME)
                [[ "$section" != "themes" ]] && { echo "Themes:"; section="themes"; }
                echo "- ${a} (installed ${b}, ${c}, newer version available: ${d:-none})"
                ;;
        esac
    done <<< "$block"

    cat << PROMPT_TAIL

------------------------------------------------------------
OUTPUT FORMAT - follow exactly. The text will be copied into an email client, so it must
paste cleanly no matter which AI tool produced it.

FORMATTING RULES (apply to BOTH parts)
- Plain text only. NO tables, NO pipe characters, NO markdown (no # headings, no * or **
  or _ for emphasis, no backtick characters, no ">" quotes), no emojis, no HTML, no
  horizontal rules.
- Use only: short paragraphs, labeled lines written as "Label: value", and simple
  bullets that start with "- ". Separate blocks with exactly one blank line.
- Do not rely on indentation or alignment. Do not hard-wrap: keep each paragraph and each
  labeled line on a single line.
- Use straight quotes and ordinary hyphens only.
- Put each part inside its own plain-text code block so it can be copied exactly as
  written. Put nothing else inside the blocks.

PART 1 - INTERNAL SUMMARY (for the hosting technician, not the customer)
For each site, write the site line, then one block per qualifying finding, using exactly
these labels:

Site: <site URL>

Component: <slug> (<plugin, theme or WordPress core>)
Installed version: <version>
Severity: <Medium, High or Critical> (CVSS <score>, <source>)
Advisory: <CVE or advisory ID>
Access needed: <unauthenticated, or the lowest account role needed>
Fixed in: <version, or "no fix available">
Exploited in the wild or public PoC: <yes or no, with the source if yes>
Source: <URL you opened>

End Part 1 with two lists using "- " bullets, headed by the lines "Could not verify:" and
"Checked and clear:" so the technician can see what was covered.

PART 2 - CUSTOMER EMAIL (one email covering all sites above)
Layout, in this order:
1. A first line "Subject: <short, calm subject>", then a blank line.
2. Greeting using [Customer name], then a short intro paragraph: we reviewed the versions
   of WordPress, plugins and themes on your sites and found some with known security
   issues that attackers could use.
3. For each site, the line "Site: <site URL>" followed by one block per finding with
   exactly these labels, and one blank line between blocks:

Component: <name> (<plugin, theme or WordPress core>)
Installed version: <version>
Severity: <Medium, High or Critical>
What the issue allows: <one plain sentence, no jargon>
Recommended action: <for example "Update to 8.4.1" or "Deactivate and remove">

   If a site has no qualifying findings, write the site line followed by
   "No action needed based on our review." Do not call it secure.
4. A short "Recommended next steps:" list with "- " bullets: take a full backup first,
   apply the updates above, delete inactive plugins and themes that are not needed.
5. An offer to help with the updates, then a sign-off using [Your name] and [Company].

EMAIL CONTENT RULES
- Calm, factual, plain-language tone, no alarmism. Never say or imply the site has been
  hacked; say the installed versions are known to have security issues.
- No exploit steps, payloads or proof-of-concept details.
- Recommended action: if the "newer version available" in the inventory is at or above
  the fixed version, tell them to update to it; otherwise name the fixed version from the
  advisory. If no fix exists, recommend deactivating and removing the component or
  replacing it. For inactive components, recommend deleting them.
- Items you could not verify belong only in Part 1, never in the customer email.

PROMPT_TAIL
    } > "$out"
    print_ok "${cpuser}: ${nsites} site(s) → ${out}"
}

run_llm_mode() {
    local filter=("$@") u
    echo -e ""
    echo -e "${BOLD}${BG_BLUE}${C_WHITE}   LLM Vulnerability-Review Prompt Builder  (no scan, no changes)   ${RESET}"
    echo -e ""

    select_report || return 1
    [[ -n "$SELECTED_REPORT" ]] && print_info "Report    : $(basename "$SELECTED_REPORT")"

    if [[ -s "$SELECTED_INV" ]]; then
        print_ok "Saved inventory found — no WP-CLI needed: $(basename "$SELECTED_INV")"
    else
        if [[ -z "$SELECTED_REPORT" ]]; then
            print_error "Inventory file is missing or empty: ${SELECTED_INV}"; return 1
        fi
        local sites n
        sites=$(parse_report_sites "$SELECTED_REPORT")
        n=$(echo "$sites" | grep -c .)
        if [[ $n -eq 0 ]]; then
            print_error "No WordPress installations could be read from that report."; return 1
        fi
        print_warn "This report has no saved inventory. Rebuilding it needs a light, read-only"
        print_warn "WP-CLI pass over ${n} site(s): version lists only, nothing is changed or downloaded."
        if [[ -t 0 ]]; then
            local ans; read -r -p "  Continue? [Y/n]: " ans
            [[ "$ans" =~ ^[Nn] ]] && { print_info "Cancelled."; return 1; }
        fi
        echo ""
        rebuild_inventory "$sites" "$SELECTED_INV" || return 1
        print_ok "Inventory saved for next time: $(basename "$SELECTED_INV")"
    fi

    local users=()
    while IFS= read -r u; do users+=("$u"); done < <(awk -F'|' '$1=="SITE" && !seen[$2]++ {print $2}' "$SELECTED_INV")
    if [[ ${#users[@]} -eq 0 ]]; then print_error "Inventory contains no sites."; return 1; fi

    for u in "${filter[@]}"; do
        printf '%s\n' "${users[@]}" | grep -qx "$u" || print_warn "Account '${u}' is not in this inventory — skipped."
    done

    echo ""
    local made=0
    for u in "${users[@]}"; do
        if [[ ${#filter[@]} -gt 0 ]] && ! printf '%s\n' "${filter[@]}" | grep -qx "$u"; then continue; fi
        build_llm_prompt "$u" "$SELECTED_INV" && made=$((made + 1))
    done

    echo ""
    if [[ $made -eq 0 ]]; then print_error "No prompts were generated."; return 1; fi
    print_section "Prompts built :" "${made}"
    print_section "Location      :" "${LLM_PROMPT_DIR}/"
    echo -e "  ${DIM}${C_GRAY}Severity scope: ${LLM_SEVERITY_SCOPE}. Review the LLM's findings before emailing a customer.${RESET}\n"
}

print_update_table() {   # $1=label  $2=csv rows (name,current,available)
    print_warn "$1 with available updates:"
    printf "    ${BOLD}${C_GRAY}%-35s %-15s %-15s${RESET}\n" "Name" "Current" "Available"
    printf "    ${C_GRAY}%-35s %-15s %-15s${RESET}\n" \
        "$(printf '─%.0s' {1..33})" "$(printf '─%.0s' {1..13})" "$(printf '─%.0s' {1..13})"
    while IFS=',' read -r name cur avail; do
        [[ -z "$name" ]] && continue
        printf "    ${C_WHITE}%-35s${RESET} ${C_YELLOW}%-15s${RESET} ${C_GREEN}%-15s${RESET}\n" "$name" "$cur" "$avail"
    done <<< "$2"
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

    # ── Pick a PHP that actually works for this account ───────────────────────
    local WP_OK=1
    if resolve_wp_for_user "$cpuser" "$docroot"; then
        print_section "PHP Used          :" "$WP_PHP_USED"
    else
        WP_OK=0
        print_error "WP-CLI could not run on this site — WP-CLI based checks are skipped."
        print_item  "Reason: ${WP_FAIL_REASON}"
    fi

    PLUGIN_ROWS=""; THEME_ROWS=""

    # ── Core Checksum ─────────────────────────────────────────────────────────
    print_subheading "CORE FILE INTEGRITY"
    if [[ $WP_OK -eq 0 ]]; then
        print_warn "Skipped — WP-CLI unavailable (see reason above)."
    else
        wp_run "$cpuser" "$docroot" 120 core verify-checksums --skip-plugins --skip-themes
        local all_out unwanted_files modified_files
        all_out="${WP_OUT}"$'\n'"${WP_ERR_ALL}"
        unwanted_files=$(echo "$all_out" | grep 'File should not exist'          | sed 's/.*File should not exist: *//')
        modified_files=$(echo "$all_out" | grep "doesn't verify against checksum" | sed 's/.*checksum: *//')

        if [[ -n "$unwanted_files" || -n "$modified_files" ]]; then
            [[ -n "$unwanted_files" ]] && {
                print_warn "Files that should NOT exist in core:"
                while IFS= read -r f; do [[ -z "$f" ]] && continue; print_item "${C_RED}${f}${RESET}"; done <<< "$unwanted_files"
            }
            [[ -n "$modified_files" ]] && {
                print_warn "Core files that have been modified:"
                while IFS= read -r f; do [[ -z "$f" ]] && continue; print_item "${C_YELLOW}${f}${RESET}"; done <<< "$modified_files"
            }
        elif echo "$all_out" | grep -q 'Success: WordPress installation verifies'; then
            print_ok "Core checksum passed — no unexpected or modified files found."
        else
            print_warn "Core checksum result unclear: ${WP_ERR:-no output (exit ${WP_RC})}"
        fi
    fi

    # ── PHP Files in Uploads (does not need WP-CLI) ───────────────────────────
    print_subheading "PHP FILES IN UPLOADS DIRECTORY"
    local php_uploads
    php_uploads=$(find "${docroot}/wp-content/uploads/" -type f -iname '*.php' 2>/dev/null)
    if [[ -z "$php_uploads" ]]; then
        print_ok "No PHP files found in uploads."
    else
        print_error "PHP files found in uploads (should not exist):"
        while IFS= read -r f; do [[ -z "$f" ]] && continue; print_item "${C_RED}${f}${RESET}"; done <<< "$php_uploads"
    fi

    # ── Plugin Status ─────────────────────────────────────────────────────────
    print_subheading "PLUGIN STATUS"
    if [[ $WP_OK -eq 0 ]]; then
        print_warn "Skipped — WP-CLI unavailable."
    else
        # verify-checksums exits non-zero when it finds problems, so only parse output here
        wp_run "$cpuser" "$docroot" 180 plugin verify-checksums --all --format=csv --skip-plugins --skip-themes
        local plugin_checksum_fail
        plugin_checksum_fail=$(echo "$WP_OUT" | grep 'File was added' | cut -d, -f1 | sort -u)
        if [[ -n "$plugin_checksum_fail" ]]; then
            print_warn "Plugins with extra/added files (manual review recommended):"
            while IFS= read -r p; do [[ -z "$p" ]] && continue; print_item "${C_YELLOW}${p}${RESET}"; done <<< "$plugin_checksum_fail"
        elif [[ -z "$WP_OUT" && $WP_RC -ne 0 && -n "$WP_ERR" && "$WP_ERR" != Warning* ]]; then
            print_warn "Plugin checksum check could not run: ${WP_ERR}"
        else
            print_ok "No extra files found in checksum-verifiable plugins."
        fi

        wp_run "$cpuser" "$docroot" 90 plugin list --fields=name,status,version,update_version --format=csv --skip-plugins --skip-themes
        if [[ $WP_RC -ne 0 ]]; then
            print_warn "Could not check plugin updates: ${WP_ERR:-exit ${WP_RC}}"
        else
            PLUGIN_ROWS=$(echo "$WP_OUT" | tail -n +2)
            local plugin_updates
            plugin_updates=$(echo "$PLUGIN_ROWS" | awk -F, 'NF>=4 && $2!="dropin" && $4!="" {print $1","$3","$4}')
            if [[ -z "$plugin_updates" ]]; then print_ok "All plugins are up to date."
            else print_update_table "Plugins" "$plugin_updates"; fi
        fi
    fi

    # ── Theme Status ──────────────────────────────────────────────────────────
    print_subheading "THEME STATUS"
    if [[ $WP_OK -eq 0 ]]; then
        print_warn "Skipped — WP-CLI unavailable."
    else
        wp_run "$cpuser" "$docroot" 90 theme list --fields=name,status,version,update_version --format=csv --skip-plugins --skip-themes
        if [[ $WP_RC -ne 0 ]]; then
            print_warn "Could not check theme updates: ${WP_ERR:-exit ${WP_RC}}"
        else
            THEME_ROWS=$(echo "$WP_OUT" | tail -n +2)
            local theme_updates
            theme_updates=$(echo "$THEME_ROWS" | awk -F, 'NF>=4 && $4!="" {print $1","$3","$4}')
            if [[ -z "$theme_updates" ]]; then print_ok "All themes are up to date."
            else print_update_table "Themes" "$theme_updates"; fi
        fi
    fi

    record_inventory "$cpuser" "$docroot" "$version" "$WP_OK"

    # ── Admin Users ───────────────────────────────────────────────────────────
    print_subheading "ADMINISTRATOR ACCOUNTS"
    if [[ $WP_OK -eq 0 ]]; then
        print_warn "Skipped — WP-CLI unavailable."
    else
        wp_run "$cpuser" "$docroot" 60 user list --role=administrator --fields=ID,user_login,user_email,user_registered --format=csv --skip-plugins --skip-themes
        local admins; admins=$(echo "$WP_OUT" | tail -n +2)
        if [[ $WP_RC -ne 0 ]]; then
            print_warn "Could not list administrators: ${WP_ERR:-exit ${WP_RC}}"
        elif [[ -z "$admins" ]]; then
            print_warn "No administrator accounts returned."
        else
            printf "    ${BOLD}${C_GRAY}%-6s %-25s %-35s %-20s${RESET}\n" "ID" "Username" "Email" "Registered"
            printf "    ${C_GRAY}%-6s %-25s %-35s %-20s${RESET}\n" \
                "$(printf '─%.0s' {1..4})" "$(printf '─%.0s' {1..23})" \
                "$(printf '─%.0s' {1..33})" "$(printf '─%.0s' {1..18})"
            while IFS=',' read -r id login email reg; do
                printf "    ${C_WHITE}%-6s${RESET} ${C_CYAN}%-25s${RESET} ${C_GRAY}%-35s %-20s${RESET}\n" "$id" "$login" "$email" "$reg"
            done <<< "$admins"
        fi
    fi

    # ── Remediation Actions ───────────────────────────────────────────────────
    print_subheading "REMEDIATION ACTIONS"

    if [[ $WP_OK -eq 1 ]]; then
        print_action "Re-downloading WordPress core v${version} (core files only, wp-content untouched)..."
        wp_run "$cpuser" "$docroot" 120 core download --force --skip-content --version="$version" --skip-plugins --skip-themes
        if   [[ $WP_RC -eq 0 ]]; then print_ok    "Core files restored."
        else                          print_error "Core download failed: ${WP_ERR:-exit ${WP_RC}}"
        fi
    else
        print_warn "Core re-download skipped — WP-CLI unavailable."
    fi

    print_action "Setting PHP file permissions to 644..."
    timeout --kill-after=10 120 setsid su - "$cpuser" -s /bin/bash -c \
        "find \"$docroot\" -type f -iname '*.php' -exec chmod 644 {} \;" 2>/dev/null </dev/null
    case $? in
        0)       print_ok    "Permissions updated." ;;
        124|137) print_error "Permission update timed out and was force-killed." ;;
        *)       print_error "Permission update failed." ;;
    esac

    if [[ $WP_OK -eq 1 ]]; then
        print_action "Updating WordPress database..."
        wp_run "$cpuser" "$docroot" 60 core update-db --skip-plugins --skip-themes
        if   [[ $WP_RC -eq 0 ]]; then print_ok    "Database updated."
        else                          print_error "Database update failed: ${WP_ERR:-exit ${WP_RC}}"
        fi

        print_action "Shuffling wp-config salts..."
        wp_run "$cpuser" "$docroot" 30 config shuffle-salts --skip-plugins --skip-themes
        if   [[ $WP_RC -eq 0 ]]; then print_ok    "Salts refreshed."
        else                          print_error "Salt shuffle failed: ${WP_ERR:-exit ${WP_RC}}"
        fi
    else
        print_warn "Database update and salt shuffle skipped — WP-CLI unavailable."
    fi

    echo -e ""
}

# ══════════════════════════════════════════════════════════════════════════════
#  PROCESS ALL WP INSTALLATIONS FOR ONE ACCOUNT
# ══════════════════════════════════════════════════════════════════════════════

process_user() {
    local cpuser="$1"
    local homedir
    homedir=$(get_user_homedir "$cpuser")

    if [[ -z "$homedir" ]]; then
        print_error "Could not determine home directory for '${cpuser}'. Skipping."
        return
    fi

    # Label header differently per panel
    case "$PANEL_TYPE" in
        plesk)     print_user_header "Plesk Account" "$cpuser" ;;
        interworx) print_user_header "InterWorx User" "$cpuser" ;;
        cpanel)    print_user_header "cPanel User  " "$cpuser" ;;
        *)         print_user_header "System User  " "$cpuser" ;;
    esac

    local doctroots=()
    while IFS= read -r wpdir; do
        local dir
        dir=$(dirname "$wpdir")
        if is_cache_path "$dir"; then
            print_info "Skipping cache path: $dir"
            continue
        fi
        doctroots+=("$dir")
    done < <(find "$homedir" -type d -name 'wp-content' 2>/dev/null | sort -u)

    local total=${#doctroots[@]}

    if [[ $total -eq 0 ]]; then
        print_warn "No WordPress installations found for: ${cpuser} (home: ${homedir})"
        print_user_summary "$cpuser" 0
        echo 0 >> "$_SITE_COUNT_FILE"
        return
    fi

    print_info "Found ${total} WordPress installation(s) under ${homedir}"

    local idx=0
    for docroot in "${doctroots[@]}"; do
        idx=$((idx + 1))
        scan_wp_installation "$docroot" "$cpuser" "$idx" "$total"
    done

    print_user_summary "$cpuser" "$total"
    echo "$total" >> "$_SITE_COUNT_FILE"
}

init_toolchain() {
# ── Step 2: Build the list of PHP binaries to try (resolved per account later) ─
# error_reporting=1 (E_ERROR only) hides warning noise but still shows fatal errors on stderr
PHP_FLAGS="-d error_reporting=1 -d display_errors=stderr"
PHP_TRY=()
if [[ -n "${WP_PHP_BIN:-}" ]]; then
    PHP_TRY=("$WP_PHP_BIN")                       # manual override
else
    PHP_TRY=("php")                               # the account's own PHP first (same as a manual login)
    while IFS= read -r p; do
        [[ -x "$p" ]] && PHP_TRY+=("$p")
    done < <(ls -1d /opt/cpanel/ea-php*/root/usr/bin/php /opt/alt/php*/usr/bin/php /opt/plesk/php/*/bin/php /opt/remi/php*/root/usr/bin/php 2>/dev/null | sort -rV)
    for p in /usr/local/cpanel/3rdparty/bin/php /usr/bin/php /usr/local/bin/php; do
        [[ -x "$p" ]] && PHP_TRY+=("$p")
    done
fi
PHP_BIN="auto — tested per account (${#PHP_TRY[@]} candidates)"

# ── Step 3: Resolve WP-CLI binary ─────────────────────────────────────────────
WP_BIN=$(find_wp_bin)

if [[ -z "$WP_BIN" ]]; then
    echo -e "    ${C_RED}✖  ${RESET}WP-CLI not found. Install it with:"
    echo -e "    ${C_CYAN}   curl -O https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar${RESET}"
    echo -e "    ${C_CYAN}   chmod +x wp-cli.phar && mv wp-cli.phar /usr/local/bin/wp${RESET}"
    exit 1
fi
}

# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

# ── Step 1: Detect panel ──────────────────────────────────────────────────────
PANEL_TYPE=$(detect_panel)

# ── --llm-prompt: separate mode, no scan ──────────────────────────────────────
if [[ "$MODE" == "llm" ]]; then
    run_llm_mode "$@"
    exit $?
fi

# ── Scan mode: resolve PHP candidates + WP-CLI ────────────────────────────────
init_toolchain

# ── Step 4: Print banner (needs PHP_BIN, WP_BIN, PANEL_TYPE resolved) ────────
print_banner
echo -e "    ${C_GREEN}✔  ${RESET}Panel detected  : ${BOLD}${C_WHITE}${PANEL_TYPE}${RESET}"
echo -e "    ${C_GREEN}✔  ${RESET}PHP binary      : ${BOLD}${C_WHITE}${PHP_BIN}${RESET}"
echo -e "    ${C_GREEN}✔  ${RESET}WP-CLI binary   : ${BOLD}${C_WHITE}${WP_BIN}${RESET}"
echo -e ""

# ── Step 5: Temp file for site counts ─────────────────────────────────────────
_SITE_COUNT_FILE=$(mktemp)

# ── Step 6: Accept usernames ──────────────────────────────────────────────────
# Mode 1: ./script.sh user1 user2 user3 ...
# Mode 2: interactive — paste a block of names, then press Ctrl+D
cpusers=()

if [[ $# -gt 0 ]]; then
    cpusers=("$@")
else
    echo -e "${BOLD}${C_CYAN}Enter account username(s).${RESET}"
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

# ── Step 7: Process each user ─────────────────────────────────────────────────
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

# ── Step 8: Grand total + summary ─────────────────────────────────────────────
grand_total_sites=0
while IFS= read -r n; do
    grand_total_sites=$((grand_total_sites + n))
done < "$_SITE_COUNT_FILE"

print_final_summary "$total_users_processed" "$grand_total_sites"
# EXIT trap fires → _build_html runs → HTML report is written
