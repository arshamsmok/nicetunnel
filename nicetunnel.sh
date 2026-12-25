#!/usr/bin/env bash
# NiceTunnel manager: interactive menu for creating and managing tunnels.
# Author: Arsham Smoke - MIT License (see LICENSE)
# Installed as /usr/local/bin/nicetunnel by install.sh. Open it with:  nicetunnel
#
# Display options (environment variables):
#   NICETUNNEL_THEME=ocean|sunset|matrix|mono   color theme (also changeable from the menu)
#   NICETUNNEL_ASCII=1                          plain characters if boxes/arrows look broken
#   NICETUNNEL_SIMPLE=1                         numbered prompts instead of arrow-key lists
#   NO_COLOR=1                                  no colors at all
#   NICETUNNEL_NO_ANIM=1                        skip the startup logo animation

VERSION="1.2.0"
CONF_DIR="${NICETUNNEL_CONF_DIR:-/etc/nicetunnel}"
APP_DIR="${NICETUNNEL_APP_DIR:-/opt/nicetunnel}"
BIN_PATH="${NICETUNNEL_BIN:-/usr/local/bin/nicetunnel}"
UNIT_FILE="${NICETUNNEL_UNIT_DIR:-/etc/systemd/system}/nicetunnel@.service"
PANEL_UNIT="${NICETUNNEL_UNIT_DIR:-/etc/systemd/system}/nicetunnel-panel.service"
SYSCTL_FILE="${NICETUNNEL_SYSCTL_DIR:-/etc/sysctl.d}/99-nicetunnel.conf"
TTY="${NICETUNNEL_TTY:-/dev/tty}"
MAX_SLOT=10

# --------------------------------------------------------------------------
# look & feel: colors, glyphs, themes
# --------------------------------------------------------------------------
COLOR=0; C256=0; ASCII=0
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then COLOR=1; fi
case "${TERM:-}:${COLORTERM:-}" in *256color*|*truecolor*|*24bit*) C256=1 ;; esac
if [ "${NICETUNNEL_ASCII:-0}" = 1 ] || [ "${TERM:-}" = linux ]; then ASCII=1; fi

if [ "$ASCII" = 1 ]; then
  BLK='#'; CHK='+'; DOT='-'; PTR='>'; HR='-'; UPDN='up/down'
else
  BLK='█'; CHK='✓'; DOT='·'; PTR='❯'; HR='─'; UPDN='↑/↓'
fi

THEME="${NICETUNNEL_THEME:-$(cat "$CONF_DIR/theme" 2>/dev/null)}"
case "$THEME" in ocean|sunset|matrix|mono) ;; *) THEME=ocean ;; esac

set_colors() {
  NC=""; BD=""; REV=""; A=""; GR=""; DM=""; RD=""; YL=""; PAL=()
  [ "$COLOR" = 1 ] || return 0
  NC=$'\033[0m'; BD=$'\033[1m'; REV=$'\033[7m'
  if [ "$C256" = 1 ]; then
    GR=$'\033[38;5;42m'; DM=$'\033[38;5;245m'; RD=$'\033[38;5;203m'; YL=$'\033[38;5;221m'
    local acc
    case "$THEME" in
      sunset) PAL=(226 220 214 208 202 197 198 163); acc=208 ;;
      matrix) PAL=(22 28 34 40 46 82 118 154);       acc=46  ;;
      mono)   PAL=(240 243 246 249 252 255);         acc=255 ;;
      *)      PAL=(49 44 39 33 27 63 99 135);        acc=45  ;;
    esac
    A=$'\033[38;5;'"${acc}m"
  else
    GR=$'\033[32m'; DM=$'\033[2m'; RD=$'\033[31m'; YL=$'\033[33m'; A=$'\033[36m'
  fi
}
set_colors

say()  { printf '%s\n' "$*"; }
ok()   { printf '%s%s%s\n' "$GR" "$*" "$NC"; }
warn() { printf '%s%s%s\n' "$YL" "$*" "$NC"; }
err()  { printf '%s%s%s\n' "$RD" "$*" "$NC" >&2; }
kv()   { printf '  %s%-14s%s %s\n' "$DM" "$1" "$NC" "$2"; }

term_cols() {
  local c
  c="$(tput cols 2>/dev/null)"
  if [[ "$c" =~ ^[0-9]+$ ]] && [ "$c" -gt 0 ]; then echo "$c"; else echo 80; fi
}

hr() {
  local w i s=""
  w=$(( $(term_cols) - 4 ))
  [ "$w" -gt 58 ] && w=58
  [ "$w" -lt 10 ] && w=10
  for ((i = 0; i < w; i++)); do s+="$HR"; done
  printf '  %s%s%s\n' "$DM" "$s" "$NC"
}

# 5-row block font (# = filled cell). The glyph is swapped in when printing,
# so this also works when the server locale is not UTF-8.
declare -A GL=(
  [N0]='#   #' [N1]='##  #' [N2]='# # #' [N3]='#  ##' [N4]='#   #'
  [I0]='#####' [I1]='  #  ' [I2]='  #  ' [I3]='  #  ' [I4]='#####'
  [C0]=' ####' [C1]='#    ' [C2]='#    ' [C3]='#    ' [C4]=' ####'
  [E0]='#####' [E1]='#    ' [E2]='#### ' [E3]='#    ' [E4]='#####'
  [T0]='#####' [T1]='  #  ' [T2]='  #  ' [T3]='  #  ' [T4]='  #  '
  [U0]='#   #' [U1]='#   #' [U2]='#   #' [U3]='#   #' [U4]=' ### '
  [L0]='#    ' [L1]='#    ' [L2]='#    ' [L3]='#    ' [L4]='#####'
)

banner() {
  local word=NICETUNNEL r i c n idx pn line out ch
  if [ "$(term_cols)" -lt 66 ]; then
    printf '  %s%sNiceTunnel%s\n' "$A" "$BD" "$NC"
    return
  fi
  pn=${#PAL[@]}
  for r in 0 1 2 3 4; do
    line=""
    for ((i = 0; i < ${#word}; i++)); do line+="${GL[${word:i:1}$r]} "; done
    n=${#line}; out=""
    for ((c = 0; c < n; c++)); do
      ch="${line:c:1}"
      if [ "$ch" = "#" ]; then
        if [ "$pn" -gt 0 ]; then
          idx=$(( c * (pn - 1) / (n - 2) ))   # n-2: the last column is a blank gap
          [ "$idx" -ge "$pn" ] && idx=$((pn - 1))
          out+=$'\033[38;5;'"${PAL[idx]}m${BLK}"
        else
          out+="${A}${BLK}"
        fi
      else
        out+=" "
      fi
    done
    printf '  %s%s\n' "$out" "$NC"
  done
}

header() {
  [ "$COLOR" = 1 ] && printf '\033[H\033[2J'
  echo
  banner
  printf '  %s%s v%s %s  %sReverse, spoof and gaming tunnels for two servers%s\n' "$REV" "$A" "$VERSION" "$NC" "$DM" "$NC"
  printf '  %smade by Arsham Smoke%s\n' "$DM" "$NC"
  hr
  echo
}

# One-time "cool" boot animation shown the first time the menu opens in a
# session (right after install, or any fresh login): the NICETUNNEL logo
# wipes in left-to-right in the theme's gradient, then a short colored
# status sequence plays before the normal header() takes over.
# Degrades to nothing (falls straight through to the plain header()) when
# there's no point animating: NICETUNNEL_NO_ANIM=1, no color, ASCII mode,
# no real tty, a narrow terminal, or a bash too old for namerefs.
boot_sequence() {
  [ -n "${BOOT_DONE:-}" ] && return
  BOOT_DONE=1
  [ "${NICETUNNEL_NO_ANIM:-0}" = 1 ] && return
  [ "$COLOR" = 1 ] && [ "$ASCII" = 0 ] && [ -t 1 ] || return
  [ "$(term_cols)" -ge 66 ] || return
  [ "${BASH_VERSINFO[0]}" -gt 4 ] || { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -ge 3 ]; } || return

  local word=NICETUNNEL r i c n idx pn line ch frames f step shown m mi
  local -a ROW0=() ROW1=() ROW2=() ROW3=() ROW4=()
  pn=${#PAL[@]}

  printf '\033[H\033[2J\033[?25l'
  echo

  for r in 0 1 2 3 4; do
    line=""
    for ((i = 0; i < ${#word}; i++)); do line+="${GL[${word:i:1}$r]} "; done
    n=${#line}
    local -n rowref="ROW$r"
    for ((c = 0; c < n; c++)); do
      ch="${line:c:1}"
      if [ "$ch" = "#" ]; then
        if [ "$pn" -gt 0 ]; then
          idx=$(( c * (pn - 1) / (n - 2) ))
          [ "$idx" -ge "$pn" ] && idx=$((pn - 1))
          rowref+=($'\033[38;5;'"${PAL[idx]}m${BLK}")
        else
          rowref+=("${A}${BLK}")
        fi
      else
        rowref+=(" ")
      fi
    done
  done

  printf '\033[s'
  frames=14
  for ((f = 1; f <= frames; f++)); do
    printf '\033[u'
    step=$(( n * f / frames ))
    for r in 0 1 2 3 4; do
      local -n rr="ROW$r"
      shown=""
      for ((c = 0; c < step; c++)); do shown+="${rr[c]}"; done
      printf '  %s%s\033[K\n' "$shown" "$NC"
    done
    sleep 0.02
  done

  printf '\033[u'
  for r in 0 1 2 3 4; do
    local -n rr="ROW$r"
    shown=""
    for ((c = 0; c < n; c++)); do shown+="${rr[c]}"; done
    printf '  %s%s\033[K\n' "$shown" "$NC"
  done

  printf '  %s%s v%s%s  %sReverse, spoof and gaming tunnels for two servers%s\033[K\n' "$REV" "$A" "$VERSION" "$NC" "$DM" "$NC"
  printf '  %smade by Arsham Smoke%s\033[K\n' "$DM" "$NC"

  local -a msgs=("Linking Iran and Foreign relays" "Warming up the Rust engine" "Checking saved tunnels" "Ready")
  mi=0
  for m in "${msgs[@]}"; do
    if [ "$pn" -gt 0 ]; then
      printf '\r  \033[38;5;%sm%s %s%s\033[K' "${PAL[mi]}" "$CHK" "$m" "$NC"
      mi=$(( (mi + 1) % pn ))
    else
      printf '\r  %s%s %s%s\033[K' "$GR" "$CHK" "$m" "$NC"
    fi
    sleep 0.12
  done
  printf '\n'
  hr
  echo
  printf '\033[?25h'
  sleep 0.1
}

# --------------------------------------------------------------------------
# input helpers (all input comes from fd 3, the real terminal)
# --------------------------------------------------------------------------

# ask "prompt" [default] -> $REPLY ; returns 1 when the user typed "<" (go back)
ask() {
  printf '%s?%s %s%s%s' "$A" "$NC" "$BD" "$1" "$NC"
  [ -n "${2:-}" ] && printf ' %s(%s)%s' "$DM" "$2" "$NC"
  printf ' %s%s%s ' "$A" "$PTR" "$NC"
  IFS= read -r REPLY <&3 || { echo; exit 1; }
  REPLY="${REPLY//$'\r'/}"
  REPLY="${REPLY#"${REPLY%%[![:space:]]*}"}"
  REPLY="${REPLY%"${REPLY##*[![:space:]]}"}"
  [ "$REPLY" = "<" ] && return 1
  REPLY="${REPLY:-${2:-}}"
  return 0
}

yesno() { ask "$1 [y/n]" "${2:-n}"; [[ "$REPLY" =~ ^[Yy] ]]; }
pause() { printf '\n  %sPress Enter to continue...%s' "$DM" "$NC"; read -r _ <&3 || true; echo; }

# _btn_color INDEX -> an SGR color sequence, cycling through the theme's
# gradient (256-color) or a small fallback set (16-color / no truecolor).
# This is what gives menu "buttons" their RGB look, in every theme.
_btn_color() {
  local i=$(( $1 < 0 ? 0 : $1 )) pn=${#PAL[@]}
  if [ "$COLOR" = 1 ] && [ "$C256" = 1 ] && [ "$pn" -gt 0 ]; then
    printf '\033[38;5;%sm' "${PAL[$(( i % pn ))]}"
  elif [ "$COLOR" = 1 ]; then
    local -a fb=("$A" "$GR" "$YL" "$RD")
    printf '%s' "${fb[$(( i % 4 ))]}"
  fi
}

_sel_draw() { # uses n lw maxd sel labels descs from select_menu
  local j d bc chip lc line
  for ((j = 0; j < n; j++)); do
    d="${descs[j]:0:maxd}"
    bc="$(_btn_color "$j")"
    chip="${bc}${REV} ${keys[j]} ${NC}"
    if [ "$j" -eq "$sel" ]; then
      lc="${A}${BD}"
      printf -v line '  %s%s%s %s %s%-*s%s  %s%s%s' \
        "$A" "$PTR" "$NC" "$chip" "$lc" "$lw" "${labels[j]}" "$NC" "$A" "$d" "$NC"
    else
      printf -v line '    %s %-*s  %s%s%s' \
        "$chip" "$lw" "${labels[j]}" "$DM" "$d" "$NC"
    fi
    printf '\033[2K%s\n' "$line"
  done
  printf '\033[2K  %s%s move %s Enter select %s Esc back%s\n' "$DM" "$UPDN" "$DOT" "$DOT" "$NC"
}

# select_menu "Question" "key|label|description" ...
#   arrow keys + Enter, or press the key's number. Esc goes back.
#   sets SEL (key) and SEL_LABEL; returns 1 when the user goes back.
select_menu() {
  local q="$1"; shift
  local -a keys=() labels=() descs=()
  local item rest n=0 lw=0 i sel=0 maxd k k2 act=""
  for item in "$@"; do
    keys[n]="${item%%|*}"
    rest="${item#*|}"
    labels[n]="${rest%%|*}"
    if [[ "$rest" == *"|"* ]]; then descs[n]="${rest#*|}"; else descs[n]=""; fi
    [ "${#labels[n]}" -gt "$lw" ] && lw=${#labels[n]}
    n=$((n + 1))
  done

  if [ -t 3 ] && [ -t 1 ] && [ "$COLOR" = 1 ] && [ "${NICETUNNEL_SIMPLE:-0}" != 1 ]; then
    maxd=$(( $(term_cols) - lw - 10 )); [ "$maxd" -lt 8 ] && maxd=8
    printf '%s?%s %s%s%s\n' "$A" "$NC" "$BD" "$q" "$NC"
    printf '\033[?25l'
    _sel_draw
    while [ -z "$act" ]; do
      IFS= read -rsn1 -u 3 k || { printf '\033[?25h\n'; exit 1; }
      case "$k" in
        $'\x1b')
          k2=""; read -rsn2 -t 0.1 -u 3 k2 || true
          case "$k2" in
            '[A'|'OA') sel=$(( (sel + n - 1) % n )) ;;
            '[B'|'OB') sel=$(( (sel + 1) % n )) ;;
            '') act=back ;;
          esac ;;
        '') act=accept ;;
        '<'|q|Q) act=back ;;
        [0-9])
          for ((i = 0; i < n; i++)); do
            [ "${keys[i]}" = "$k" ] && { sel=$i; act=accept; }
          done ;;
      esac
      if [ -z "$act" ]; then printf '\033[%dA' $((n + 1)); _sel_draw; fi
    done
    printf '\033[?25h'
    [ "$act" = back ] && return 1
    SEL="${keys[sel]}"; SEL_LABEL="${labels[sel]}"
    return 0
  fi

  # plain numbered list (no terminal, or NICETUNNEL_SIMPLE=1)
  printf '%s?%s %s%s%s\n' "$A" "$NC" "$BD" "$q" "$NC"
  for ((i = 0; i < n; i++)); do
    printf '    %s%s%s)%s %-*s  %s%s%s\n' "$(_btn_color "$i")" "$BD" "${keys[i]}" "$NC" "$lw" "${labels[i]}" "$DM" "${descs[i]}" "$NC"
  done
  while true; do
    ask "Choose" || return 1
    for ((i = 0; i < n; i++)); do
      if [ "${keys[i]}" = "$REPLY" ]; then SEL="${keys[i]}"; SEL_LABEL="${labels[i]}"; return 0; fi
    done
    err "Invalid choice."
  done
}

is_port() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
valid_host() { [[ "$1" =~ ^[A-Za-z0-9._:-]+$ ]]; }
valid_token() { [[ "$1" =~ ^[A-Za-z0-9._-]{16,}$ ]]; }
valid_ipv4() {
  local o
  [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  for o in ${1//./ }; do [ "$((10#$o))" -le 255 ] || return 1; done
}
# host:port (host may be an IPv4 address or a name)
valid_hostport() { [[ "$1" =~ ^[A-Za-z0-9._-]+:[0-9]+$ ]] && is_port "${1##*:}"; }
# list of spoof addresses; the engine does the real parsing. Sets SPOOF_COUNT.
valid_spoof_list() {
  [[ "$1" =~ ^[A-Za-z0-9./,@_:-]+$ ]] || return 1
  SPOOF_COUNT="$(python3 "$APP_DIR/nicetunnel.py" spoof-check --ips "$1" 2>/dev/null)" || return 1
  [[ "$SPOOF_COUNT" =~ ^[0-9]+$ ]]
}
engine() { python3 "$APP_DIR/nicetunnel.py" "$@"; }

# 443,8443:8080  (public[:target])
valid_ports() {
  local item a b
  local -a items
  [ -n "$1" ] || return 1
  IFS=',' read -ra items <<<"$1"
  for item in "${items[@]}"; do
    a="${item%%:*}"; b="${item#*:}"
    is_port "$a" && is_port "$b" || return 1
  done
}

port_in_use() { ss -H -lnt "sport = :$1" 2>/dev/null | grep -q .; }
udp_port_in_use() { ss -H -lnu "sport = :$1" 2>/dev/null | grep -q .; }
gen_token() { python3 -c 'import secrets; print(secrets.token_hex(16))'; }

# --------------------------------------------------------------------------
# slots (each slot = one independent tunnel = one systemd instance)
# --------------------------------------------------------------------------
slot_file()   { echo "$CONF_DIR/slot$1.env"; }
slot_exists() { [ -f "$(slot_file "$1")" ]; }
slot_state()  { local s; s="$(systemctl is-active "nicetunnel@$1" 2>/dev/null)"; echo "${s:-unknown}"; }

list_slots() {
  local n
  for n in $(seq 1 "$MAX_SLOT"); do slot_exists "$n" && echo "$n"; done
}

first_free_slot() {
  local n
  for n in $(seq 1 "$MAX_SLOT"); do
    slot_exists "$n" || { echo "$n"; return; }
  done
  echo 1
}

load_slot() {
  TYPE=tcp; ROLE=""; BRIDGE=""; PORTS=""; SERVER_IP=""; TARGET_HOST=""; NICETUNNEL_TOKEN=""
  TRANSPORT=""; TPORT=""; PEER_IP=""; SPOOF_IPS=""; LISTEN_PORT=""; FORWARD=""; ENGINE=python
  UDP_PORTS=""
  # shellcheck disable=SC1090
  . "$(slot_file "$1")"
}

rust_available() { [ -x "$APP_DIR/nicetunnel-rs" ]; }

write_slot() { # slot role bridge ports server_ip target_host token engine   (reverse TCP tunnel)
  local args
  if [ "$2" = server ]; then
    args="server --bridge $3 --ports $4"
  else
    args="client --server $5 --bridge $3 --target-host $6"
  fi
  args="$args --slot $1 --stats-dir $CONF_DIR/stats"
  mkdir -p "$CONF_DIR" && chmod 700 "$CONF_DIR" || return 1
  (
    umask 077
    cat >"$(slot_file "$1")" <<EOF
TYPE=tcp
ROLE=$2
BRIDGE=$3
PORTS=$4
SERVER_IP=$5
TARGET_HOST=$6
NICETUNNEL_TOKEN=$7
ENGINE=${8:-python}
RT_ARGS="$args"
EOF
  )
}

# slot role bridge ports udp_ports server_ip target_host token  (gaming tunnel - always Rust)
#   role server = Iran side (exposes the ports publicly)
#   role client = foreign side (forwards to target_host, same as a reverse-tunnel client)
# ports and udp_ports are each optional but at least one must be non-empty (checked by the wizard).
write_gaming_slot() {
  local args
  if [ "$2" = server ]; then
    args="server --bridge $3"
    [ -n "$4" ] && args="$args --ports $4"
    [ -n "$5" ] && args="$args --udp-ports $5"
  else
    args="client --server $6 --bridge $3 --target-host $7"
  fi
  args="$args --slot $1 --stats-dir $CONF_DIR/stats"
  mkdir -p "$CONF_DIR" && chmod 700 "$CONF_DIR" || return 1
  (
    umask 077
    cat >"$(slot_file "$1")" <<EOF
TYPE=gaming
ROLE=$2
BRIDGE=$3
PORTS=$4
SERVER_IP=$6
TARGET_HOST=$7
NICETUNNEL_TOKEN=$8
ENGINE=rust
UDP_PORTS=$5
RT_ARGS="$args"
EOF
  )
}

# slot role transport port peer_ip spoof_ips listen_port forward token engine  (spoof tunnel)
#   role server = Iran side (entry, apps send UDP to listen_port)
#   role client = foreign side (exit, forwards to "forward" = host:port)
write_spoof_slot() {
  local args
  args="--peer $5 --spoof-ip $6 --transport $3 --port $4"
  if [ "$2" = server ]; then
    args="spoof-entry $args --listen-port $7"
  else
    args="spoof-exit $args --forward $8"
  fi
  args="$args --slot $1 --stats-dir $CONF_DIR/stats"
  mkdir -p "$CONF_DIR" && chmod 700 "$CONF_DIR" || return 1
  (
    umask 077
    cat >"$(slot_file "$1")" <<EOF
TYPE=spoof
ROLE=$2
TRANSPORT=$3
TPORT=$4
PEER_IP=$5
SPOOF_IPS=$6
LISTEN_PORT=$7
FORWARD=$8
NICETUNNEL_TOKEN=$9
ENGINE=${10:-python}
RT_ARGS="$args"
EOF
  )
}

role_name() { if [ "$1" = server ]; then echo "Iran"; else echo "Foreign"; fi; }
type_name() { case "$1" in spoof) echo "Spoof" ;; gaming) echo "Gaming" ;; *) echo "TCP" ;; esac; }

print_slots() {
  local n what found=0 st col
  printf '  %s%-5s %-9s %-6s %-30s %s%s\n' "$BD" Slot Side Type Details State "$NC"
  for n in $(list_slots); do
    found=1
    load_slot "$n"
    if [ "$TYPE" = spoof ]; then
      if [ "$ROLE" = server ]; then what="$TRANSPORT:$TPORT, apps -> :$LISTEN_PORT"; else what="$TRANSPORT:$TPORT, to $FORWARD"; fi
    elif [ "$TYPE" = gaming ]; then
      if [ "$ROLE" = server ]; then
        what="bridge $BRIDGE"
        [ -n "$PORTS" ] && what="$what, tcp $PORTS"
        [ -n "$UDP_PORTS" ] && what="$what, udp $UDP_PORTS"
      else
        what="to $SERVER_IP:$BRIDGE"
      fi
    elif [ "$ROLE" = server ]; then
      what="bridge $BRIDGE, ports $PORTS"
    else
      what="to $SERVER_IP:$BRIDGE"
    fi
    st="$(slot_state "$n")"
    if [ "$st" = active ]; then col="$GR"; else col="$RD"; fi
    printf '  %-5s %-9s %-6s %-30s %s%s%s\n' "$n" "$(role_name "$ROLE")" "$(type_name "$TYPE")" "${what:0:30}" "$col" "$st" "$NC"
  done
  [ "$found" = 1 ] || printf '  %s(no tunnels yet - choose "Create tunnel" to add one)%s\n' "$DM" "$NC"
}

show_settings() {
  load_slot "$1"
  echo
  kv "Slot" "$1"
  kv "Type" "$(type_name "$TYPE") tunnel"
  kv "Side" "$(role_name "$ROLE") server"
  kv "Engine" "$([ "$ENGINE" = rust ] && echo "Rust (experimental)" || echo "Python (stable)")"
  if [ "$TYPE" = spoof ]; then
    kv "Packet type" "$TRANSPORT"
    [ "$TRANSPORT" = icmp ] || kv "Tunnel port" "$TPORT"
    kv "Other server" "$PEER_IP"
    kv "Source IPs" "${SPOOF_IPS:0:50}"
    if [ "$ROLE" = server ]; then
      kv "Apps send to" "UDP port $LISTEN_PORT"
    else
      kv "Forwards to" "UDP $FORWARD"
    fi
  elif [ "$TYPE" = gaming ]; then
    kv "Bridge port" "$BRIDGE"
    if [ "$ROLE" = server ]; then
      [ -n "$PORTS" ] && kv "TCP ports" "$PORTS"
      [ -n "$UDP_PORTS" ] && kv "UDP ports" "$UDP_PORTS"
    else
      kv "Iran server" "$SERVER_IP"
      kv "Forwards to" "$TARGET_HOST"
    fi
  else
    kv "Bridge port" "$BRIDGE"
    if [ "$ROLE" = server ]; then
      kv "Public ports" "$PORTS"
    else
      kv "Iran server" "$SERVER_IP"
      kv "Forwards to" "$TARGET_HOST"
    fi
  fi
  kv "Token" "$NICETUNNEL_TOKEN"
  kv "State" "$(slot_state "$1")"
  if [ "$TYPE" = tcp ] && [ "$ROLE" = server ]; then
    echo
    printf '  %sOn the foreign server open "nicetunnel" > Create tunnel > TCP tunnel >%s\n' "$DM" "$NC"
    printf '  %sForeign server, then enter this server'"'"'s IP, bridge port %s and the token.%s\n' "$DM" "$BRIDGE" "$NC"
  elif [ "$TYPE" = gaming ] && [ "$ROLE" = server ]; then
    echo
    printf '  %sOn the foreign server open "nicetunnel" > Create tunnel > Gaming tunnel >%s\n' "$DM" "$NC"
    printf '  %sForeign server, then enter this server'"'"'s IP, bridge port %s and the token.%s\n' "$DM" "$BRIDGE" "$NC"
  elif [ "$TYPE" = spoof ]; then
    echo
    printf '  %sThe other server needs the same token, packet type and tunnel port.%s\n' "$DM" "$NC"
  fi
}

# --------------------------------------------------------------------------
# firewall (only touches ufw when it is installed AND already active)
# --------------------------------------------------------------------------
maybe_open_ufw() {
  command -v ufw >/dev/null 2>&1 || return 0
  ufw status 2>/dev/null | grep -q '^Status: active' || return 0
  local p
  echo
  warn "  ufw is active. These TCP ports must be open: $*"
  if yesno "Open them now?" y; then
    for p in "$@"; do
      ufw allow "$p/tcp" >/dev/null 2>&1 && ok "  ufw: allowed $p/tcp"
    done
  fi
}

maybe_open_ufw_udp() {
  command -v ufw >/dev/null 2>&1 || return 0
  ufw status 2>/dev/null | grep -q '^Status: active' || return 0
  local p
  echo
  warn "  ufw is active. These UDP ports must be open: $*"
  if yesno "Open them now?" y; then
    for p in "$@"; do
      ufw allow "$p/udp" >/dev/null 2>&1 && ok "  ufw: allowed $p/udp"
    done
  fi
}

# --------------------------------------------------------------------------
# new-tunnel wizard (answers stay on screen as check-marked lines)
# --------------------------------------------------------------------------
HIST=()
HSEP=$'\x1f'
hist_add() { HIST+=("$1$HSEP$2"); }
hist_pop() { [ "${#HIST[@]}" -gt 0 ] && HIST=("${HIST[@]:0:${#HIST[@]}-1}"); }
hist_show() {
  local h
  for h in "${HIST[@]}"; do
    printf '%s%s%s %s%s%s %s%s%s %s%s%s\n' "$GR" "$CHK" "$NC" "$BD" "${h%%"$HSEP"*}" "$NC" \
      "$DM" "$DOT" "$NC" "$A" "${h#*"$HSEP"}" "$NC"
  done
}

wiz_screen() { # step total
  header
  if [ "${#HIST[@]}" -gt 0 ]; then hist_show; echo; fi
  printf '%s%sNew tunnel%s %s%s step %s of %s   (Esc or < = previous page)%s\n\n' \
    "$A" "$BD" "$NC" "$DM" "$DOT" "$1" "$2" "$NC"
}

# --------------------------------------------------------------------------
# Telegram notifications (shared config can also be consumed by the web panel)
# --------------------------------------------------------------------------
TELEGRAM_CONF="$CONF_DIR/telegram.env"
telegram_load() {
  TG_BOT_TOKEN=""; TG_CHAT_ID=""
  [ -f "$TELEGRAM_CONF" ] && { # shellcheck disable=SC1090
    . "$TELEGRAM_CONF"
  }
}
telegram_configured() {
  telegram_load
  [ -n "$TG_BOT_TOKEN" ] && [ -n "$TG_CHAT_ID" ]
}
telegram_send() {
  local message="$1" response
  telegram_configured || return 1
  command -v curl >/dev/null 2>&1 || return 1
  response="$(curl -fsS --connect-timeout 10 --max-time 25 \
    -X POST "https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage" \
    --data-urlencode "chat_id=${TG_CHAT_ID}" \
    --data-urlencode "text=${message}" \
    --data-urlencode "disable_web_page_preview=true" 2>/dev/null)" || return 1
  [[ "$response" == *'"ok":true'* ]]
}
telegram_send_slot_logs() {
  local n="$1" lines
  lines="$(journalctl -u "nicetunnel@$n" -n 35 --no-pager -o short-iso 2>&1 | tail -c 3500)"
  telegram_send "NiceTunnel | $(hostname) | Tunnel $n logs\n\n${lines:-No log entries found.}"
}
telegram_menu() {
  local token chat n
  while true; do
    header
    telegram_load
    if [ -n "$TG_BOT_TOKEN" ] && [ -n "$TG_CHAT_ID" ]; then
      ok "  Telegram: configured (token hidden)"
      kv "Chat ID" "$TG_CHAT_ID"
    else
      warn "  Telegram: not configured"
    fi
    echo
    select_menu "Telegram Bot" \
      "1|Configure bot|set bot token and chat ID" \
      "2|Test message|send a test notification" \
      "3|Send tunnel logs|send recent logs for a selected tunnel" \
      "4|Disable bot|remove Telegram credentials" \
      "0|Back|" || return 0
    case "$SEL" in
      1)
        ask "Telegram Bot API token" "" || continue; token="$REPLY"
        [[ "$token" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]] || { err "  Token format is not valid."; pause; continue; }
        ask "Telegram chat ID (or group ID)" "$TG_CHAT_ID" || continue; chat="$REPLY"
        [[ "$chat" =~ ^-?[0-9]+$ ]] || { err "  Chat ID must be numeric."; pause; continue; }
        mkdir -p "$CONF_DIR" && chmod 700 "$CONF_DIR"
        ( umask 077; printf 'TG_BOT_TOKEN=%q\nTG_CHAT_ID=%q\n' "$token" "$chat" >"$TELEGRAM_CONF" )
        telegram_load
        if telegram_send "NiceTunnel connected successfully on $(hostname)."; then ok "  Telegram configured and test message sent."; else err "  Could not send. Check token, chat ID, and that you started the bot with /start."; fi
        pause ;;
      2)
        if telegram_send "NiceTunnel test message from $(hostname)."; then ok "  Test message sent."; else err "  Telegram is not configured or the API request failed."; fi
        pause ;;
      3)
        local -a tg_opts=()
        for n in $(list_slots); do tg_opts+=("$n|Tunnel $n|$(slot_state "$n")"); done
        [ "${#tg_opts[@]}" -gt 0 ] || { warn "  No tunnels available."; pause; continue; }
        tg_opts+=("0|Back|")
        if select_menu "Which tunnel logs should be sent?" "${tg_opts[@]}"; then
          [ "$SEL" = 0 ] || { telegram_send_slot_logs "$SEL" && ok "  Logs sent to Telegram." || err "  Could not send logs. Check Telegram settings."; }
        fi
        pause ;;
      4)
        ask "Type yes to disable Telegram notifications" "no" || continue
        if [ "$REPLY" = yes ]; then rm -f "$TELEGRAM_CONF"; ok "  Telegram credentials removed."; fi
        pause ;;
      0) return 0 ;;
    esac
  done
}

create_tunnel() {
  # Optional first argument locks the server side from the main menu:
  #   server = Iran server, client = Foreign server, empty = ask interactively.
  local type="" role="${1:-}" slot="" bridge="" ports="" server_ip="" target="" token="" gen engine=python
  local transport="" tport="" peer="" spoofs="" lport="" forward="" cnt="" chk="" udp_ports=""
  local i=0 total kind msg="" item p saved=0
  local -a items open_ports steps

  gen="$(gen_token)"
  HIST=()

  # The list of pages depends on the answers so far (these helpers use the
  # local variables of create_tunnel).
  wiz_plan() {
    if [ "$type" = spoof ]; then
      steps=(type)
      [ -z "$role" ] && steps+=(role)
      steps+=(slot engine peer transport)
      [ "$transport" = icmp ] || steps+=(tport)
      steps+=(spoofs)
      if [ "$role" = client ]; then steps+=(forward); else steps+=(lport); fi
      steps+=(token confirm)
    elif [ "$type" = gaming ]; then
      steps=(type)
      [ -z "$role" ] && steps+=(role)
      steps+=(slot bridge)
      if [ "$role" = client ]; then
        steps+=(serverip token target confirm)
      else
        steps+=(gports udpports token confirm)
      fi
    else
      steps=(type)
      [ -z "$role" ] && steps+=(role)
      steps+=(slot engine bridge)
      if [ "$role" = client ]; then
        steps+=(serverip token target confirm)
      else
        steps+=(ports token confirm)
      fi
    fi
  }
  wiz_back() { hist_pop; i=$((i - 1)); }
  wiz_next() { i=$((i + 1)); }

  collect_open_ports() {
    open_ports=("$bridge")
    IFS=',' read -ra items <<<"$ports"
    for item in "${items[@]}"; do open_ports+=("${item%%:*}"); done
  }

  while true; do
    wiz_plan
    total=${#steps[@]}
    kind="${steps[i]}"

    wiz_screen "$((i + 1))" "$total"
    if [ -n "$msg" ]; then err "  $msg"; echo; msg=""; fi

    case "$kind" in
      type)
        select_menu "Which kind of tunnel?" \
          "1|TCP tunnel|for VLESS, Trojan, SSH and any other TCP traffic" \
          "2|Spoof tunnel|UDP only (WireGuard); packets carry other source IPs" \
          "3|Gaming tunnel|low-latency UDP/TCP forward for games (needs Rust)" || return 1
        case "$SEL" in
          1) type=tcp ;;
          2) type=spoof ;;
          3)
            if ! rust_available; then
              msg="Gaming tunnels need the Rust engine, which is not installed on this server yet. Install it from the main menu, then try again."
              continue
            fi
            type=gaming; engine=rust ;;
        esac
        hist_add "Which kind of tunnel?" "$SEL_LABEL"; wiz_next ;;

      role)
        if [ "$type" = spoof ]; then
          select_menu "Which server is this?" \
            "1|Iran server|your apps send their UDP traffic to this one" \
            "2|Foreign server|passes it on to WireGuard or another UDP service" || { wiz_back; continue; }
        else
          select_menu "Which server is this?" \
            "1|Iran server|users connect to this one" \
            "2|Foreign server|this one dials the tunnel to Iran" || { wiz_back; continue; }
        fi
        if [ "$SEL" = 1 ]; then role=server; else role=client; fi
        hist_add "Which server is this?" "$SEL_LABEL"; wiz_next ;;

      slot)
        ask "Slot number (1-$MAX_SLOT)" "${slot:-$(first_free_slot)}" || { wiz_back; continue; }
        if ! [[ "$REPLY" =~ ^[0-9]+$ ]] || [ "$REPLY" -lt 1 ] || [ "$REPLY" -gt "$MAX_SLOT" ]; then
          msg="Slot must be a number from 1 to $MAX_SLOT."; continue
        fi
        slot="$REPLY"; hist_add "Slot number" "$slot"; wiz_next ;;

      engine)
        if rust_available; then
          select_menu "Which engine should run this tunnel?" \
            "1|Python (stable)|the original, fully tested engine" \
            "2|Rust (experimental)|newer, faster - help test it; same wire protocol" || { wiz_back; continue; }
          if [ "$SEL" = 1 ]; then engine=python; else engine=rust; fi
        else
          engine=python
        fi
        hist_add "Engine" "$([ "$engine" = rust ] && echo Rust || echo Python)"; wiz_next ;;

      bridge)
        ask "Bridge port (same on both servers)" "${bridge:-7000}" || { wiz_back; continue; }
        is_port "$REPLY" || { msg="That is not a valid port number (1-65535)."; continue; }
        bridge="$REPLY"; hist_add "Bridge port" "$bridge"; wiz_next ;;

      ports)
        ask "Public ports users connect to (e.g. 443 or 443,8443:8080)" "$ports" || { wiz_back; continue; }
        valid_ports "$REPLY" || { msg="Invalid ports. Use numbers like 443 or 8443:8080, separated by commas."; continue; }
        ports="$REPLY"; hist_add "Public ports" "$ports"; wiz_next ;;

      gports)
        ask "Game ports to forward over TCP (optional - leave blank if your game is UDP-only)" "$ports" || { wiz_back; continue; }
        if [ -n "$REPLY" ]; then
          valid_ports "$REPLY" || { msg="Invalid ports. Use numbers like 443 or 8443:8080, separated by commas."; continue; }
        fi
        ports="$REPLY"; hist_add "TCP ports" "${ports:-none}"; wiz_next ;;

      udpports)
        printf '  %sLow-latency UDP forward for games - no IP spoofing, no censorship-evasion,%s\n' "$DM" "$NC"
        printf '  %sjust a fast relay. Needs the Rust engine on both servers.%s\n\n' "$DM" "$NC"
        ask "Game UDP ports (e.g. 19132 or 27015:27016)" "$udp_ports" || { wiz_back; continue; }
        if [ -z "$REPLY" ] && [ -z "$ports" ]; then
          msg="Set at least a TCP or a UDP port (go back if you need to add a TCP port)."; continue
        fi
        if [ -n "$REPLY" ]; then
          valid_ports "$REPLY" || { msg="Invalid ports. Use numbers like 19132 or 27015:27016, separated by commas."; continue; }
        fi
        udp_ports="$REPLY"
        hist_add "UDP ports" "${udp_ports:-none}"; wiz_next ;;

      serverip)
        ask "IP address or hostname of the Iran server" "$server_ip" || { wiz_back; continue; }
        valid_host "$REPLY" || { msg="That is not a valid address."; continue; }
        server_ip="$REPLY"; hist_add "Iran server" "$server_ip"; wiz_next ;;

      peer)
        if [ "$role" = server ]; then
          ask "Real IP address of the foreign server" "$peer" || { wiz_back; continue; }
        else
          ask "Real IP address of the Iran server" "$peer" || { wiz_back; continue; }
        fi
        valid_ipv4 "$REPLY" || { msg="That is not an IPv4 address (like 203.0.113.5)."; continue; }
        peer="$REPLY"; hist_add "Other server" "$peer"; wiz_next ;;

      transport)
        select_menu "Packet type (must be the same on both servers)" \
          "1|udp|looks like ordinary UDP traffic" \
          "2|tcp|TCP packets (SYN); TCP is often the last thing blocked" \
          "3|icmp|looks like ping; needs no port" || { wiz_back; continue; }
        transport="$SEL_LABEL"
        [ "$transport" = icmp ] && tport=4500
        hist_add "Packet type" "$transport"; wiz_next ;;

      tport)
        ask "Tunnel port (same on both servers)" "${tport:-4500}" || { wiz_back; continue; }
        is_port "$REPLY" || { msg="That is not a valid port number (1-65535)."; continue; }
        tport="$REPLY"; hist_add "Tunnel port" "$tport"; wiz_next ;;

      spoofs)
        printf '  %sFake source addresses this server puts on its packets. Find working ones with%s\n' "$DM" "$NC"
        printf '  %s"Spoof tester" in the main menu. Examples: 1.2.3.4  10.0.0.0/28  5.5.5.1-5.5.5.9  @file%s\n\n' "$DM" "$NC"
        ask "Source IP addresses" "$spoofs" || { wiz_back; continue; }
        REPLY="${REPLY// /}"
        valid_spoof_list "$REPLY" || { msg="Could not read that list. Use addresses, ranges like 10.0.0.0/28 or 5.5.5.1-9, or @file."; continue; }
        spoofs="$REPLY"; cnt="$SPOOF_COUNT"
        hist_add "Source IPs" "${spoofs:0:30} ($cnt)"; wiz_next ;;

      lport)
        ask "UDP port for your apps (WireGuard endpoint)" "${lport:-51820}" || { wiz_back; continue; }
        is_port "$REPLY" || { msg="That is not a valid port number (1-65535)."; continue; }
        if [ "$transport" = udp ] && [ "$REPLY" = "$tport" ]; then
          msg="That must differ from the tunnel port ($tport)."; continue
        fi
        lport="$REPLY"; hist_add "Apps send to" "UDP port $lport"; wiz_next ;;

      forward)
        ask "Forward to (HOST:PORT of the UDP service here)" "${forward:-127.0.0.1:51820}" || { wiz_back; continue; }
        valid_hostport "$REPLY" || { msg="Use the form HOST:PORT, for example 127.0.0.1:51820."; continue; }
        forward="$REPLY"; hist_add "Forward to" "UDP $forward"; wiz_next ;;

      token)
        if [ "$role" = server ]; then
          ask "Token (Enter keeps the suggested one)" "${token:-$gen}" || { wiz_back; continue; }
        else
          ask "Token (copy it from the Iran server)" "$token" || { wiz_back; continue; }
        fi
        valid_token "$REPLY" || { msg="Token must be at least 16 characters (letters, digits, . _ -)."; continue; }
        token="$REPLY"; hist_add "Token" "${token:0:8}..."; wiz_next ;;

      target)
        ask "Send forwarded connections to (on this machine)" "${target:-127.0.0.1}" || { wiz_back; continue; }
        valid_host "$REPLY" || { msg="That is not a valid address."; continue; }
        target="$REPLY"; hist_add "Forward to" "$target"; wiz_next ;;

      confirm)
        printf '  %sReview%s\n' "$BD" "$NC"
        if [ "$type" = spoof ]; then
          kv "Type" "Spoof tunnel"
          kv "Side" "$(role_name "$role") server"
          kv "Slot" "$slot"
          kv "Engine" "$([ "$engine" = rust ] && echo "Rust (experimental)" || echo "Python (stable)")"
          kv "Other server" "$peer"
          kv "Packet type" "$transport"
          [ "$transport" = icmp ] || kv "Tunnel port" "$tport"
          kv "Source IPs" "${spoofs:0:40} ($cnt)"
          if [ "$role" = server ]; then
            kv "Apps send to" "UDP port $lport"
          else
            kv "Forwards to" "UDP $forward"
          fi
        elif [ "$type" = gaming ]; then
          kv "Type" "Gaming tunnel"
          kv "Side" "$(role_name "$role") server"
          kv "Slot" "$slot"
          kv "Engine" "Rust (required)"
          kv "Bridge port" "$bridge"
          if [ "$role" = server ]; then
            [ -n "$ports" ] && kv "TCP ports" "$ports"
            [ -n "$udp_ports" ] && kv "UDP ports" "$udp_ports"
          else
            kv "Iran server" "$server_ip:$bridge"
            kv "Forwards to" "${target:-127.0.0.1}"
          fi
        else
          kv "Type" "TCP tunnel"
          kv "Side" "$(role_name "$role") server"
          kv "Slot" "$slot"
          kv "Engine" "$([ "$engine" = rust ] && echo "Rust (experimental)" || echo "Python (stable)")"
          kv "Bridge port" "$bridge"
          if [ "$role" = server ]; then
            kv "Public ports" "$ports"
          else
            kv "Iran server" "$server_ip:$bridge"
            kv "Forwards to" "${target:-127.0.0.1}"
          fi
        fi
        kv "Token" "${token:-$gen}"
        echo
        if [ "$type" = spoof ]; then
          chk="$(engine spoof-check --raw 2>&1)"
          if [ "$chk" != ok ]; then warn "  This server cannot use raw packets: $chk"; echo; fi
          printf '  %sTip: try the "Spoof tester" (main menu) first. The tunnel only works when the%s\n' "$DM" "$NC"
          printf '  %snetwork lets packets with other source addresses through.%s\n\n' "$DM" "$NC"
        fi
        if slot_exists "$slot"; then
          warn "  Slot $slot already exists and will be replaced."
          echo
        elif { [ "$type" = tcp ] || [ "$type" = gaming ]; } && [ "$role" = server ]; then
          collect_open_ports
          for p in "${open_ports[@]}"; do
            if port_in_use "$p"; then warn "  Port $p is already in use by another program."; fi
          done
          if [ "$type" = gaming ] && [ -n "$udp_ports" ]; then
            IFS=',' read -ra items <<<"$udp_ports"
            for item in "${items[@]}"; do
              p="${item%%:*}"
              if udp_port_in_use "$p"; then warn "  UDP port $p is already in use by another program."; fi
            done
          fi
        elif [ "$type" = spoof ] && [ "$role" = server ]; then
          if udp_port_in_use "$lport"; then warn "  UDP port $lport is already in use by another program."; fi
        fi
        if select_menu "Everything correct?" \
             "1|Create tunnel|save it and start it now" \
             "2|Edit a setting|choose exactly which answer to change" \
             "3|Previous step|go back one step" \
             "0|Cancel|return without saving"; then
          case "$SEL" in
            1) break ;;
            2)
              local -a edit_opts=()
              local j edit_label
              for ((j=0; j<${#steps[@]}; j++)); do
                [ "${steps[j]}" = confirm ] && continue
                case "${steps[j]}" in
                  type) edit_label="Tunnel type" ;;
                  role) edit_label="Server side" ;;
                  slot) edit_label="Slot number" ;;
                  engine) edit_label="Engine" ;;
                  bridge) edit_label="Bridge port" ;;
                  ports) edit_label="Public ports" ;;
                  gports) edit_label="Game TCP ports" ;;
                  udpports) edit_label="Game UDP ports" ;;
                  serverip) edit_label="Iran server IP" ;;
                  peer) edit_label="Other server IP" ;;
                  transport) edit_label="Packet type" ;;
                  tport) edit_label="Tunnel port" ;;
                  spoofs) edit_label="Source IP list" ;;
                  lport) edit_label="Apps UDP port" ;;
                  forward) edit_label="Forward destination" ;;
                  token) edit_label="Tunnel token" ;;
                  target) edit_label="Local target" ;;
                  *) edit_label="${steps[j]}" ;;
                esac
                edit_opts+=("$j|$edit_label|change this value")
              done
              if select_menu "Choose the setting to edit" "${edit_opts[@]}"; then
                i="$SEL"
              fi
              ;;
            3) wiz_back ;;
            0) return 0 ;;
          esac
        else
          wiz_back
        fi
        ;;
    esac
  done

  slot_exists "$slot" && systemctl stop "nicetunnel@$slot" >/dev/null 2>&1
  if [ "$type" = spoof ]; then
    write_spoof_slot "$slot" "$role" "$transport" "$tport" "$peer" "$spoofs" "$lport" "$forward" "$token" "$engine" && saved=1
  elif [ "$type" = gaming ]; then
    [ -n "$target" ] || target=127.0.0.1
    write_gaming_slot "$slot" "$role" "$bridge" "$ports" "$udp_ports" "$server_ip" "$target" "$token" && saved=1
  else
    [ -n "$target" ] || target=127.0.0.1
    write_slot "$slot" "$role" "$bridge" "$ports" "$server_ip" "$target" "$token" "$engine" && saved=1
  fi
  if [ "$saved" != 1 ]; then
    header
    err "  Could not save the tunnel settings in $CONF_DIR."
    pause
    return 1
  fi
  systemctl enable "nicetunnel@$slot" >/dev/null 2>&1
  systemctl restart "nicetunnel@$slot"
  sleep 1
  if telegram_configured; then
    if [ "$(slot_state "$slot")" = active ]; then
      telegram_send "NiceTunnel: tunnel $slot created and is active on $(hostname)." >/dev/null 2>&1 || true
    else
      telegram_send_slot_logs "$slot" >/dev/null 2>&1 || true
    fi
  fi

  header
  ok "$CHK Tunnel $slot created ($(role_name "$role") server) - state: $(slot_state "$slot")"
  show_settings "$slot"
  if [ "$type" = tcp ] && [ "$role" = server ]; then
    collect_open_ports
    maybe_open_ufw "${open_ports[@]}"
    echo
    warn "  Also open these ports in your hosting provider's firewall panel, if it has one."
  elif [ "$type" = gaming ] && [ "$role" = server ]; then
    collect_open_ports
    maybe_open_ufw "${open_ports[@]}"
    if [ -n "$udp_ports" ]; then
      local -a udp_open=()
      IFS=',' read -ra items <<<"$udp_ports"
      for item in "${items[@]}"; do udp_open+=("${item%%:*}"); done
      maybe_open_ufw_udp "${udp_open[@]}"
    fi
    echo
    warn "  Also open these ports in your hosting provider's firewall panel, if it has one."
  elif [ "$type" = spoof ]; then
    echo
    if [ "$(slot_state "$slot")" != active ]; then
      warn "  The tunnel is not running yet. Last log lines:"
      journalctl -u "nicetunnel@$slot" -n 6 --no-pager 2>&1 | sed 's/^/    /'
      echo
    fi
    warn "  Now create the matching tunnel on the other server (same token, packet type, port)."
    say "  Then open Manage tunnels > Logs. The Iran side prints \"the spoof tunnel is working\""
    say "  as soon as the other server answers."
  fi
  return 0
}

# --------------------------------------------------------------------------
# other menu actions
# --------------------------------------------------------------------------
slot_menu() {
  local n="$1"
  while true; do
    slot_exists "$n" || return
    header
    print_slots
    echo
    select_menu "Tunnel $n - $(slot_state "$n")" \
      "1|Start|" \
      "2|Stop|" \
      "3|Restart|" \
      "4|Status|systemd status" \
      "5|Logs|last 50 lines" \
      "6|Settings|ports and token" \
      "7|Delete|remove this tunnel" \
      "0|Back|" || return
    echo
    case "$SEL" in
      1) systemctl start "nicetunnel@$n"; sleep 1; ok "  State: $(slot_state "$n")"; pause ;;
      2) systemctl stop "nicetunnel@$n"; ok "  State: $(slot_state "$n")"; pause ;;
      3) systemctl restart "nicetunnel@$n"; sleep 1; ok "  State: $(slot_state "$n")"; pause ;;
      4) systemctl status "nicetunnel@$n" --no-pager -l 2>&1 | head -n 15; pause ;;
      5) journalctl -u "nicetunnel@$n" -n 50 --no-pager 2>&1; pause ;;
      6) show_settings "$n"; pause ;;
      7)
        ask "Type yes to delete tunnel $n"
        if [ "$REPLY" = yes ]; then
          systemctl disable --now "nicetunnel@$n" >/dev/null 2>&1
          rm -f "$(slot_file "$n")"
          ok "  Tunnel $n deleted."
          return
        fi ;;
      0) return ;;
    esac
  done
}

manage_tunnel() {
  local n
  local -a opts
  while true; do
    header
    opts=()
    for n in $(list_slots); do
      load_slot "$n"
      if [ "$TYPE" = spoof ]; then
        opts+=("$n|Tunnel $n|$(role_name "$ROLE") - spoof $TRANSPORT - $(slot_state "$n")")
      else
        opts+=("$n|Tunnel $n|$(role_name "$ROLE") - $(type_name "$TYPE") bridge $BRIDGE - $(slot_state "$n")")
      fi
    done
    if [ "${#opts[@]}" -eq 0 ]; then
      warn "  No tunnels yet. Choose \"Create tunnel\" first."
      pause
      return
    fi
    opts+=("0|Back|")
    select_menu "Which tunnel?" "${opts[@]}" || return
    [ "$SEL" = 0 ] && return
    slot_menu "$SEL"
  done
}

optimize_server() {
  header
  modprobe tcp_bbr >/dev/null 2>&1
  if ! grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    err "  BBR is not available on this kernel (some VPS types do not allow it)."
    return
  fi
  mkdir -p "$(dirname "$SYSCTL_FILE")"
  cat >"$SYSCTL_FILE" <<EOF
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.core.somaxconn=4096
EOF
  sysctl --system >/dev/null 2>&1 || sysctl -p "$SYSCTL_FILE" >/dev/null 2>&1
  ok "  $CHK Applied. Congestion control is now: $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)"
  say "  Run this on both servers."
}

theme_menu() {
  header
  select_menu "Pick a color theme" \
    "1|ocean|cyan to violet" \
    "2|sunset|yellow to pink" \
    "3|matrix|green" \
    "4|mono|white and gray" || return 0
  case "$SEL" in
    1) THEME=ocean ;;
    2) THEME=sunset ;;
    3) THEME=matrix ;;
    4) THEME=mono ;;
  esac
  mkdir -p "$CONF_DIR" && chmod 700 "$CONF_DIR"
  printf '%s\n' "$THEME" >"$CONF_DIR/theme"
  set_colors
}

update_all() {
  local tmp n
  header
  if [ ! -f "$CONF_DIR/source.conf" ]; then
    err "  No GitHub source is recorded on this server, so there is nothing to update from."
    return
  fi
  # shellcheck disable=SC1090
  . "$CONF_DIR/source.conf"
  tmp="$(mktemp -d)"
  if ! curl -fsSL --retry 3 --connect-timeout 15 "$REPO_RAW/install.sh" -o "$tmp/install.sh"; then
    err "  Could not download $REPO_RAW/install.sh"
    rm -rf "$tmp"; return
  fi
  if bash "$tmp/install.sh" --no-menu; then
    for n in $(list_slots); do systemctl restart "nicetunnel@$n"; done
    rm -rf "$tmp"
    ok "  $CHK Updated and restarted all tunnels. Run 'nicetunnel' again to open the new menu."
    exit 0
  fi
  rm -rf "$tmp"
  err "  Update failed; the previous version is still installed."
}

uninstall_all() {
  local n
  header
  warn "  This stops and deletes ALL tunnels on this server and removes NiceTunnel."
  echo
  ask "Type yes to continue"
  [ "$REPLY" = yes ] || { say "  Cancelled."; return; }
  for n in $(list_slots); do systemctl disable --now "nicetunnel@$n" >/dev/null 2>&1; done
  systemctl disable --now nicetunnel-panel >/dev/null 2>&1
  rm -f "$PANEL_UNIT"
  rm -f "$UNIT_FILE"
  systemctl daemon-reload >/dev/null 2>&1
  rm -rf "$CONF_DIR" "$APP_DIR"
  rm -f "$BIN_PATH"
  ok "  $CHK NiceTunnel removed. (BBR settings, if you enabled them, were left in place.)"
  exit 0
}

# --------------------------------------------------------------------------
# spoof tester: which fake source addresses does the network let through?
# --------------------------------------------------------------------------
# sets T_TRANSPORT and T_PORT; returns 1 when the user goes back
tester_transport() {
  select_menu "Packet type to test" \
    "1|udp|ordinary UDP packets" \
    "2|tcp|TCP packets (SYN)" \
    "3|icmp|ping packets" || return 1
  T_TRANSPORT="$SEL_LABEL"; T_PORT=4500
  if [ "$T_TRANSPORT" != icmp ]; then
    while true; do
      ask "Test port (same on both servers)" "$T_PORT" || return 1
      is_port "$REPLY" && break
      err "  That is not a valid port number (1-65535)."
    done
    T_PORT="$REPLY"
  fi
  return 0
}

tester_recv() {
  local secs=120 out
  header
  say "  Step 1. This server LISTENS. Start \"Send\" on the OTHER server while it waits."
  echo
  tester_transport || return 0
  while true; do
    ask "Seconds to wait for test packets" "$secs" || return 0
    if [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 10 ] && [ "$REPLY" -le 3600 ]; then break; fi
    err "  Enter a number of seconds between 10 and 3600."
  done
  secs="$REPLY"
  mkdir -p "$CONF_DIR" && chmod 700 "$CONF_DIR"
  out="$CONF_DIR/working-ips-$T_TRANSPORT.txt"
  rm -f "$out"
  echo
  engine spoof-test recv --transport "$T_TRANSPORT" --port "$T_PORT" --seconds "$secs" --out "$out"
  if [ -s "$out" ]; then
    echo
    say "  The full list is saved in $out on this server."
    say "  The OTHER server uses these addresses as its \"Source IPs\" when you create its tunnel."
  fi
  echo
  printf '  %sFor the other direction, run Receive on the other server and Send on this one.%s\n' "$DM" "$NC"
}

tester_send() {
  local peer="" list=""
  header
  say "  Step 2. Run this on the OTHER server, after \"Receive\" has started there."
  echo
  while true; do
    ask "Real IP address of the server that is receiving" "$peer" || return 0
    valid_ipv4 "$REPLY" && break
    err "  That is not an IPv4 address (like 203.0.113.5)."
  done
  peer="$REPLY"
  tester_transport || return 0
  printf '  %sAddresses to try as fake sources: 1.2.3.4  10.0.0.0/28  5.5.5.1-5.5.5.9  @file%s\n' "$DM" "$NC"
  while true; do
    ask "Addresses to test" "$list" || return 0
    REPLY="${REPLY// /}"
    valid_spoof_list "$REPLY" && break
    err "  Could not read that list."
  done
  list="$REPLY"
  echo
  engine spoof-test send --peer "$peer" --transport "$T_TRANSPORT" --port "$T_PORT" --spoof-ip "$list"
}

check_this_server() {
  local out
  header
  out="$(engine spoof-check --raw 2>&1)"
  if [ "$out" = ok ]; then
    ok "  $CHK This server can send and capture raw packets (the spoof tunnel needs that)."
  else
    err "  Problem: $out"
    say "  The spoof tunnel needs root and a normal Linux kernel. Some VPS types (OpenVZ, LXC) refuse it."
  fi
  echo
  say "  Whether the hosting network lets fake source addresses leave is what Receive/Send find out."
}

# --------------------------------------------------------------------------
# web panel (reverse + spoof tunnels, browser UI on 127.0.0.1)
# --------------------------------------------------------------------------
panel_installed() { [ -f "$APP_DIR/nicetunnel_panel.py" ] && [ -f "$PANEL_UNIT" ]; }

panel_state() {
  if ! panel_installed; then echo "not installed"; return; fi
  systemctl is-active nicetunnel-panel >/dev/null 2>&1 && echo "running" || echo "stopped"
}

panel_menu() {
  while true; do
    header
    say "  Web panel: manage reverse and spoof tunnels from a browser."
    say "  State: $(panel_state)"
    echo
    select_menu "Web panel" \
      "1|Install / repair|download the panel and start it as a service" \
      "2|Show access info|how to open it through an SSH tunnel" \
      "3|Change password|set a new panel password" \
      "4|Restart|restart the panel service" \
      "5|Remove|stop the panel and delete its service" \
      "0|Back|" || return 0
    case "$SEL" in
      1) panel_install; pause ;;
      2) panel_info; pause ;;
      3) panel_password; pause ;;
      4) systemctl restart nicetunnel-panel 2>/dev/null && ok "  $CHK Restarted." || err "  Panel is not installed."; pause ;;
      5) panel_remove; pause ;;
      0) return 0 ;;
    esac
  done
}

panel_fetch() { # downloads nicetunnel_panel.py into $1 (uses REPO_RAW from source.conf)
  local dest="$1" src
  if [ -f "$APP_DIR/nicetunnel_panel.py" ] && [ ! -f "$CONF_DIR/source.conf" ]; then
    cp "$APP_DIR/nicetunnel_panel.py" "$dest"; return 0
  fi
  if [ -f "$CONF_DIR/source.conf" ]; then . "$CONF_DIR/source.conf"; fi
  src="${REPO_RAW:-}"
  [ -n "$src" ] || { err "  No GitHub source is recorded on this server."; return 1; }
  curl -fsSL --retry 3 --connect-timeout 15 "$src/nicetunnel_panel.py" -o "$dest" || return 1
  python3 -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$dest" 2>/dev/null
}

panel_install() {
  local tmp
  header
  tmp="$(mktemp -d)"
  say "  Downloading the panel..."
  if ! panel_fetch "$tmp/nicetunnel_panel.py"; then
    err "  Could not download nicetunnel_panel.py. Check the network or copy the file to $APP_DIR."
    rm -rf "$tmp"; return 1
  fi
  install -d -m 755 "$APP_DIR"
  install -m 755 "$tmp/nicetunnel_panel.py" "$APP_DIR/nicetunnel_panel.py"
  rm -rf "$tmp"
  NICETUNNEL_APP_DIR="$APP_DIR" NICETUNNEL_CONF_DIR="$CONF_DIR" python3 "$APP_DIR/nicetunnel_panel.py" install <&3
}

panel_info() {
  header
  if ! panel_installed; then err "  The panel is not installed. Choose \"Install / repair\" first."; return; fi
  local ip
  ip="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -v : | grep -v '^127\.' | head -n1)"
  say "  State: $(panel_state)"
  echo
  local port user
  port="$(python3 -c "import json;print(json.load(open('$CONF_DIR/panel.json')).get('port',''))" 2>/dev/null)"
  user="$(python3 -c "import json;print(json.load(open('$CONF_DIR/panel.json')).get('username','admin'))" 2>/dev/null)"
  say "  Open in your browser:"
  ok  "    http://${ip:-SERVER_IP}:${port}"
  say "  Username: ${user}   (open TCP port ${port} in your provider firewall)"
}

panel_password() {
  header
  if ! panel_installed; then err "  The panel is not installed."; return; fi
  NICETUNNEL_CONF_DIR="$CONF_DIR" python3 "$APP_DIR/nicetunnel_panel.py" set-password <&3
}

panel_remove() {
  header
  ask "Type yes to remove the web panel (tunnels are kept)"
  [ "$REPLY" = yes ] || { say "  Cancelled."; return; }
  NICETUNNEL_APP_DIR="$APP_DIR" NICETUNNEL_CONF_DIR="$CONF_DIR" python3 "$APP_DIR/nicetunnel_panel.py" uninstall
  rm -f "$APP_DIR/nicetunnel_panel.py"
  ok "  $CHK Web panel removed."
}

spoof_tester() {
  while true; do
    header
    printf '  %sTest packets leave one server with fake source addresses and the other server lists%s\n' "$DM" "$NC"
    printf '  %sthe ones that arrived. Start Receive on one server, then Send on the other.%s\n\n' "$DM" "$NC"
    select_menu "Spoof tester" \
      "1|Receive|step 1: run on the server that receives the test packets" \
      "2|Send|step 2: run on the other server" \
      "3|Check this server|can it create raw packets at all?" \
      "0|Back|" || return 0
    case "$SEL" in
      1) tester_recv; pause ;;
      2) tester_send; pause ;;
      3) check_this_server; pause ;;
      0) return 0 ;;
    esac
  done
}

main_menu() {
  while true; do
    header
    print_slots
    echo
    select_menu "What do you want to do?" \
      "1|Setup Iran|create the tunnel on the Iran server" \
      "2|Setup Foreign|create the tunnel on the foreign server" \
      "3|Manage tunnels|start, stop, logs, delete" \
      "4|Spoof tester|find out which fake source IPs get through" \
      "5|Web panel|manage spoof tunnels from a browser" \
      "6|Telegram Bot|notifications and tunnel logs" \
      "7|Optimize server|turn on BBR congestion control" \
      "8|Theme|change the colors of this menu" \
      "9|Update|get the newest version from GitHub" \
      "10|Uninstall|remove NiceTunnel and all tunnels" \
      "0|Exit|" || continue
    case "$SEL" in
      1) create_tunnel server && pause ;;
      2) create_tunnel client && pause ;;
      3) manage_tunnel ;;
      4) spoof_tester ;;
      5) panel_menu ;;
      6) telegram_menu ;;
      7) optimize_server; pause ;;
      8) theme_menu ;;
      9) update_all; pause ;;
      10) uninstall_all; pause ;;
      0) [ "$COLOR" = 1 ] && printf '\033[H\033[2J'; exit 0 ;;
    esac
  done
}

# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------
case "${1:-menu}" in
  version|--version|-v) echo "NiceTunnel $VERSION"; exit 0 ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  err "Please run as root:  sudo nicetunnel"
  exit 1
fi

case "${1:-menu}" in
  restart-all)
    for n in $(list_slots); do systemctl restart "nicetunnel@$n"; done
    exit 0 ;;
  menu) ;;
  *) echo "usage: nicetunnel [menu|restart-all|version]"; exit 1 ;;
esac

exec 3<"$TTY" || { err "No terminal available."; exit 1; }
if [ "$COLOR" = 1 ]; then
  trap 'printf "\033[?25h"' EXIT
  trap 'printf "\033[?25h\n"; stty sane <&3 2>/dev/null; exit 130' INT
fi
boot_sequence
main_menu
