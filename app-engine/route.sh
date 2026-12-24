#!/bin/bash
# usage: route.sh <user> [--blocks-only] [--local-network] [--lookups] [--forward <port>] [group ...]
#
# Replaces VPNonly's private PF anchor with the complete desired state. The
# macOS main ruleset already evaluates com.apple/* anchors; keeping every
# VPNonly rule in one child anchor lets us update NAT and filtering together
# without reloading (and thereby disturbing) the main ruleset.
set -euo pipefail
umask 077
LC_ALL=C
export LC_ALL

PFCTL=/sbin/pfctl
IFCONFIG=/sbin/ifconfig
IPCONFIG=/usr/sbin/ipconfig
ROUTE=/sbin/route
SCUTIL=/usr/sbin/scutil
PS=/bin/ps
STAT=/usr/bin/stat
GREP=/usr/bin/grep
AWK=/usr/bin/awk
DSCL=/usr/bin/dscl
ANCHOR="com.apple/vpnonly"
ENGINE="/Library/Application Support/VPNonly/engine"
WG="$ENGINE/bin/wg"
WG_GO="$ENGINE/bin/wireguard-go"
STATE_ROOT=/var/run/vpnonly

die() { echo "ROUTE_ERROR: $*" >&2; exit 6; }

[ "$(/usr/bin/id -u)" = 0 ] || die "must run as root"
RUSER="${1:?usage: route.sh <user> [--blocks-only] [--local-network] [--lookups] [--forward <port>] [group ...]}"; shift || true
case "$RUSER" in
    ""|root|*[!A-Za-z0-9._-]*) die "invalid user" ;;
esac
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && [ "$RUSER" != "$SUDO_USER" ]; then
    die "asked to act for a different user"
fi

BLOCKS_ONLY=0
LOCAL_NETWORK=0
WANT_LOOKUPS=0
FORWARD=0
while [ $# -gt 0 ]; do
    case "$1" in
        --blocks-only) BLOCKS_ONLY=1; shift ;;
        --local-network) LOCAL_NETWORK=1; shift ;;
        --lookups) WANT_LOOKUPS=1; shift ;;
        --forward)
            FORWARD="${2:-}"
            case "$FORWARD" in ""|0*|*[!0-9]*) die "invalid forwarded port" ;; esac
            [ "${#FORWARD}" -le 5 ] && [ "$FORWARD" -ge 1024 ] && [ "$FORWARD" -le 65535 ] ||
                die "invalid forwarded port"
            shift 2
            ;;
        --*) die "unknown option" ;;
        *) break ;;
    esac
done

# These directories hold only root-owned runtime state. Never put PF files,
# process IDs, or enable tokens in the user's writable config directory.
ensure_root_dir() {
    local path="$1"
    [ ! -L "$path" ] || die "unsafe state-directory symlink: $path"
    if [ ! -e "$path" ]; then
        /bin/mkdir -m 700 "$path" || die "cannot create state directory"
    fi
    [ -d "$path" ] && [ ! -L "$path" ] || die "unsafe state directory: $path"
    [ "$($STAT -f '%u' "$path" 2>/dev/null)" = 0 ] || die "state directory is not root-owned"
    /usr/sbin/chown root:wheel "$path" || die "cannot secure state-directory ownership"
    /bin/chmod 700 "$path" || die "cannot secure state directory"
}

ensure_root_dir "$STATE_ROOT"
STATE="$STATE_ROOT/$RUSER"
TUNNEL_STATE_PRESENT=0
if [ -e "$STATE" ] || [ -L "$STATE" ]; then
    ensure_root_dir "$STATE"
    TUNNEL_STATE_PRESENT=1
fi
# Keep PF bookkeeping out of the tunnel-state directory. up.sh removes and
# recreates that directory between tunnels; leaving a token there would make
# its safe rmdir/mkdir lifecycle fail on every reconnect.
PF_STATE="$STATE_ROOT/.pf-$RUSER"
ensure_root_dir "$PF_STATE"

# Only exact app-group names in the private gid range may enter a PF rule.
# Reject the whole declaration on one bad argument: silently omitting a group
# would let a tagged process use the normal connection.
ROUTE_GROUPS=()
for group in "$@"; do
    case "$group" in
        vpn_[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
        *) die "invalid VPN group" ;;
    esac
    gid=$($DSCL . -read "/Groups/$group" PrimaryGroupID 2>/dev/null | $AWK '{print $2}') || die "unknown VPN group"
    case "$gid" in ""|*[!0-9]*) die "invalid VPN group id" ;; esac
    [ "$gid" -ge 7100 ] && [ "$gid" -lt 7900 ] || die "VPN group id outside private range"
    ROUTE_GROUPS[${#ROUTE_GROUPS[@]}]="$group"
done
NVPNG=${#ROUTE_GROUPS[@]}

safe_root_file() {
    local path="$1" allow_empty="${2:-0}" max_size="${3:-128}" mode size
    [ -f "$path" ] && [ ! -L "$path" ] || return 1
    [ "$($STAT -f '%u' "$path" 2>/dev/null)" = 0 ] || return 1
    mode=$($STAT -f '%Lp' "$path" 2>/dev/null) || return 1
    case "$mode" in ""|*[!0-7]*) return 1 ;; esac
    [ $((8#$mode & 022)) -eq 0 ] || return 1
    size=$($STAT -f '%z' "$path" 2>/dev/null) || return 1
    [ "$size" -le "$max_size" ] || return 1
    [ "$allow_empty" -eq 1 ] || [ "$size" -gt 0 ] || return 1
}

valid_ipv4() {
    local ip="$1" a b c d extra octet
    case "$ip" in ""|.*|*.|*..*|*[!0-9.]*) return 1 ;; esac
    IFS=. read -r a b c d extra <<< "$ip"
    [ -z "$extra" ] || return 1
    for octet in "$a" "$b" "$c" "$d"; do
        case "$octet" in ""|*[!0-9]*) return 1 ;; esac
        [ "${#octet}" -le 3 ] && [ "$octet" -le 255 ] || return 1
    done
}

# One root-owned operation lock serializes route, up, and down. A timer, second
# app instance, or direct sudo invocation can otherwise interleave the global
# PF anchor/token with tunnel state and make each command report a success that
# was already overwritten by another.
OP_LOCK="$STATE_ROOT/.lock-$RUSER"
LOCK_HELD=0
LOCK_PID_TMP=""
PFCONF=""
PREVIOUS_PFCONF=""
ANCHOR_COMMITTED=0
POLICY_COMPLETE=0
ENABLE_CAPTURE=""
REFS_BEFORE_FILE=""
REFS_AFTER_FILE=""
cleanup() {
    set +e
    if [ "$ANCHOR_COMMITTED" -eq 1 ] && [ "$POLICY_COMPLETE" -eq 0 ] &&
       [ -n "$PREVIOUS_PFCONF" ] && [ -f "$PREVIOUS_PFCONF" ] &&
       [ ! -L "$PREVIOUS_PFCONF" ]; then
        if $PFCTL -o none -n -a "$ANCHOR" -f "$PREVIOUS_PFCONF" >/dev/null 2>&1 &&
           $PFCTL -o none -q -a "$ANCHOR" -f "$PREVIOUS_PFCONF"; then
            echo "ROUTE_WARNING: restored the previous VPNonly policy after an incomplete update" >&2
        else
            echo "ROUTE_CRITICAL: could not restore the previous VPNonly policy" >&2
        fi
    fi
    if [ -n "$PFCONF" ]; then /bin/rm -f "$PFCONF"; fi
    [ -n "$PREVIOUS_PFCONF" ] && /bin/rm -f "$PREVIOUS_PFCONF"
    [ -n "$ENABLE_CAPTURE" ] && /bin/rm -f "$ENABLE_CAPTURE"
    [ -n "$REFS_BEFORE_FILE" ] && /bin/rm -f "$REFS_BEFORE_FILE"
    [ -n "$REFS_AFTER_FILE" ] && /bin/rm -f "$REFS_AFTER_FILE"
    [ -n "$LOCK_PID_TMP" ] && /bin/rm -f "$LOCK_PID_TMP"
    if [ "$LOCK_HELD" -eq 1 ] && [ -d "$OP_LOCK" ] && [ ! -L "$OP_LOCK" ] &&
       [ "$($STAT -f '%u:%g:%Lp' "$OP_LOCK" 2>/dev/null)" = "0:0:700" ]; then
        if safe_root_file "$OP_LOCK/pid" 0 32 &&
           [ "$(/bin/cat "$OP_LOCK/pid" 2>/dev/null)" = "$$" ]; then
            /bin/rm -f "$OP_LOCK/pid"
            /bin/rmdir "$OP_LOCK" 2>/dev/null || true
        elif [ ! -e "$OP_LOCK/pid" ] && [ ! -L "$OP_LOCK/pid" ]; then
            /bin/rm -f "$OP_LOCK"/.pid.*
            /bin/rmdir "$OP_LOCK" 2>/dev/null || true
        fi
    fi
    /bin/rmdir "$PF_STATE" 2>/dev/null || true
}
trap cleanup EXIT

if ! /bin/mkdir -m 700 "$OP_LOCK" 2>/dev/null; then
    [ -d "$OP_LOCK" ] && [ ! -L "$OP_LOCK" ] &&
        [ "$($STAT -f '%u:%g:%Lp' "$OP_LOCK" 2>/dev/null)" = "0:0:700" ] ||
        die "unsafe VPNonly operation lock"
    if safe_root_file "$OP_LOCK/pid" 0 32; then
        lock_pid=$(/bin/cat "$OP_LOCK/pid")
        case "$lock_pid" in ""|*[!0-9]*) die "unsafe VPNonly operation lock" ;; esac
        /bin/kill -0 "$lock_pid" 2>/dev/null &&
            die "another VPNonly operation is running"
    elif [ -e "$OP_LOCK/pid" ] || [ -L "$OP_LOCK/pid" ]; then
        die "unsafe VPNonly operation lock"
    else
        lock_mtime=$($STAT -f '%m' "$OP_LOCK" 2>/dev/null || echo 0)
        now=$(/bin/date +%s)
        if [ "$lock_mtime" -gt 0 ] 2>/dev/null &&
           [ $((now - lock_mtime)) -lt 30 ] 2>/dev/null; then
            die "another VPNonly operation is starting"
        fi
    fi
    /bin/rm -f "$OP_LOCK/pid" "$OP_LOCK"/.pid.*
    /bin/rmdir "$OP_LOCK" 2>/dev/null || die "another VPNonly operation is running"
    /bin/mkdir -m 700 "$OP_LOCK" 2>/dev/null || die "another VPNonly operation is running"
fi
LOCK_HELD=1
/usr/sbin/chown root:wheel "$OP_LOCK"
/bin/chmod 700 "$OP_LOCK"
LOCK_PID_TMP=$(/usr/bin/mktemp "$OP_LOCK/.pid.XXXXXX") || die "cannot record operation lock"
printf '%s\n' "$$" > "$LOCK_PID_TMP" || die "cannot record operation lock"
/usr/sbin/chown root:wheel "$LOCK_PID_TMP" || die "cannot secure operation lock"
/bin/chmod 600 "$LOCK_PID_TMP" || die "cannot secure operation lock"
/bin/mv -f "$LOCK_PID_TMP" "$OP_LOCK/pid" || die "cannot publish operation lock"
LOCK_PID_TMP=""

# The interface name alone is not ownership. Accept an up tunnel only when all
# root state agrees with a live root process running our exact installed binary,
# and when both the WireGuard socket and wg query are usable.
OWNED_TUNNEL=0
IFACE=""
TUNNEL_PID=""
CLIENT_IP=""
if [ "$TUNNEL_STATE_PRESENT" -eq 1 ] &&
   safe_root_file "$STATE/interface" &&
   safe_root_file "$STATE/pid" &&
   safe_root_file "$STATE/client-ip"; then
    IFACE=$(/bin/cat "$STATE/interface")
    TUNNEL_PID=$(/bin/cat "$STATE/pid")
    CLIENT_IP=$(/bin/cat "$STATE/client-ip")

    case "$IFACE" in
        utun*) suffix=${IFACE#utun}; case "$suffix" in ""|*[!0-9]*) IFACE="" ;; esac ;;
        *) IFACE="" ;;
    esac
    case "$TUNNEL_PID" in ""|*[!0-9]*) TUNNEL_PID="" ;; esac

    if [ -n "$IFACE" ] && [ -n "$TUNNEL_PID" ] && [ "${#TUNNEL_PID}" -le 10 ] &&
       [ "$TUNNEL_PID" -gt 1 ] 2>/dev/null && valid_ipv4 "$CLIENT_IP" &&
       [ -x "$WG" ] && [ -x "$WG_GO" ] &&
       $IFCONFIG "$IFACE" >/dev/null 2>&1; then
        socket="/var/run/wireguard/$IFACE.sock"
        proc_uid=$($PS -p "$TUNNEL_PID" -o uid= 2>/dev/null | /usr/bin/tr -d '[:space:]')
        proc_command=$($PS -p "$TUNNEL_PID" -o command= 2>/dev/null || true)
        while [ "${proc_command# }" != "$proc_command" ]; do proc_command=${proc_command# }; done
        if [ "$proc_uid" = 0 ] &&
           [ "$proc_command" = "$WG_GO -f utun" ] &&
           [ -S "$socket" ] && [ ! -L "$socket" ] &&
           [ "$($STAT -f '%u' "$socket" 2>/dev/null)" = 0 ] &&
           "$WG" show "$IFACE" >/dev/null 2>&1; then
            OWNED_TUNNEL=1
        fi
    fi
fi

# Local network access: the app's Allow Local Network setting, off unless the
# user turns it on. It covers only private IPv4 networks this Mac is on right
# now, each as a pair of the Mac's own address there and the network.
#   - Private only. VPNonly never takes the default route, so a public network
#     on an interface (a Mac given a public address directly) must not let
#     public destinations skip the tunnel.
#   - From the Mac's own address. When the Mac leaves a network that address
#     goes with it, so the pair stops matching at once instead of sending a
#     private address that is no longer local out through the default route.
#   - No wider than /16. A "local" /8 is far more likely a hostile network than
#     a home one, and would swallow VPN-internal private addresses.
#   - The router itself only for DNS and its web pages. Everything else it
#     serves (UPnP control, NAT-PMP, PCP, TR-064) could open a port on the
#     Mac's real public address and tell the app what it is.
# Link-local addresses (from the Mac's own link-local address) and link-local
# multicast (224.0.0.0/24, which carries mDNS) are fixed entries: neither can
# leave the local link. SSDP (239.255.255.250), torrent local peer discovery
# and limited broadcast stay out on purpose.
LOCAL_PAIRS=()     # "ADDR NET": the Mac's address on a network, and the network
NLOCAL=0
LOCAL_ROUTERS=()   # "ADDR GW": that address, and a router on that network
NROUTERS=0
LOCAL_NETS=()
NNETS=0
LOCAL_GWS=()
NGWS=0
# Backstop for the app's own check: a system proxy on the local network would
# carry a routed app's traffic around the tunnel, so there is no local access
# while one is set, or while the proxy settings can't be read. scutil prints
# a line of text instead of a dictionary, and still exits 0, when it has none.
if [ "$LOCAL_NETWORK" -eq 1 ]; then
    proxy_conf=$($SCUTIL --proxy 2>/dev/null </dev/null) || proxy_conf=""
    case "$proxy_conf" in
        "<dictionary> {"*) proxy_readable=1 ;;
        *) proxy_readable=0 ;;
    esac
    if [ "$proxy_readable" -eq 0 ] ||
       $GREP -Eq '^[[:space:]]*(HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable|ProxyAutoDiscoveryEnable) : 1$' <<< "$proxy_conf"; then
        LOCAL_NETWORK=0
        echo "ROUTE_WARNING: local network access held back while a system proxy is set" >&2
    fi
fi
if [ "$LOCAL_NETWORK" -eq 1 ]; then
    while read -r ifname addr mask; do
        case "$ifname" in ""|*[!a-z0-9]*) continue ;; esac
        valid_ipv4 "$addr" || continue
        case "$mask" in
            0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
            *) continue ;;
        esac
        m=$((16#${mask#0x}))
        prefix=0
        while [ "$prefix" -lt 32 ] && [ $(( (m >> (31 - prefix)) & 1 )) -eq 1 ]; do
            prefix=$((prefix + 1))
        done
        # A contiguous mask, /16 or narrower.
        [ "$prefix" -ge 16 ] || continue
        [ "$m" -eq $(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF )) ] || continue
        IFS=. read -r a b c d <<< "$addr"
        net=$(( ((a << 24) | (b << 16) | (c << 8) | d) & m ))
        n1=$(( (net >> 24) & 255 )); n2=$(( (net >> 16) & 255 ))
        # Inside a private block; at /16 or narrower a network can't straddle
        # one. Link-local networks are covered by the fixed entry.
        if [ "$n1" -eq 10 ]; then :
        elif [ "$n1" -eq 172 ] && [ "$n2" -ge 16 ] && [ "$n2" -le 31 ]; then :
        elif [ "$n1" -eq 192 ] && [ "$n2" -eq 168 ]; then :
        else continue
        fi
        cidr="$n1.$n2.$(( (net >> 8) & 255 )).$(( net & 255 ))/$prefix"
        pair="$addr $cidr"
        dup=0
        if [ "$NLOCAL" -gt 0 ]; then
            for seen in "${LOCAL_PAIRS[@]}"; do [ "$seen" = "$pair" ] && dup=1; done
        fi
        [ "$dup" -eq 0 ] || continue
        [ "$NLOCAL" -lt 16 ] || break
        LOCAL_PAIRS[$NLOCAL]="$pair"
        NLOCAL=$((NLOCAL + 1))
        dup=0
        if [ "$NNETS" -gt 0 ]; then
            for seen in "${LOCAL_NETS[@]}"; do [ "$seen" = "$cidr" ] && dup=1; done
        fi
        if [ "$dup" -eq 0 ]; then LOCAL_NETS[$NNETS]="$cidr"; NNETS=$((NNETS + 1)); fi
        # This network's routers: the one DHCP named and the one the routing
        # table uses, which can differ (classless static routes). Each one
        # inside the network is locked down below.
        gw_dhcp=$($IPCONFIG getoption "$ifname" router 2>/dev/null </dev/null) || gw_dhcp=""
        gw_table=$($ROUTE -n get -ifscope "$ifname" default 2>/dev/null </dev/null |
            $AWK '$1 == "gateway:" { print $2; exit }') || gw_table=""
        for gw in "$gw_dhcp" "$gw_table"; do
            valid_ipv4 "$gw" || continue
            IFS=. read -r a b c d <<< "$gw"
            [ $(( ((a << 24) | (b << 16) | (c << 8) | d) & m )) -eq "$net" ] || continue
            route_pair="$addr $gw"
            dup=0
            if [ "$NROUTERS" -gt 0 ]; then
                for seen in "${LOCAL_ROUTERS[@]}"; do [ "$seen" = "$route_pair" ] && dup=1; done
            fi
            if [ "$dup" -eq 0 ]; then
                LOCAL_ROUTERS[$NROUTERS]="$route_pair"
                NROUTERS=$((NROUTERS + 1))
            fi
            dup=0
            if [ "$NGWS" -gt 0 ]; then
                for seen in "${LOCAL_GWS[@]}"; do [ "$seen" = "$gw" ] && dup=1; done
            fi
            if [ "$dup" -eq 0 ]; then LOCAL_GWS[$NGWS]="$gw"; NGWS=$((NGWS + 1)); fi
        done
    done < <($IFCONFIG -a 2>/dev/null | $AWK '
        /^[^[:space:]]/ { split($1, n, ":"); ifname = n[1] }
        $1 == "inet" && $3 == "netmask" && ifname ~ /^(en|bridge)[0-9]+$/ { print ifname, $2, $4 }')
fi

ROUTE_THROUGH=0
if [ "$BLOCKS_ONLY" -eq 0 ] && [ "$OWNED_TUNNEL" -eq 1 ] && [ "$NVPNG" -gt 0 ]; then
    ROUTE_THROUGH=1
fi

# Name lookups. Apps don't make their own: the Mac's resolver asks for all of
# them, as its own user, so no group rule ever sees one. With --lookups, and a
# tunnel up.sh prepared for them, send the resolver's through it too, for every
# app on the Mac; macOS doesn't say which app a lookup is for.
#
# Only on real network cards, so a company VPN's or Tailscale's own resolver
# keeps working, and only when the server the Mac asks is an IPv4 one out on
# the network. A resolver on this Mac (NextDNS, dnscrypt-proxy, AdGuard Home)
# asks the outside as itself and can't be steered from here.
LOOKUPS=0
LOOKUP_IFS=()
NLOOKUP_IFS=0
if [ "$ROUTE_THROUGH" -eq 1 ] && [ "$WANT_LOOKUPS" -eq 1 ] &&
   safe_root_file "$STATE/dns" && valid_ipv4 "$(/bin/cat "$STATE/dns")"; then
    asked=$($SCUTIL --dns 2>/dev/null </dev/null | $AWK '
        /^resolver #/ { n++ }
        n == 1 && /nameserver\[[0-9]+\]/ { print $3 }
        n > 1 { exit }') || asked=""
    while read -r server; do
        case "$server" in 127.*) LOOKUPS=0; break ;; esac
        if valid_ipv4 "$server"; then LOOKUPS=1; fi
    done <<< "$asked"
    if [ "$LOOKUPS" -eq 1 ]; then
        for ifname in $($IFCONFIG -l 2>/dev/null); do
            case "$ifname" in en[0-9]|en[0-9][0-9]) ;; *) continue ;; esac
            LOOKUP_IFS[$NLOOKUP_IFS]="$ifname"
            NLOOKUP_IFS=$((NLOOKUP_IFS + 1))
        done
        [ "$NLOOKUP_IFS" -gt 0 ] || LOOKUPS=0
    fi
    [ "$LOOKUPS" -eq 1 ] ||
        echo "ROUTE_WARNING: this Mac's name lookups can't be sent through the VPN" >&2
fi

# A wildcard hook must be present in the active main ruleset. Loading a named
# anchor that nothing evaluates succeeds but enforces nothing, which would be
# a dangerous false success. NAT is required only for a route-through load;
# block-only reconciliation can still protect apps when a custom main ruleset
# omitted the stock NAT hook.
# Drain rule output: grep -q can SIGPIPE printf and fail a valid hook under pipefail.
if [ "$NVPNG" -gt 0 ]; then
    main_filter=$($PFCTL -s rules 2>/dev/null) || die "cannot inspect active PF filter rules"
    printf '%s\n' "$main_filter" |
        $GREP -E '^[[:space:]]*anchor "com\.apple/\*" all[[:space:]]*$' >/dev/null ||
        die "active PF filter hook is missing or customized"
    if [ "$ROUTE_THROUGH" -eq 1 ]; then
        main_nat=$($PFCTL -s nat 2>/dev/null) || die "cannot inspect active PF NAT rules"
        printf '%s\n' "$main_nat" |
            $GREP -E '^[[:space:]]*nat-anchor "com\.apple/\*" all[[:space:]]*$' >/dev/null ||
            die "active PF NAT hook is missing or customized"
    fi
fi

PFCONF=$(/usr/bin/mktemp /var/run/vpnonly-pf.XXXXXX) || die "cannot create PF rules file"

# No nat rule on purpose. macOS PF evaluates translation against the
# interface the OS originally routed to, so a rule keyed to the tunnel never
# matches a route-to'd packet (measured live: 0 matches in 32k evaluations).
# The bundled wireguard-go rewrites the inner source instead — see
# wireguard-go-nat.patch. NordLynx tolerated the wrong source; Mullvad-class
# servers enforcing cryptokey routing were silently dropping everything.

if [ "$LOOKUPS" -eq 1 ]; then
    # 53 is plain DNS; 443 and 853 are the encrypted kinds the resolver moves
    # to by itself when a network offers them. IPv6 is refused rather than
    # left to go around, and the resolver then asks its IPv4 server.
    for ifname in "${LOOKUP_IFS[@]}"; do
        printf 'pass out quick on %s route-to (%s %s) inet proto { tcp udp } from any to any port { 53 443 853 } user 65 keep state\n' \
            "$ifname" "$IFACE" "$CLIENT_IP" >> "$PFCONF"
        printf 'block return-icmp6 (port-unr) out quick on %s inet6 proto { tcp udp } from any to any port { 53 443 853 } user 65\n' \
            "$ifname" >> "$PFCONF"
    done
fi
if [ "$NVPNG" -gt 0 ]; then
    for group in "${ROUTE_GROUPS[@]}"; do
        if [ "$ROUTE_THROUGH" -eq 1 ] && [ "$FORWARD" -gt 0 ]; then
            # Someone connecting in through a port the VPN provider forwards.
            # Their first packet needs no rule. The app's answer does: it isn't
            # the start of a connection, so the rule below wouldn't take it and
            # it would be refused. Without state, because PF never saw how the
            # connection began. UDP answers take the rule below as they are.
            # The answer also needs a way out: see answer_route.
            printf 'pass out quick on ! lo0 route-to (%s %s) inet proto tcp from any port %s to any group %s flags any no state\n' \
                "$IFACE" "$CLIENT_IP" "$FORWARD" "$group" >> "$PFCONF"
        fi
        if [ "$LOCAL_NETWORK" -eq 1 ]; then
            # First, so local destinations take the normal route, tunnel or no
            # tunnel; none of them can leave the local network. The routers
            # come first of all: DNS and their web pages, then nothing else.
            if [ "$NROUTERS" -gt 0 ]; then
                for pair in "${LOCAL_ROUTERS[@]}"; do
                    read -r p_addr p_gw <<< "$pair"
                    printf 'pass out quick on ! lo0 inet proto { tcp udp } from %s to %s port { 53 80 443 } group %s keep state\n' \
                        "$p_addr" "$p_gw" "$group" >> "$PFCONF"
                done
            fi
            if [ "$NGWS" -gt 0 ]; then
                for g in "${LOCAL_GWS[@]}"; do
                    printf 'block return out quick on ! lo0 inet from any to %s group %s\n' \
                        "$g" "$group" >> "$PFCONF"
                done
            fi
            # Port mapping and SSDP on any other local device too.
            for n in ${LOCAL_NETS[@]+"${LOCAL_NETS[@]}"} 169.254.0.0/16 224.0.0.0/24; do
                printf 'block return out quick on ! lo0 inet proto { tcp udp } from any to %s port { 1900 5351 } group %s\n' \
                    "$n" "$group" >> "$PFCONF"
            done
            if [ "$NLOCAL" -gt 0 ]; then
                for pair in "${LOCAL_PAIRS[@]}"; do
                    read -r p_addr p_net <<< "$pair"
                    printf 'pass out quick on ! lo0 inet proto { tcp udp } from %s to %s group %s keep state\n' \
                        "$p_addr" "$p_net" "$group" >> "$PFCONF"
                done
            fi
            # Link-local only from a link-local address of the Mac's own, so a
            # router's link-local alias can't stand in for its locked-down
            # address. Link-local multicast from any address: it never leaves
            # the link.
            printf 'pass out quick on ! lo0 inet proto { tcp udp } from 169.254.0.0/16 to 169.254.0.0/16 group %s keep state\n' \
                "$group" >> "$PFCONF"
            printf 'pass out quick on ! lo0 inet proto { tcp udp } from any to 224.0.0.0/24 group %s keep state\n' \
                "$group" >> "$PFCONF"
        fi
        if [ "$ROUTE_THROUGH" -eq 1 ]; then
            # The pass must precede the quick fallback block. Both match the group;
            # a valid owned tunnel takes the route-to rule, while every block-only
            # declaration contains only the final fail-closed rule.
            printf 'pass out quick on ! lo0 route-to (%s %s) inet proto { tcp udp } from any to any group %s keep state\n' \
                "$IFACE" "$CLIENT_IP" "$group" >> "$PFCONF"
        fi
        # Anything this IPv4-only tunnel cannot deliberately route stays
        # fail-closed too (IPv6, ICMP, and uncommon protocols included).
        #
        # IPv6 is refused with an ICMPv6 port unreachable, TCP included, not
        # with `return`. XNU's pf_test_rule sends a `return` RST only after
        # pf_check_proto_cksum passes, and a locally sent segment still holds
        # a pseudo-header checksum when en0 offloads it, so the RST is skipped
        # and the SYN is silently dropped. Dual-stack browsers then wait on
        # every IPv6 attempt (Google and YouTube worst of all). The ICMPv6
        # branch has no such check, and tcp6_ctlinput aborts a SYN_SENT
        # connection on PRC_UNREACH_PORT, so the app falls back to IPv4 at
        # once. The error goes to the Mac's own address, over lo0: nothing
        # leaves the machine. Port unreachable, not admin-unr: XNU maps
        # ICMPv6 admin-prohibited to PRC_UNREACH_PROTOCOL, which IPv6 TCP
        # treats as a soft error and retries.
        printf 'block return-icmp6 (port-unr) out quick on ! lo0 inet6 from any to any group %s\n' \
            "$group" >> "$PFCONF"
        # `return`, not `drop`: a silent drop leaves the app waiting for a
        # timeout. For IPv4 UDP `return` sends an ICMP unreachable. Its TCP
        # RST has the same checksum caveat as above. Every other protocol is
        # still dropped silently.
        printf 'block return out quick on ! lo0 from any to any group %s\n' \
            "$group" >> "$PFCONF"
    done
    if [ "$ROUTE_THROUGH" -eq 1 ] && [ "$FORWARD" -gt 0 ]; then
        # answer_route is for the apps above only. Anything else on this Mac
        # that answers, or sends, from the tunnel's own address is refused, so
        # the forwarded port reaches no other program and an app that is off
        # stays out of the VPN.
        printf 'block return out quick on %s inet from %s to any\n' "$IFACE" "$CLIENT_IP" >> "$PFCONF"
    fi
fi

# macOS sends whatever comes from the tunnel's own address out of the tunnel's
# own interface, and drops it when that interface has no route: an incoming
# connection would never get its answer. So while a port is forwarded, the
# tunnel has a default route of its own. It is scoped to the interface, which
# means only traffic from that address, or bound to it, ever takes it.
answer_route() {
    case "$IFACE" in utun[0-9]*) ;; *) return 1 ;; esac
    # "get" falls back to the Mac's own default route, so look at the flags:
    # that one must never be the one deleted.
    $ROUTE -n get -ifscope "$IFACE" default 2>/dev/null |
        $AWK -v card="$IFACE" '$1 == "interface:" && $2 == card { on = 1 } $1 == "flags:" && /IFSCOPE/ { scoped = 1 }
                               END { exit !(on && scoped) }'
}
if [ "$ROUTE_THROUGH" -eq 0 ] || [ "$NVPNG" -eq 0 ]; then FORWARD=0; fi
# Off goes before the rules that guard it, on comes after them. Only on a
# tunnel that is ours: another VPN can have taken over the interface's number.
if [ "$FORWARD" -eq 0 ] && [ "$OWNED_TUNNEL" -eq 1 ] && answer_route; then
    $ROUTE -n delete -ifscope "$IFACE" -inet default >/dev/null 2>&1 || true
fi

# A scoped full-ruleset load replaces both translation and filter rules in this
# one anchor. In particular, loading the empty file clears stale NAT too;
# -F rules alone would clear only filters, while -F all risks global state.
# The optimizer stays off (-o none) on every load and check: it would turn a
# long address list into an automatic table that the rules snapshot below
# names but cannot carry, so a rollback would not restore the same policy.
$PFCTL -o none -n -a "$ANCHOR" -f "$PFCONF" >/dev/null 2>&1 || die "generated anchor failed validation"

# Keep a parseable copy of the active child before replacing it. Every error
# after the scoped commit rolls this exact policy back, so a caller restoring
# its in-memory group set can never leave a still-tagged app without a rule.
PREVIOUS_PFCONF=$(/usr/bin/mktemp /var/run/vpnonly-pf-previous.XXXXXX) ||
    die "cannot snapshot the existing VPNonly policy"
$PFCTL -a "$ANCHOR" -s nat > "$PREVIOUS_PFCONF" 2>/dev/null ||
    die "cannot snapshot the existing VPNonly translations"
$PFCTL -a "$ANCHOR" -s rules >> "$PREVIOUS_PFCONF" 2>/dev/null ||
    die "cannot snapshot the existing VPNonly rules"
$PFCTL -o none -n -a "$ANCHOR" -f "$PREVIOUS_PFCONF" >/dev/null 2>&1 ||
    die "the existing VPNonly policy could not be preserved"

# Read the previous declaration before changing the kernel so an unsafe state
# file can never turn into a post-commit surprise.
PREV="$PF_STATE/routed-groups"
REMOVED=0
if [ -e "$PREV" ] || [ -L "$PREV" ]; then
    safe_root_file "$PREV" 1 32768 || die "unsafe routed-groups state"
    while IFS= read -r was || [ -n "$was" ]; do
        [ -n "$was" ] || continue
        still=0
        if [ "$NVPNG" -gt 0 ]; then
            for group in "${ROUTE_GROUPS[@]}"; do [ "$was" = "$group" ] && still=1; done
        fi
        [ "$still" -eq 1 ] || REMOVED=1
    done < "$PREV"
fi

TOKEN="$PF_STATE/pf-token"
PENDING_TOKEN="$PF_STATE/pf-token.pending"
HAS_TOKEN=0
EXTRA_TOKEN_ACTIVE=0

references=$($PFCTL -s References 2>/dev/null) || die "cannot inspect PF enable references"
info=$($PFCTL -s info 2>/dev/null) || die "cannot inspect PF status"
reference_is_active() {
    local wanted="$1"
    printf '%s\n' "$references" | $AWK -v wanted="$wanted" '
        {
            pid=substr($0, 1, 8); value=substr($0, 39, 24)
            gsub(/^[[:space:]]+/, "", pid); gsub(/[[:space:]]+$/, "", pid)
            gsub(/^[[:space:]]+/, "", value); gsub(/[[:space:]]+$/, "", value)
            if (pid ~ /^[0-9]+$/ && value == wanted) found=1
        }
        END { exit(found ? 0 : 1) }'
}
pf_is_enabled() {
    printf '%s\n' "$info" | $GREP -Eq '^Status:[[:space:]]+Enabled'
}
read_token_file() {
    local path="$1"
    safe_root_file "$path" 0 128 || die "unsafe PF enable token"
    /bin/cat "$path"
}

# A crash can leave the pre-publish mktemp inode behind. Recover one numeric
# root-owned stage into the fixed pending name; an empty stage means pfctl may
# have enabled PF without returning a token, so only a reboot can prove that
# unknown reference is gone.
staged_token=""
staged_count=0
for candidate in "$PF_STATE"/.pf-token.*; do
    [ -e "$candidate" ] || [ -L "$candidate" ] || continue
    [ "$candidate" = "$PENDING_TOKEN" ] && continue
    safe_root_file "$candidate" 1 128 || die "unsafe staged PF enable token"
    staged_count=$((staged_count + 1))
    staged_token="$candidate"
done
[ "$staged_count" -le 1 ] || die "ambiguous staged PF enable tokens; restart this Mac"
if [ "$staged_count" -eq 1 ]; then
    [ ! -e "$PENDING_TOKEN" ] && [ ! -L "$PENDING_TOKEN" ] ||
        die "more than one pending PF enable token; restart this Mac"
    [ -s "$staged_token" ] || die "incomplete PF enable token; restart this Mac"
    staged_value=$(/bin/cat "$staged_token")
    case "$staged_value" in ""|*[!0-9]*) die "invalid staged PF enable token; restart this Mac" ;; esac
    reference_is_active "$staged_value" && pf_is_enabled ||
        die "unverifiable staged PF enable token; restart this Mac"
    /bin/mv -f "$staged_token" "$PENDING_TOKEN" || die "cannot preserve staged PF enable token"
fi

token_value=""
if [ -e "$TOKEN" ] || [ -L "$TOKEN" ]; then
    token_value=$(read_token_file "$TOKEN")
    case "$token_value" in ""|*[!0-9]*) die "invalid PF enable token" ;; esac
    if reference_is_active "$token_value"; then
        pf_is_enabled || die "PF has VPNonly's reference but is disabled"
        HAS_TOKEN=1
    else
        # /var/run normally prevents this across reboot, but manual PF resets
        # can invalidate a recorded reference. Reacquire rather than claiming
        # protection while PF is actually off.
        /bin/rm -f "$TOKEN"
        token_value=""
    fi
fi

pending_value=""
if [ -e "$PENDING_TOKEN" ] || [ -L "$PENDING_TOKEN" ]; then
    safe_root_file "$PENDING_TOKEN" 1 128 || die "unsafe pending PF enable token"
    [ -s "$PENDING_TOKEN" ] || die "incomplete PF enable token; restart this Mac"
    pending_value=$(/bin/cat "$PENDING_TOKEN")
    case "$pending_value" in ""|*[!0-9]*) die "invalid pending PF enable token" ;; esac
    if reference_is_active "$pending_value"; then
        pf_is_enabled || die "PF has VPNonly's pending reference but is disabled"
        if [ "$HAS_TOKEN" -eq 0 ]; then
            /bin/mv -f "$PENDING_TOKEN" "$TOKEN" || die "cannot adopt pending PF enable token"
            token_value="$pending_value"
            HAS_TOKEN=1
        elif [ "$pending_value" = "$token_value" ]; then
            /bin/rm -f "$PENDING_TOKEN"
            pending_value=""
        else
            EXTRA_TOKEN_ACTIVE=1
        fi
    else
        # Pending is recovery state written around pfctl -E. An inactive-looking
        # numeric prefix may be a torn write of a different live token; preserve
        # it and require reboot rather than guessing and leaking that reference.
        die "unverifiable pending PF enable token; restart this Mac"
    fi
fi

if ! $PFCTL -o none -q -a "$ANCHOR" -f "$PFCONF"; then
    die "could not load VPNonly PF anchor"
fi
ANCHOR_COMMITTED=1

# Install protection before acquiring our PF enable reference. On the first
# ever route, the opposite order creates a small enabled-but-empty interval.
# Existing PF users see the scoped anchor swap immediately; a disabled PF sees
# the already-complete anchor as soon as -E succeeds.
if [ "$NVPNG" -gt 0 ] && [ "$HAS_TOKEN" -eq 0 ]; then
    REFS_BEFORE_FILE=$(/usr/bin/mktemp /var/run/vpnonly-route-refs-before.XXXXXX) ||
        die "cannot prepare PF reference snapshot"
    REFS_AFTER_FILE=$(/usr/bin/mktemp /var/run/vpnonly-route-refs-after.XXXXXX) ||
        die "cannot prepare PF reference snapshot"
    ENABLE_CAPTURE=$(/usr/bin/mktemp /var/run/vpnonly-route-enable.XXXXXX) ||
        die "cannot prepare PF enable output"
    /bin/chmod 600 "$REFS_BEFORE_FILE" "$REFS_AFTER_FILE" "$ENABLE_CAPTURE"
    printf '%s\n' "$references" > "$REFS_BEFORE_FILE" ||
        die "cannot record the PF reference snapshot"

    # Publish an empty, fixed recovery inode before incrementing PF's reference
    # count. If the command succeeds but its output cannot be attributed, the
    # empty file forces a reboot instead of silently acquiring more references.
    token_stage=$(/usr/bin/mktemp "$PF_STATE/.pf-token.XXXXXX") || die "cannot prepare PF reference storage"
    /usr/sbin/chown root:wheel "$token_stage" || die "cannot secure PF reference storage"
    /bin/chmod 600 "$token_stage" || die "cannot secure PF reference storage"
    /bin/mv -f "$token_stage" "$PENDING_TOKEN" || die "cannot publish PF reference recovery state"

    $PFCTL -E > "$ENABLE_CAPTURE" 2>&1 &
    enable_pid=$!
    if ! wait "$enable_pid"; then
        /bin/rm -f "$PENDING_TOKEN"
        die "cannot enable PF"
    fi
    token_value=$($AWK '/Token[[:space:]]*:/ {print $NF; exit}' "$ENABLE_CAPTURE")
    publish_pending_token() {
        local value="$1" complete
        case "$value" in ""|*[!0-9]*) return 1 ;; esac
        complete=$(/usr/bin/mktemp "$PF_STATE/.pf-token.XXXXXX") || return 1
        /usr/sbin/chown root:wheel "$complete" || return 1
        /bin/chmod 600 "$complete" || return 1
        printf '%s\n' "$value" > "$complete" || return 1
        safe_root_file "$complete" 0 128 || return 1
        [ "$(/bin/cat "$complete" 2>/dev/null)" = "$value" ] || return 1
        /bin/mv -f "$complete" "$PENDING_TOKEN"
    }
    if ! $PFCTL -s References > "$REFS_AFTER_FILE" 2>/dev/null; then
        case "$token_value" in
            ""|*[!0-9]*) ;;
            *) publish_pending_token "$token_value" || true ;;
        esac
        die "PF enabled but its reference could not be inspected; restart this Mac"
    fi
    case "$token_value" in
        ""|*[!0-9]*)
            token_value=$($AWK -v pid="$enable_pid" '
                {
                    rowpid=substr($0, 1, 8); name=substr($0, 10, 28); value=substr($0, 39, 24)
                    gsub(/^[[:space:]]+/, "", rowpid); gsub(/[[:space:]]+$/, "", rowpid)
                    gsub(/^[[:space:]]+/, "", name); gsub(/[[:space:]]+$/, "", name)
                    gsub(/^[[:space:]]+/, "", value); gsub(/[[:space:]]+$/, "", value)
                    if (rowpid == pid && name == "pfctl" && value ~ /^[0-9]+$/) print value
                }' "$REFS_AFTER_FILE")
            candidate_count=$(printf '%s\n' "$token_value" |
                $AWK 'NF { count++ } END { print count + 0 }')
            if [ "$candidate_count" -ne 1 ]; then
                token_value=$($AWK '
                    NR == FNR {
                        pid=substr($0, 1, 8); value=substr($0, 39, 24)
                        gsub(/^[[:space:]]+/, "", pid); gsub(/[[:space:]]+$/, "", pid)
                        gsub(/^[[:space:]]+/, "", value); gsub(/[[:space:]]+$/, "", value)
                        if (pid ~ /^[0-9]+$/ && value ~ /^[0-9]+$/) old[value]=1
                        next
                    }
                    {
                        pid=substr($0, 1, 8); value=substr($0, 39, 24)
                        gsub(/^[[:space:]]+/, "", pid); gsub(/[[:space:]]+$/, "", pid)
                        gsub(/^[[:space:]]+/, "", value); gsub(/[[:space:]]+$/, "", value)
                        if (pid ~ /^[0-9]+$/ && value ~ /^[0-9]+$/ && !old[value]) print value
                    }' "$REFS_BEFORE_FILE" "$REFS_AFTER_FILE")
                candidate_count=$(printf '%s\n' "$token_value" |
                    $AWK 'NF { count++ } END { print count + 0 }')
            fi
            [ "$candidate_count" -eq 1 ] ||
                die "PF enabled without one identifiable reference; restart this Mac"
            ;;
    esac
    references=$(/bin/cat "$REFS_AFTER_FILE")
    reference_is_active "$token_value" || {
        publish_pending_token "$token_value" || true
        die "PF did not retain VPNonly's new reference"
    }
    publish_pending_token "$token_value" ||
        die "cannot record PF reference atomically; restart this Mac"
    /bin/mv -f "$PENDING_TOKEN" "$TOKEN" || die "cannot publish PF reference; restart this Mac"
    HAS_TOKEN=1
fi

if [ "$BLOCKS_ONLY" -eq 1 ] && [ "$NVPNG" -gt 0 ] && [ "$OWNED_TUNNEL" -eq 1 ]; then
    # This is part of the privacy transition, not housekeeping: old keep-state
    # entries must not outlive the swap to block-only before tunnel teardown.
    $PFCTL -i "$IFACE" -F states >/dev/null 2>&1 ||
        die "could not close existing routed connections"
elif [ "$REMOVED" -eq 1 ] && [ "$OWNED_TUNNEL" -eq 1 ]; then
    $PFCTL -i "$IFACE" -F states >/dev/null 2>&1 ||
        echo "ROUTE_WARNING: old connections may take a moment to close" >&2
fi

# Local destinations no longer allowed (the setting was turned off, or the Mac
# left that network) lose their open connections now; otherwise existing
# states would carry on outside the tunnel until the app closed them. What was
# allowed comes from the snapshot of the live anchor taken just before the
# swap, so it is what the kernel was actually enforcing. pfctl -k can't tell
# VPNonly's states from another stateful PF policy's, so those connections
# between the same two addresses are reset too, and reconnect.
if [ -n "$PREVIOUS_PFCONF" ] && [ -f "$PREVIOUS_PFCONF" ]; then
    now_allowed=""
    if [ "$NVPNG" -gt 0 ] && [ "$LOCAL_NETWORK" -eq 1 ]; then
        now_allowed="|169.254.0.0/16 169.254.0.0/16||any 224.0.0.0/24|"
        if [ "$NLOCAL" -gt 0 ]; then
            for pair in "${LOCAL_PAIRS[@]}"; do
                read -r p_addr p_net <<< "$pair"
                # PF lists a /32 network as a bare address.
                now_allowed="$now_allowed|$p_addr ${p_net%/32}|"
            done
        fi
        if [ "$NROUTERS" -gt 0 ]; then
            for pair in "${LOCAL_ROUTERS[@]}"; do now_allowed="$now_allowed|$pair|"; done
        fi
    fi
    while read -r was_src was_dst; do
        [ -n "$was_src" ] || continue
        case "$now_allowed" in *"|$was_src $was_dst|"*) continue ;; esac
        case "$was_src" in
            any)
                # Only the fixed entries ever passed from any address.
                case "$was_dst" in 169.254.0.0/16|224.0.0.0/24) ;; *) continue ;; esac
                was_src=0.0.0.0/0
                ;;
            169.254.0.0/16) ;;
            *) valid_ipv4 "$was_src" || continue ;;
        esac
        case "$was_dst" in
            */1[6-9]|*/2[0-9]|*/3[0-2]) valid_ipv4 "${was_dst%/*}" || continue ;;
            */*) continue ;;
            *) valid_ipv4 "$was_dst" || continue ;;
        esac
        $PFCTL -k "$was_src" -k "$was_dst" >/dev/null 2>&1 ||
            echo "ROUTE_WARNING: old local connections may take a moment to close" >&2
    done < <($AWK '
        $1 == "pass" && $2 == "out" && $0 !~ /route-to/ {
            src = ""; dst = ""
            for (i = 1; i < NF; i++) {
                if ($i == "from") src = $(i + 1)
                if ($i == "to") dst = $(i + 1)
            }
            if (src != "" && dst != "") print src, dst
        }' "$PREVIOUS_PFCONF" | /usr/bin/sort -u)
    # A router that is locked down now but wasn't before (it has just been
    # found, or the setting was just turned on) can still have connections to
    # its other services open from when the network pass covered it.
    if [ "$NVPNG" -gt 0 ] && [ "$NROUTERS" -gt 0 ]; then
        was_locked=$($AWK '
            $1 == "block" && $0 !~ / port / {
                for (i = 1; i < NF; i++) if ($i == "to" && $(i + 1) != "any") print "|" $(i + 1) "|"
            }' "$PREVIOUS_PFCONF") || was_locked=""
        for pair in "${LOCAL_ROUTERS[@]}"; do
            read -r p_addr p_gw <<< "$pair"
            case "$was_locked" in *"|$p_gw|"*) continue ;; esac
            $PFCTL -k "$p_addr" -k "$p_gw" >/dev/null 2>&1 ||
                echo "ROUTE_WARNING: old local connections may take a moment to close" >&2
        done
    fi
fi

if groups_tmp=$(/usr/bin/mktemp "$PF_STATE/.routed-groups.XXXXXX"); then
    if [ "$NVPNG" -gt 0 ]; then
        for group in "${ROUTE_GROUPS[@]}"; do printf '%s\n' "$group" >> "$groups_tmp"; done
    fi
    /bin/chmod 600 "$groups_tmp"
    /bin/mv -f "$groups_tmp" "$PREV" || {
        /bin/rm -f "$groups_tmp"
        echo "ROUTE_WARNING: active policy could not be recorded" >&2
    }
else
    echo "ROUTE_WARNING: active policy could not be recorded" >&2
fi
if [ "$NVPNG" -eq 0 ]; then
    # Keep the durable PF reference while VPNonly is installed. Releasing the
    # last reference is not atomic with returning success: a TERM/KILL in that
    # few-instruction window could make Swift restore its old model around an
    # inactive old anchor. The anchor is empty, so retaining the reference adds
    # no VPNonly filtering; uninstall/clean-sweep release it after teardown.
    :
elif [ "$EXTRA_TOKEN_ACTIVE" -eq 1 ]; then
    # A crash can leave both the durable token and a second pending reference.
    # Re-read immediately before handoff. A cross-user or external PF reset must
    # never make us release the last reference on the strength of an old table.
    references=$($PFCTL -s References 2>/dev/null) ||
        die "cannot revalidate PF references before handoff"
    info=$($PFCTL -s info 2>/dev/null) ||
        die "cannot revalidate PF status before handoff"
    if ! reference_is_active "$token_value" || ! pf_is_enabled; then
        echo "ROUTE_WARNING: retained the recovery PF reference after an external PF change" >&2
    elif $PFCTL -X "$pending_value" >/dev/null 2>&1; then
        /bin/rm -f "$PENDING_TOKEN"
    else
        echo "ROUTE_WARNING: an extra PF reference will be retried later" >&2
    fi
fi

if [ "$NVPNG" -eq 0 ]; then
    /bin/rm -f "$PREV" ||
        echo "ROUTE_WARNING: empty policy installed but old bookkeeping remains" >&2
    /bin/rmdir "$PF_STATE" 2>/dev/null || true
fi

# From this point every privacy-relevant operation succeeded. Bookkeeping and
# human-readable output below must never turn a committed policy into a caller-
# visible failure that makes Swift restore a different in-memory declaration.
POLICY_COMPLETE=1

mode=full
[ "$BLOCKS_ONLY" -eq 1 ] && mode=blocks-only
# Whether the rules just loaded let the groups reach the local network. The
# app asked for it, but the proxy backstop above can have held it back.
local_access=0
if [ "$NVPNG" -gt 0 ] && [ "$LOCAL_NETWORK" -eq 1 ]; then local_access=1; fi
if [ "$FORWARD" -gt 0 ] && ! answer_route; then
    $ROUTE -n add -inet default -interface "$IFACE" -ifscope "$IFACE" >/dev/null 2>&1 || true
    # Said plainly, so the app doesn't show a port nobody can reach.
    answer_route || FORWARD=0
fi
extras="local=$local_access lookups=$LOOKUPS forward=$FORWARD"
{
    if [ "$NVPNG" -eq 0 ]; then
        echo "ROUTES none tunnel=$OWNED_TUNNEL mode=$mode $extras"
    else
        printf 'ROUTES'
        for group in "${ROUTE_GROUPS[@]}"; do printf ' %s' "$group"; done
        echo " tunnel=$OWNED_TUNNEL mode=$mode $extras"
    fi
} || true
exit 0
