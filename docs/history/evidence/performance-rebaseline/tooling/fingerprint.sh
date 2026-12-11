#!/bin/bash
# the performance rebaseline read-only post-R1C preflight fingerprint of the shared core.
# usage: fingerprint.sh <outfile>
# Nothing here mutates a socket, a process, a database document or a sysctl.
set -u
OUT=$1
: > "$OUT"
emit(){ printf '%s=%s\n' "$1" "$2" >> "$OUT"; }

emit schema 3
emit captured_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

R=/home/agent-dev/project/RANWeave
O=/usr/local/src/xcloud-5gs
L=$O/install/var/log/xcloud
OLDL=$O/install/var/log/open5gs
C=/usr/local/src/xcloud-gnc-ocs
emit ranweave.head "$(git -C $R rev-parse HEAD)"
emit ranweave.branch "$(git -C $R rev-parse --abbrev-ref HEAD)"
emit ranweave.origin_develop "$(git -C $R rev-parse origin/develop)"
emit ranweave.origin_master "$(git -C $R rev-parse origin/master)"
emit ranweave.status_count "$(git -C $R status --porcelain | wc -l)"
emit open5gs.head "$(git -C $O rev-parse HEAD 2>/dev/null)"
emit open5gs.status_count "$(git -C $O status --porcelain 2>/dev/null | wc -l)"
emit ocs.head "$(git -C $C rev-parse HEAD 2>/dev/null || echo none)"
emit host.kernel "$(uname -r)"

for name in mmed sgwcd sgwud smfd upfd ocsd; do
  pid=$(pgrep -x "$name" | head -1)
  emit "nf.$name.pid" "${pid:-none}"
  emit "nf.$name.exe" "$(test -n "${pid:-}" && readlink /proc/$pid/exe 2>/dev/null)"
  emit "nf.$name.exe_sha16" "$(test -n "${pid:-}" && sha256sum /proc/$pid/exe 2>/dev/null | cut -c1-16)"
  emit "nf.$name.uptime" "$(test -n "${pid:-}" && ps -o etimes= -p $pid 2>/dev/null | tr -d ' ')"
  emit "nf.$name.nlwp" "$(test -n "${pid:-}" && ls /proc/$pid/task | wc -l)"
done

udp_row_for_inode(){ awk -v i="$1" '$10==i {split($5,a,":"); print a[2], $13, $2; exit}' /proc/net/udp; }
inode_for_local(){ awk -v l="$1" '$2==l {print $10; exit}' /proc/net/udp; }
rcvbuf_for_inode(){ ss -uanme 2>/dev/null | grep -A1 "ino:$1 " | grep -o 'rb[0-9]*' | head -1 | tr -d 'rb'; }

SP=$(pgrep -x sgwud | head -1)
if [ -n "${SP:-}" ]; then
  TID=$(for t in /proc/$SP/task/*; do awk '{print $15, $1}' "$t/stat" 2>/dev/null; done | sort -rn | head -1 | awk '{print $2}')
  emit sgwu.data_tid "$TID"
  emit sgwu.data_tid_state "$(awk '{print $3}' /proc/$SP/task/$TID/stat 2>/dev/null)"
  INO=""
  for f in /proc/$SP/fd/*; do
    t=$(readlink "$f" 2>/dev/null)
    case "$t" in
      socket*)
        cand=$(printf '%s' "$t" | tr -d 'socket:[]')
        if awk -v x="$cand" '$10==x && $2 ~ /:0868$/ {f=1} END{exit !f}' /proc/net/udp; then INO=$cand; break; fi
        ;;
    esac
  done
  emit sgwu.inode "${INO:-none}"
  ROW=$(udp_row_for_inode "${INO:-none}")
  emit sgwu.udp_rxq_hex "$(echo "$ROW" | awk '{print $1}')"
  emit sgwu.udp_drops "$(echo "$ROW" | awk '{print $2}')"
  emit sgwu.udp_local_hex "$(echo "$ROW" | awk '{print $3}')"
  emit sgwu.rcvbuf "$(rcvbuf_for_inode "${INO:-none}")"
  emit sgwu.fd "$(for f in /proc/$SP/fd/*; do [ "$(readlink "$f" 2>/dev/null)" = "socket:[$INO]" ] && basename "$f"; done | head -1)"
fi

for label in pgw:0700007F smf:0400007F; do
  name=${label%%:*}; addr=${label##*:}
  IN=$(inode_for_local "$addr:0868")
  emit "$name.inode" "${IN:-none}"
  R2=$(udp_row_for_inode "${IN:-none}")
  emit "$name.udp_rxq_hex" "$(echo "$R2" | awk '{print $1}')"
  emit "$name.udp_drops" "$(echo "$R2" | awk '{print $2}')"
  emit "$name.rcvbuf" "$(rcvbuf_for_inode "${IN:-none}")"
done
emit sgwc.inode "$(inode_for_local '0600007F:0868')"

# /proc/net/snmp pairs a header row with a value row; zip by name, never by index.
snmp_get(){ # snmp_get <proto> <field>
  awk -v p="$1" -v f="$2" '$1==p":"{n++; if(n==1){for(i=2;i<=NF;i++)h[i]=$i} else {for(i=2;i<=NF;i++) if(h[i]==f){print $i; exit}}}' /proc/net/snmp
}
for f in InDatagrams InErrors NoPorts OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti; do
  emit "snmp.udp_${f}" "$(snmp_get Udp $f)"
done
for f in InReceives ReasmTimeout ReasmReqds ReasmFails FragFails InDiscards; do
  emit "snmp.ip_${f}" "$(snmp_get Ip $f)"
done

emit sessions.smf_gtp2 "$(curl -s --max-time 2 http://127.0.0.4:9090/metrics | awk '/^gtp2_sessions_active/{print $2}')"
emit sessions.smf_pfcp "$(curl -s --max-time 2 http://127.0.0.4:9090/metrics | awk '/^pfcp_sessions_active/{print $2}')"
emit sessions.bearers "$(curl -s --max-time 2 http://127.0.0.4:9090/metrics | awk '/^bearers_active/{print $2}')"
# Gauges come from the live log location: the current daemons write to
# install/var/log/xcloud/, while install/var/log/open5gs/ is a stale pre-rebuild tree.
live_gauge(){ grep -ai "Number of $2-[Ss]essions is now" $1 2>/dev/null | tail -1; }
emit sessions.sgwu "$(live_gauge $L/sgwu.log SGWU | sed 's/.*is now //; s/ .*//')"
emit sessions.upf "$(live_gauge $L/upf.log UPF | sed 's/.*is now //; s/ .*//')"
emit sessions.smf_sessions "$(grep -a 'Number of SMF-Sessions is now' $L/smf.log | tail -1 | sed 's/.*is now //; s/ .*//')"
emit sessions.mme_enb_ue "$(grep -a 'Number of eNB-UEs is now' $L/mme.log | tail -1 | sed 's/.*is now //; s/ .*//')"
emit sessions.gauge_stamp_sgwu "$(live_gauge $L/sgwu.log SGWU | cut -c1-18)"
emit sessions.gauge_stamp_upf "$(live_gauge $L/upf.log UPF | cut -c1-18)"
emit sessions.gauge_stamp_mme "$(grep -a 'Number of eNB-UEs is now' $L/mme.log | tail -1 | cut -c1-18)"
emit sessions.stale_log_sgwu "$(live_gauge $OLDL/sgwu.log SGWU | tail -1 | cut -c1-18)"

mongosh --quiet xcloud --eval '
const b=db.ocs_balances.findOne({imsi:"460020000000400"});
if(b){
print("ocs.total="+b.data_total.toString());
print("ocs.used="+b.data_used.toString());
print("ocs.reserved="+b.data_reserved.toString());
print("ocs.available="+b.data_available.toString());
print("ocs.gap="+(b.data_total-b.data_used-b.data_reserved-b.data_available).toString());
print("ocs.reserve120gb_headroom="+(b.data_available-120000000000).toString());
}else print("ocs.balancenone=true");
print("ocs.gy_active_400="+db.ocs_sessions.countDocuments({imsi:"460020000000400",state:"active"}));
print("ocs.gy_total="+db.ocs_sessions.countDocuments({}));
print("ocs.gy_active_all="+db.ocs_sessions.countDocuments({state:"active"}));
db.ocs_sessions.find({imsi:"460020000000400"}).sort({used_total:-1}).limit(3).forEach(s=>print("ocs.gy400="+s.session_id.split(";").slice(-2).join(";")+"/"+s.state+"/"+s.used_total.toString()));
' 2>/dev/null >> "$OUT"

emit host.mem_available_kb "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)"
emit host.mem_total_kb "$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
emit host.swap_total_kb "$(awk '/^SwapTotal:/{print $2}' /proc/meminfo)"
emit host.swap_free_kb "$(awk '/^SwapFree:/{print $2}' /proc/meminfo)"
emit host.pswpin "$(awk '/^pswpin/{print $2}' /proc/vmstat)"
emit host.pswpout "$(awk '/^pswpout/{print $2}' /proc/vmstat)"
emit host.load1 "$(cut -d' ' -f1 /proc/loadavg)"
emit host.load5 "$(cut -d' ' -f2 /proc/loadavg)"
emit host.nproc "$(nproc)"
for k in cpu memory io; do
  emit "host.psi_${k}_some" "$(awk '/^some/{print $2}' /proc/pressure/$k 2>/dev/null | cut -d= -f2)"
done
emit host.softnet_dropped "$(awk '{s+=$2} END{print s+0}' /proc/net/softnet_stat)"
emit host.dmesg_oom "$(dmesg 2>/dev/null | grep -ci 'out of memory' || true)"

emit dev.lte_enb_running "$(pgrep -x lte-enb | tr '\n' ',' | sed 's/,$//')"
emit dev.lte_ue_running "$(pgrep -x lte-ue | tr '\n' ',' | sed 's/,$//')"
emit dev.iperf3_running "$(pgrep -x iperf3 | tr '\n' ',' | sed 's/,$//')"
emit dev.tcpdump_running "$(pgrep -x tcpdump | tr '\n' ',' | sed 's/,$//')"
emit dev.compiler_running "$(pgrep -f 'cc1plus|clang\+\+' | tr '\n' ',' | sed 's/,$//')"
emit dev.build_lte_enb_sha16 "$(sha256sum $R/build/lte-enb 2>/dev/null | cut -c1-16)"
emit dev.build_lte_ue_sha16 "$(sha256sum $R/build/lte-ue 2>/dev/null | cut -c1-16)"

emit net.iface_count "$(ip -o link | wc -l)"
emit net.pointopoint_ifaces "$(ip -o link | grep -c POINTOPOINT || true)"
emit net.tun_device_present "$(test -c /dev/net/tun && echo yes || echo no)"
emit net.namespaces "$(ip netns list | awk '{print $1}' | tr '\n' ',' | sed 's/,$//')"
emit net.d10epc_present "$(ip netns list | grep -cw d10epc || true)"
emit net.d10ue_present "$(ip netns list | grep -cw d10ue || true)"
emit net.ogstun_addr "$(ip -o -4 addr show dev ogstun 2>/dev/null | awk '{print $4}')"
emit net.ogstun1_addr "$(ip -o -4 addr show dev ogstun1 2>/dev/null | awk '{print $4}')"
emit net.rmem_max "$(sysctl -n net.core.rmem_max 2>/dev/null)"
emit net.rmem_default "$(sysctl -n net.core.rmem_default 2>/dev/null)"
emit net.wmem_max "$(sysctl -n net.core.wmem_max 2>/dev/null)"
