# Runs on the Proxmox node as root, started by run.sh. Keys are made inside the containers and never
# leave them; only public keys and certificates are copied.
set -u
S=$SERVER_ID C=$CLIENT_ID L=$LIST_ID
here=$(cd "$(dirname "$0")" && pwd)
NAME=web1                      # the server's name in the list
GL=/usr/local/lib/gatelord/gatelord
PUBLISHER=/usr/local/bin/gatelord   # pct exec has no /usr/local/bin in PATH
COPY=/var/lib/gatelord/copy/current
PUB=/var/lib/gatelord/public
INSTALL="/root/gltest/gatelord install --server $NAME --url https://$LIST_IP --signer /root/gltest/list_key.pub \
  --ca /root/gltest/ca.crt --user-ca /root/gltest/user_ca.pub"
pass=0 fail=0

in_() { ct=$1; shift; pct exec "$ct" -- sh -c "$*"; }
put() { pct exec "$1" -- sh -c "mkdir -p \$(dirname $2) && cat > $2"; }   # put <ct> <path>  < content
die() { echo "STOPPED: $1"; echo; echo "passed: $pass  failed: $((fail+1))"; exit 1; }
ind() { sed 's/^/  /'; }
title() { echo; echo "=== $*"; }
result() { if [ "$1" = 0 ]; then pass=$((pass+1)); echo "PASS  $2"; else fail=$((fail+1)); echo "FAIL  $2"; fi; }
# run <ct> <command>: shows the command and its output, sets $out and $rc.
run() { echo "\$ [$1] $2"; out=$(in_ "$1" "$2" 2>&1); rc=$?; printf '%s\n' "$out" | ind; echo "  exit $rc"; }
has() { printf '%s\n' "$out" | grep -q -- "$1"; }

ssh_() {  # ssh_ <account> <keyfile on client>
  in_ $C "ssh -F none -i /root/gltest/$2 -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/root/gltest/known_hosts -o LogLevel=ERROR $1@$SERVER_IP 'echo IN as \$(id -un)'" 2>&1
}
try() {   # try <in|refused> <label> <account> <keyfile>
  out=$(ssh_ "$3" "$4")
  echo "\$ ssh -i $4 $3@server"; printf '%s\n' "$out" | ind
  case $1 in
    in)      printf '%s\n' "$out" | grep -qx "IN as $3"; result $? "$2" ;;
    refused) has "Permission denied (publickey"; result $? "$2" ;;
  esac
}

# list <deploy allow> <root allow>: writes the editable list on the list server.
list() {
  put $L /etc/gatelord/list.toml <<L
[entity.alice]
[entity.deploy]
[entity.pat]
keys = ["$PLAIN"]
[entity.admin]
keys = ["$ADMIN"]

[$NAME.deploy]
allow = [$1]
[$NAME.root]
allow = [$2]
[otherbox.deploy]
allow = ["deploy"]
L
}
ALL='"alice", "pat"'
publish() { list "$1" "${2-\"admin\"}"; run $L "$PUBLISHER publish"; }

fetch() {  # runs the real service once; sets $out to its journal lines
  since=$(date +%s); sleep 1
  in_ $S 'systemctl reset-failed gatelord-fetch.service 2>/dev/null; systemctl start gatelord-fetch.service' >/dev/null 2>&1
  rc=$?
  sleep 2; in_ $S 'journalctl --sync'   # the program's last line can reach the journal late
  out=$(in_ $S "journalctl -u gatelord-fetch.service --no-pager -o cat --since @$since | grep -E 'gatelord|curl'")
  echo "\$ [$S] systemctl start gatelord-fetch.service   (exit $rc)"; printf '%s\n' "$out" | ind
}
serial() { in_ $S "sed -n 1p $COPY/list | cut -d' ' -f3"; }
timer() { in_ $S "systemctl $1 gatelord-fetch.timer"; sleep 2; }

# hand <serial> <age in seconds>: offers a correctly signed list made by hand from the editable list.
hand() {
  in_ $L "v=$PUB/v.hand.\$(date +%s%N) && mkdir \$v && { echo \"serial = $1\"; echo \"issued = \$((\$(date +%s) - $2))\"; cat \${SRC:-/etc/gatelord/list.toml}; } > \$v/list &&
    ssh-keygen -q -Y sign -f /etc/gatelord/list_key -n gatelord \$v/list && chmod 644 \$v/list \$v/list.sig && ln -sfn \$(basename \$v) $PUB/current"
}
published_serial() { in_ $L "sed -n 1p $PUB/current/list | cut -d' ' -f3"; }

# Everything on the server that install may change.
snapshot() {
  in_ $S 'sshd -T 2>/dev/null | sort
    sha256sum /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* /root/.ssh/authorized_keys
    find /etc/gatelord /usr/local/lib/gatelord /var/lib/gatelord /etc/systemd/system -name "*gatelord*" 2>/dev/null | sort
    getent passwd | grep gatelord; getent group | grep gatelord; ls /etc/systemd/system/timers.target.wants/ 2>/dev/null
    systemctl is-active ssh'
}
unchanged() {  # unchanged <label> <earlier snapshot>
  d=$(diff <(printf '%s\n' "$2") <(snapshot)); r=$?
  [ $r = 0 ] || printf '%s\n' "$d" | ind
  result $r "$1"
}

for id in $S $C $L; do
  in_ $id hostname | grep -q "^$PREFIX" || { echo "container $id is not a test container (hostname prefix $PREFIX)" >&2; exit 1; }
done

keys() {
  PLAIN=$(in_ $C 'cat /root/gltest/plain.pub')
  ADMIN=$(in_ $C 'cat /root/gltest/admin.pub')
}

after_restart() {
  keys
  title "server container restarted: services and logins"
  run $S 'uptime -s; systemctl is-active ssh ssh.socket gatelord-fetch.timer; systemctl is-enabled ssh ssh.socket gatelord-fetch.timer; systemctl --failed --no-legend --plain'
  [ "$(in_ $S 'systemctl is-active gatelord-fetch.timer')" = active ]; result $? "timer is active after the restart"
  publish "$ALL"
  sleep 35
  try in      "after restart: certificate" deploy alice
  try in      "after restart: plain key from the list" deploy plain
  try in      "after restart: root through the list" root admin
  try in      "after restart: emergency key" root emergency
  try refused "after restart: certificate with a principal not allowed" deploy bob
  publish '"pat"'; start=$(date +%s)
  while [ $(($(date +%s) - start)) -lt 75 ]; do
    ssh_ deploy alice | grep -q "Permission denied" && break; sleep 1
  done
  secs=$(($(date +%s) - start)); echo "  seconds until refused: $secs"
  [ $secs -lt 60 ]; result $? "after restart: the timer alone removes access in under 60 s"
  publish "$ALL"
  run $S 'journalctl -b -u gatelord-fetch.service -u ssh --no-pager -o cat -p warning | tail -n 8'
}

main() {
title "reset: emergency key first, then wipe all leftovers"
in_ $C 'rm -rf /root/gltest /root/keys; mkdir -m 700 /root/gltest && cd /root/gltest &&
  for k in alice bob deploycert plain admin emergency; do ssh-keygen -q -t ed25519 -N "" -C $k -f $k; done'
in_ $C 'cat /root/gltest/emergency.pub' | put $S /root/.ssh/authorized_keys
in_ $S 'chmod 700 /root/.ssh; chmod 600 /root/.ssh/authorized_keys'
in_ $S 'systemctl disable --now gatelord-fetch.timer 2>/dev/null; systemctl stop gatelord-fetch.service 2>/dev/null
  rm -rf /etc/gatelord /var/lib/gatelord /var/lib/gatelord-probe /usr/local/lib/gatelord /usr/local/lib/gatelord-test /root/gltest /root/list.good \
    /etc/ssh/principals /etc/ssh/test_*.pub /etc/ssh/sshd_config.d/*gatelord*.conf /etc/ssh/sshd_config.d/[459]0-test-*.conf /etc/ssh/sshd_config.d/45-test-*.conf \
    /etc/systemd/system/gatelord-fetch.* /run/systemd/system/gatelord-fetch.service.d
  systemctl daemon-reload
  for u in gatelord gatelord-fetch gatelord-lookup deploy other; do id $u >/dev/null 2>&1 && userdel -r $u 2>/dev/null; done
  useradd -m -s /bin/sh deploy; useradd -m -s /bin/sh other'
in_ $L 'systemctl stop gatelord-list gatelord-test-https 2>/dev/null; systemctl disable --now gatelord-resign.timer 2>/dev/null; systemctl reset-failed 2>/dev/null
  rm -rf /root/central /srv/gatelord /root/gltest /etc/gatelord /var/lib/gatelord /usr/local/lib/gatelord-test /run/systemd/system/gatelord-resign.* /etc/systemd/system/gatelord-resign.*
  systemctl daemon-reload'

title "throwaway CAs, list signing key, publisher and HTTPS server"
pct push $L "$here/gatelord" $PUBLISHER --perms 755
pct push $L "$here/gatelord-resign.service" /etc/systemd/system/gatelord-resign.service
pct push $L "$here/gatelord-resign.timer" /etc/systemd/system/gatelord-resign.timer
in_ $L 'mkdir -m 700 /root/gltest && cd /root/gltest && mkdir -p /etc/gatelord /usr/local/lib/gatelord-test &&
  ssh-keygen -q -t ed25519 -N "" -C test-user-ca -f user_ca &&
  ssh-keygen -q -t ed25519 -N "" -C test-other-ca -f other_ca &&
  ssh-keygen -q -t ed25519 -N "" -C test-list-key -f /etc/gatelord/list_key'
ec="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2"
in_ $L "cd /root/gltest && openssl req -x509 $ec -keyout ca.key -out ca.crt -subj /CN=testca 2>/dev/null &&
  openssl req -x509 $ec -keyout tls.key -out tls.crt -subj /CN=list -CA ca.crt -CAkey ca.key \
    -addext subjectAltName=IP:$LIST_IP -addext basicConstraints=CA:FALSE 2>/dev/null"
put $L /usr/local/lib/gatelord-test/https.py <<'PY'
import functools, http.server, ssl, sys


class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/list", "/list.sig"):
            return self.send_error(404)
        super().do_GET()


handler = functools.partial(Handler, directory="/var/lib/gatelord/public/current")
server = http.server.ThreadingHTTPServer((sys.argv[1], 443), handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/root/gltest/tls.crt", "/root/gltest/tls.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
https_start() { in_ $L "systemd-run -q --collect --unit=gatelord-test-https python3 -I /usr/local/lib/gatelord-test/https.py $LIST_IP"; sleep 1; }
https_start
# certificates: principal = first word, deploycert carries the principal "deploy"
for pair in alice:alice bob:bob deploycert:deploy; do
  k=${pair%:*} p=${pair#*:}
  in_ $C "cat /root/gltest/$k.pub" | put $L /root/gltest/$k.pub
  in_ $L "cd /root/gltest && ssh-keygen -q -s user_ca -I $k -n $p -V -5m:+1d $k.pub"
  in_ $L "cat /root/gltest/$k-cert.pub" | put $C /root/gltest/$k-cert.pub
done
keys
{ printf '%s ' "$SERVER_IP"; in_ $S 'cat /etc/ssh/ssh_host_ed25519_key.pub'; } | put $C /root/gltest/known_hosts
pct exec $S -- mkdir -m 700 /root/gltest
pct push $S "$here/gatelord" /root/gltest/gatelord --perms 755
in_ $L 'cat /etc/gatelord/list_key.pub' | put $S /root/gltest/list_key.pub
in_ $L 'cat /root/gltest/ca.crt' | put $S /root/gltest/ca.crt
in_ $L 'cat /root/gltest/user_ca.pub' | put $S /root/gltest/user_ca.pub
in_ $L 'cat /root/gltest/user_ca.pub' | put $S /etc/ssh/test_user_ca.pub
in_ $L 'cat /root/gltest/other_ca.pub' | put $S /etc/ssh/test_other_ca.pub
run $L "sha256sum $PUBLISHER; sshd -V 2>&1"
run $S "sha256sum /root/gltest/gatelord; curl --version | head -1"
publish "$ALL"; [ $rc = 0 ]; result $? "first publish"
[ $rc = 0 ] || die "first publish failed"
run $S "curl -sS --cacert /root/gltest/ca.crt https://$LIST_IP/list | head -3"

title "baseline without gatelord: the server's own sshd setup"
# Test only: OpenSSH 10 blocks a source after repeated failures, which would fake a "refused" result.
echo 'PerSourcePenalties no' | put $S /etc/ssh/sshd_config.d/10-test-gatelord.conf
echo 'TrustedUserCAKeys /etc/ssh/test_user_ca.pub' | put $S /etc/ssh/sshd_config.d/50-test-base.conf
run $S 'sshd -t && systemctl restart ssh; systemctl is-active ssh ssh.socket'; sleep 1
try in      "baseline: principal = account name gets in by default" deploy deploycert
try refused "baseline: principal alice cannot log in as deploy" deploy alice
echo 'bob' | put $S /etc/ssh/principals/deploy
printf 'TrustedUserCAKeys /etc/ssh/test_user_ca.pub\nAuthorizedPrincipalsFile /etc/ssh/principals/%%u\n' | put $S /etc/ssh/sshd_config.d/50-test-base.conf
run $S 'chmod 755 /etc/ssh/principals; chmod 644 /etc/ssh/principals/deploy; sshd -t && systemctl restart ssh'; sleep 1
try in      "baseline: bob gets in through the server's own AuthorizedPrincipalsFile" deploy bob
BASE=$(snapshot)

title "install: dry run"
run $S "$INSTALL --dry-run"; [ $rc = 0 ] && has "would write"; result $? "dry run succeeds"
unchanged "dry run changes nothing" "$BASE"

title "install refuses: the list gives root no access"
publish "$ALL" ""
run $S "$INSTALL"; [ $rc != 0 ] && has "access to root"; result $? "refused: no root access in the list"
unchanged "refused install (no root) changes nothing" "$BASE"
publish "$ALL"

title "install refuses: a Match block that decides who gets in"
printf 'Match User deploy\n    PasswordAuthentication yes\n' | put $S /etc/ssh/sshd_config.d/90-test-match.conf
before=$(snapshot)
run $S "$INSTALL"; [ $rc != 0 ] && has "Match blocks"; result $? "refused: Match block"
unchanged "refused install (Match) changes nothing" "$before"
in_ $S 'rm /etc/ssh/sshd_config.d/90-test-match.conf'

title "install refuses: sshd trusts another user CA"
echo 'TrustedUserCAKeys /etc/ssh/test_other_ca.pub' | put $S /etc/ssh/sshd_config.d/45-test-otherca.conf
before=$(snapshot)
run $S "$INSTALL"; [ $rc != 0 ] && has "replace-user-ca"; result $? "refused: other user CA"
unchanged "refused install (other CA) changes nothing" "$before"
in_ $S 'rm /etc/ssh/sshd_config.d/45-test-otherca.conf'

title "install"
run $S "$INSTALL"; [ $rc = 0 ]; result $? "install succeeds"
[ $rc = 0 ] || die "install failed"
run $S 'sshd -T | grep -iE "^(authorizedprincipals|authorizedkeys|trustedusercakeys|passwordauthentication|kbdinteractive)"
  systemctl is-active ssh gatelord-fetch.timer; systemctl is-enabled gatelord-fetch.timer
  ls -ld /etc/gatelord /var/lib/gatelord /var/lib/gatelord/copy; ls -l /var/lib/gatelord/copy /var/lib/gatelord/copy/current/'
has "authorizedprincipalsfile none"; result $? "AuthorizedPrincipalsFile is none"

title "1. allowed users get in"
try in      "certificate with a listed principal" deploy alice
try in      "plain key from the list" deploy plain
try in      "root through the list" root admin
try in      "emergency key in authorized_keys" root emergency
try refused "account not in the list" other alice
run $S 'journalctl -u ssh --no-pager -o cat | grep -E "Accepted" | tail -n 4'
try refused "certificate with principal = account name, listed only for another server" deploy deploycert
try refused "removed entity in the server's old AuthorizedPrincipalsFile is refused" deploy bob

title "the lookup user cannot write the copy"
run $S "runuser -u gatelord-lookup -- $GL principals deploy"; [ $rc = 0 ] && has alice; result $? "lookup user can read"
for cmd in "echo x >> $COPY/list" "touch $COPY/new" "touch /var/lib/gatelord/copy/new" "rm $COPY/list" "touch /etc/gatelord/new" "echo x >> /etc/gatelord/allowed_signers"; do
  run $S "runuser -u gatelord-lookup -- sh -c '$cmd'"; [ $rc != 0 ] && has "denied"; result $? "lookup user cannot: $cmd"
done

title "unit sandbox inside the unprivileged container (fetch)"
timer stop
put $S /usr/local/lib/gatelord-test/probe.sh <<'P'
id -un
grep -E '^(NoNewPrivs|CapEff)' /proc/self/status
w() { if touch "$1/probe.$$" 2>/tmp/err; then echo "write $1: yes"; rm -f "$1/probe.$$"; else echo "write $1: no ($(sed 's/.*: //' /tmp/err))"; fi; }
w /var/lib/gatelord-probe
w /var/lib/gatelord/copy
w /tmp
echo "entries in /home: $(ls -A /home 2>&1)"
echo "memory.max: $(cat /sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max 2>&1)"
echo "files in /tmp: $(ls -A /tmp | tr '\n' ' ')"
P
in_ $S 'chmod 755 /usr/local/lib/gatelord-test /usr/local/lib/gatelord-test/probe.sh; mkdir -p /var/lib/gatelord-probe; chmod 1777 /var/lib/gatelord-probe; touch /tmp/host-marker'
run $S 'runuser -u gatelord-fetch -- sh /usr/local/lib/gatelord-test/probe.sh'
has "write /var/lib/gatelord-probe: yes"; result $? "control: outside the unit the same user can write the probe directory"
printf '[Service]\nExecStartPre=/bin/sh /usr/local/lib/gatelord-test/probe.sh\n' | put $S /run/systemd/system/gatelord-fetch.service.d/probe.conf
in_ $S 'rm -f /tmp/err; systemctl daemon-reload'
fetch
out=$(in_ $S "journalctl -u gatelord-fetch.service --no-pager -o cat --since @$since"); printf '%s\n' "$out" | ind
has "write /var/lib/gatelord-probe: no (Read-only file system)"; result $? "ProtectSystem=strict is in force"
has "write /var/lib/gatelord/copy: yes"; result $? "ReadWritePaths: the copy is writable"
has "NoNewPrivs:.*1"; result $? "NoNewPrivileges is in force"
! has "files in /tmp:.*host-marker"; result $? "PrivateTmp is in force"
! has "entries in /home:.*deploy"; result $? "ProtectHome is in force"
has "memory.max: 67108864"; result $? "MemoryMax=64M is in force"
in_ $S 'rm -rf /run/systemd/system/gatelord-fetch.service.d /tmp/host-marker /var/lib/gatelord-probe; systemctl daemon-reload'

title "2. removed from the list is refused"
publish "" ; fetch
try refused "certificate removed from the list (still valid)" deploy alice
try refused "plain key removed from the list" deploy plain

title "3. list server off: last copy is used"
publish "$ALL"; fetch
in_ $L 'systemctl stop gatelord-test-https'
fetch; has "unreachable"; result $? "fetch reports the server unreachable and exits without error"
try in      "server off, certificate" deploy alice
try in      "server off, plain key" deploy plain
https_start

title "4a. bad download is rejected, last copy stays"
good=$(serial)
in_ $L "printf '[$NAME.other]\nallow = [\"alice\"]\n' >> $PUB/current/list"
fetch; has "rejected"; result $? "list changed after signing is rejected"
try refused "unsigned change grants nothing" other alice
try in      "last good copy still in use" deploy alice
in_ $L "{ cat /etc/gatelord/list.toml; echo 'broken ['; } > /root/gltest/broken.toml"
in_ $L "cp /etc/gatelord/list.toml /root/gltest/list.keep; cp /root/gltest/broken.toml /etc/gatelord/list.toml"
hand $((good + 100)) 0
fetch; has "rejected"; result $? "correctly signed but malformed list is rejected"
[ "$(serial)" = "$good" ]; result $? "copy keeps number $good"
try in      "malformed list: last good copy still in use" deploy alice

title "broken editable list: publish fails, old output stays"
# The output still holds the hand-made broken list; publish a good one first.
in_ $L "rm $PUB/current; rm -rf $PUB/v.*"
publish "$ALL"
before=$(in_ $L "sha256sum $PUB/current/list $PUB/current/list.sig; readlink $PUB/current")
in_ $L "echo 'broken [' >> /etc/gatelord/list.toml"
run $L "$PUBLISHER publish"; [ $rc != 0 ]; result $? "publish of a broken list fails"
[ "$before" = "$(in_ $L "sha256sum $PUB/current/list $PUB/current/list.sig; readlink $PUB/current")" ]; result $? "old output stays byte for byte"

title "older signed list is refused"
publish "$ALL"; fetch
in_ $L "mkdir -p /root/gltest/old && cp $PUB/current/list $PUB/current/list.sig /root/gltest/old/"
old=$(published_serial); sleep 2
publish '"pat"'; fetch; new=$(serial)
try refused "alice removed by the newer list" deploy alice
in_ $L "v=$PUB/v.replay && mkdir \$v && cp /root/gltest/old/list /root/gltest/old/list.sig \$v/ && ln -sfn v.replay $PUB/current"
echo "(replay: list number $old offered again, copy has $new)"
fetch; has "older than the copy"; result $? "older signed list is rejected"
[ "$(serial)" = "$new" ]; result $? "copy keeps number $new"
try refused "replayed list does not bring alice back" deploy alice

title "hourly resign publishes the last published content, not the edited file"
publish '"pat"'
body=$(in_ $L "sed '1,2d' $PUB/current/list"); s1=$(published_serial)
list "$ALL" '"admin"'       # edited, not published
sleep 2
run $L "systemctl start gatelord-resign.service; systemctl show -p Result gatelord-resign.service; journalctl -u gatelord-resign.service --no-pager -o cat | tail -n 3"
[ "$body" = "$(in_ $L "sed '1,2d' $PUB/current/list")" ]; result $? "resigned content equals the published content"
[ "$(published_serial)" -gt "$s1" ]; result $? "resigned list has a higher number"
fetch
try refused "unpublished edit is not live on the server" deploy alice
run $L 'systemctl enable -q --now gatelord-resign.timer; systemctl list-timers gatelord-resign.timer --no-legend; systemctl is-enabled gatelord-resign.timer'
s2=$(published_serial)
printf '[Timer]\nOnCalendar=\nOnCalendar=*:*:0/5\nAccuracySec=1s\n' | put $L /run/systemd/system/gatelord-resign.timer.d/fast.conf
in_ $L 'systemctl daemon-reload; systemctl restart gatelord-resign.timer'; sleep 12
[ "$(published_serial)" -gt "$s2" ]; result $? "the timer starts the resign unit (tested with a 5 s schedule)"
in_ $L 'rm -r /run/systemd/system/gatelord-resign.timer.d; systemctl daemon-reload; systemctl restart gatelord-resign.timer'

title "unit sandbox inside the unprivileged container (resign)"
put $L /usr/local/lib/gatelord-test/probe.sh <<'P'
grep -E '^(NoNewPrivs|CapEff)' /proc/self/status
if touch /etc/probe 2>/dev/null; then echo "write /etc: yes"; rm /etc/probe; else echo "write /etc: no"; fi
echo "interfaces: $(cut -s -d: -f1 /proc/net/dev | tr -d ' ' | tr '\n' ' ')"
P
printf '[Service]\nExecStartPre=/bin/sh /usr/local/lib/gatelord-test/probe.sh\n' | put $L /run/systemd/system/gatelord-resign.service.d/probe.conf
since=$(date +%s); sleep 1
run $L "systemctl daemon-reload; systemctl start gatelord-resign.service; journalctl -u gatelord-resign.service --no-pager -o cat --since @$since"
has "write /etc: no";          result $? "resign: ProtectSystem=strict is in force"
has "CapEff:.*0000000000000000"; result $? "resign: no capabilities"
has "interfaces: lo *$";        result $? "resign: PrivateNetwork is in force"
has "published list number";   result $? "resign works inside the sandbox"
in_ $L 'rm -r /run/systemd/system/gatelord-resign.service.d; systemctl daemon-reload'

title "4b. bad or unreadable local copy refuses; emergency key works"
publish "$ALL"; fetch
in_ $S "cp -a $COPY/list /root/list.good; printf '[$NAME.other]\nallow = [\"alice\"]\n' >> $COPY/list"
echo "(local copy changed by hand)"
try refused "tampered copy: certificate" deploy alice
try refused "tampered copy: plain key" deploy plain
try refused "tampered copy: the added line grants nothing" other alice
try refused "tampered copy: no fall back to the name match" deploy deploycert
try refused "tampered copy: no fall back to the old principals file" deploy bob
try in      "tampered copy: emergency key" root emergency
in_ $S "cp /root/list.good $COPY/list; chmod 000 $COPY/list; ls -l $COPY/list" | ind
try refused "unreadable copy: certificate" deploy alice
try refused "unreadable copy: plain key" deploy plain
try in      "unreadable copy: emergency key" root emergency
in_ $S "rm $COPY/list"; echo "(local copy deleted)"
try refused "missing copy: certificate" deploy alice
try in      "missing copy: emergency key" root emergency
run $S 'journalctl -u ssh --no-pager -o cat | grep -iE "AuthorizedPrincipalsCommand|AuthorizedKeysCommand|gatelord" | tail -n 4'
fetch
try in      "the next fetch repairs the copy" deploy alice

title "list older than 7 days"
good=$(serial)
hand $((good + 1)) $((8 * 86400))
fetch; has "expired"; result $? "download of an 8 day old list is rejected"
[ "$(serial)" = "$good" ]; result $? "copy keeps number $good"
# A copy that expires where it lies: signed almost 7 days ago, then the list server goes away.
hand $((good + 2)) $((7 * 86400 - 40))
fetch; [ "$(serial)" = $((good + 2)) ]; result $? "list just under 7 days old is accepted"
in_ $L 'systemctl stop gatelord-test-https'
try in      "just under 7 days: gets in" deploy alice
echo "(waiting 45 s for the copy to pass 7 days)"; sleep 45
fetch
try refused "copy older than 7 days: certificate" deploy alice
try refused "copy older than 7 days: plain key" deploy plain
try refused "copy older than 7 days: root through the list" root admin
try in      "copy older than 7 days: emergency key" root emergency
run $S "runuser -u gatelord-lookup -- $GL principals deploy"; has "expired"; result $? "lookup says why"
https_start
publish "$ALL"; fetch
try in      "a fresh publish brings access back" deploy alice

title "5. timer alone: a removal takes effect in under 60 s"
timer start
for offset in 0 11 22; do
  publish "$ALL"; sleep 35; sleep $offset
  try in "before removal (offset $offset)" deploy alice
  publish '"pat"'; start=$(date +%s%N)
  while [ $(( ($(date +%s%N) - start) / 1000000000 )) -lt 75 ]; do
    ssh_ deploy alice | grep -q "Permission denied" && break; sleep 1
  done
  ms=$(( ($(date +%s%N) - start) / 1000000 )); echo "  milliseconds from publish until the login was refused: $ms"
  try refused "removed by the timer (offset $offset)" deploy alice
  [ $ms -lt 60000 ]; result $? "removal within 60 s (offset $offset): $ms ms"
done
publish "$ALL"; sleep 35

title "6. sshd and timer restarted"
run $S 'systemctl restart ssh gatelord-fetch.timer; sleep 2; systemctl is-active ssh gatelord-fetch.timer'
try in      "after sshd restart, certificate" deploy alice
try in      "after sshd restart, plain key" deploy plain

title "uninstall refuses when root has no other way in"
INSTALLED=$(in_ $S 'sha256sum /etc/ssh/sshd_config.d/* /usr/local/lib/gatelord/gatelord /etc/gatelord/*; getent passwd | grep gatelord')
same_install() { [ "$INSTALLED" = "$(in_ $S 'sha256sum /etc/ssh/sshd_config.d/* /usr/local/lib/gatelord/gatelord /etc/gatelord/*; getent passwd | grep gatelord')" ]; }
in_ $S 'mv /root/.ssh/authorized_keys /root/.ssh/keep'
run $S "$GL uninstall"; [ $rc != 0 ] && has "may lock"; result $? "refused: no authorized_keys"
same_install; result $? "refused uninstall leaves the install as it was"
in_ $S 'sed "s/^/from=\"192.0.2.1\" /" /root/.ssh/keep > /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys'
run $S "$GL uninstall"; [ $rc != 0 ] && has "may lock"; result $? "refused: only a restricted key in authorized_keys"
same_install; result $? "refused uninstall leaves the install as it was (restricted key)"
in_ $S 'mv /root/.ssh/keep /root/.ssh/authorized_keys'
try in      "still installed: list login works" deploy alice

title "uninstall restores the old sshd state"
run $S "$GL uninstall --dry-run"; [ $rc = 0 ]; result $? "uninstall dry run"
same_install; result $? "uninstall dry run changes nothing"
run $S "$GL uninstall"; [ $rc = 0 ]; result $? "uninstall succeeds"
unchanged "sshd settings, files, users and timers equal the state before install" "$BASE"
run $S 'ls -d /etc/gatelord /usr/local/lib/gatelord /var/lib/gatelord 2>&1'
try in      "after uninstall: the server's own principals file applies again" deploy bob
try refused "after uninstall: list-only certificate" deploy alice
try in      "after uninstall: emergency key" root emergency

title "install again (state for the container restart)"
run $S "$INSTALL"; [ $rc = 0 ]; result $? "second install succeeds"
try in      "after reinstall: certificate" deploy alice
try refused "after reinstall: old principals file does not count" deploy bob
}

case $1 in main) main ;; after-restart) after_restart ;; esac
echo; echo "passed: $pass  failed: $fail"
[ $fail = 0 ]
