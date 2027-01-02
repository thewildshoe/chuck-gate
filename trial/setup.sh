#!/bin/bash
# Setup script for the gate's server.
#
# DRAFT. NEVER RUN. It is written from the design (section 8) so that the
# trial on a real server (trial 9) starts from something concrete. Every line
# marked CHECK is a guess to be settled at that trial, with the current
# documents of Google Cloud, Ubuntu and Tailscale open.
#
# It is started by the "setup lines" pasted into the server's start-up script
# box. They are pasted whole and never edited: the two secret values go into
# two boxes of their own ("Metadata" in the creation form), named ts-key and
# setup-code, with no quotes. The lines read the boxes and the name the server
# was given at Google, download this file and check its SHA-256 before running
# it:
#
#   #!/bin/bash
#   [ -e /var/lib/chuck-gate-setup-done ] && exit 0
#   md() { curl -fsS -H 'Metadata-Flavor: Google' "http://metadata.google.internal/computeMetadata/v1/instance/attributes/$1"; }
#   export TS_KEY="$(md ts-key)" SETUP_CODE="$(md setup-code)"
#   export GATE_NAME="$(curl -fsS -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/name)"
#   curl -fsS SETUP_URL -o /root/setup.sh && echo "SETUP_SHA256  /root/setup.sh" | sha256sum -c - && bash /root/setup.sh
#
# CHECK: the address form for reading a box is Google's usual one, not tried.
# The setup code is best made of letters and digits only (20 or more).
#
# The start-up script runs at every start of the server, so this script does
# its work once, leaves a marker, and after that does nothing.
#
# The order matters. Logins are closed BEFORE the gate exists as a running
# program, the marker is written after that, and the gate is started last:
# its service refuses to start without the marker. If any step fails, the
# script stops with no gate running, and every step can be run again at the
# next start.
set -euo pipefail
umask 022     # files made here are readable by the gate's user, writable by root only

MARKER=/var/lib/chuck-gate-setup-done
[ -e "$MARKER" ] && exit 0

# --- filled in when a release is made (decision 3 settles the address) -------
RELEASE_URL="https://raw.githubusercontent.com/thewildshoe/chuck-gate/main/releases"            # where release archives are fetched
RELEASE_FINGERPRINT="9889940ea0a45299b5f9b9cf9c2fc2ea6281f5f26f8d07042ec969ba54b6c809" # names the release folder
RELEASE_SHA256="2297eb635c2456de5d3904c08d5aae8385ec8a50a86485a160f30c9402b197cb"      # checked before anything is unpacked
TRIAL=1   # 1: made-up provider and made-up key (step 5). 0: real settings (step 9).
# -----------------------------------------------------------------------------

: "${TS_KEY:?the single-use network key is missing}"
: "${SETUP_CODE:?the setup code is missing}"
[ "${#SETUP_CODE}" -ge 20 ] || { echo "the setup code needs 20 characters or more"; exit 1; }
# The server's name is not written into this file: it is the name the server
# was given when it was created (a neutral word; the page's address forever),
# so it is typed once, in one place, and this file can be the same for all.
: "${GATE_NAME:?the name of the server is missing}"
case "$GATE_NAME" in
  *[!a-z0-9-]*|-*|*-) echo "the server's name must be small letters, digits and hyphens"; exit 1 ;;
esac
[ "${#GATE_NAME}" -le 63 ] || { echo "the server's name is too long"; exit 1; }

# On a fresh server the system's own updater often holds the package lock in
# the first minutes: wait for it instead of stopping.
export DEBIAN_FRONTEND=noninteractive
APT="apt-get -o DPkg::Lock::Timeout=600"
cloud-init status --wait >/dev/null 2>&1 || true
for _ in $(seq 1 30); do apt-get update && break; sleep 10; done
$APT install -y python3 python3-cryptography unattended-upgrades curl ca-certificates openssl

# 1. The private network. If joining fails, stop: nothing more is installed.
#    The network key works once. On a second run the server has joined
#    already, but its network program may still be starting: wait for it
#    instead of trying the used key again.
joined() { tailscale status >/dev/null 2>&1; }
if command -v tailscale >/dev/null 2>&1; then
  for _ in $(seq 1 30); do joined && break; sleep 2; done
fi
if ! joined; then                                           # not joined yet
  # The network program from its maker's package source, with the source's
  # signing key, not from a script fetched and run. CHECK: "noble" is Ubuntu 24.04.
  install -d -m 0755 /usr/share/keyrings
  curl -fsSL https://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg \
    -o /usr/share/keyrings/tailscale-archive-keyring.gpg
  curl -fsSL https://pkgs.tailscale.com/stable/ubuntu/noble.tailscale-keyring.list \
    -o /etc/apt/sources.list.d/tailscale.list
  apt-get update
  $APT install -y tailscale
  tailscale up --auth-key="$TS_KEY" --hostname="$GATE_NAME" --ssh=false
  # Ubuntu's automatic updates do not cover this package: let it update itself.
  tailscale set --auto-update || true                       # CHECK at the trial
fi
TS_KEY=""
PAGE_NAME="$(tailscale status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')"
[ -n "$PAGE_NAME" ] || { echo "the private network gave this server no name yet"; exit 1; }
# If an older machine with this name is still listed, the network hands out
# another name (name-1). Passkeys are tied to the name: stop here.
[ "${PAGE_NAME%%.*}" = "${GATE_NAME,,}" ] || \
  { echo "the network gave this server another name: $PAGE_NAME"; exit 1; }
# The network key must carry a tag (tag:gate): a tagged device's sign-in to the
# network does not expire. Without a tag it expires after 180 days by default,
# and the server drops off the network with nobody able to log in and renew it.

# 2. The release: fetched, checked against the hash written above, unpacked.
REL="/opt/chuck-gate/releases/$RELEASE_FINGERPRINT"
install -d -m 0755 /opt/chuck-gate/releases
if [ ! -d "$REL" ]; then
  curl -fsS "$RELEASE_URL/$RELEASE_FINGERPRINT.tar.gz" -o /root/release.tar.gz
  echo "$RELEASE_SHA256  /root/release.tar.gz" | sha256sum -c -
  rm -rf "$REL.new"
  install -d -m 0755 "$REL.new"
  tar -xzf /root/release.tar.gz -C "$REL.new" --no-same-owner
  mv "$REL.new" "$REL"
fi
# A release holds source files only. A compiled Python file would be run in
# place of the source beside it, and is not what the owner read: refuse it
# here, BEFORE any Python is started in the release folder.
if [ -n "$(find "$REL" \( -name __pycache__ -o -name '*.pyc' \) -print -quit)" ]; then
  echo "the release holds compiled Python files"; exit 1
fi
# the release's own code computes its fingerprint; it must be the one named
GOT="$(cd "$REL" && python3 -s -B -c \
  'from chuck_gate import release; print(release.fingerprint("."))')"
[ "$GOT" = "$RELEASE_FINGERPRINT" ] || { echo "the release does not have its fingerprint"; exit 1; }
ln -sfn "$RELEASE_FINGERPRINT" /opt/chuck-gate/releases/current

# 3. What root runs, put OUTSIDE the releases, once. The installer and the
#    service definitions are copied here and never replaced by an update, so
#    no release, and no request the gate writes, can change what root runs.
install -d -m 0755 /opt/chuck-gate/installer/chuck_gate
for f in __init__.py installer.py release.py; do
  install -m 0644 "$REL/chuck_gate/$f" "/opt/chuck-gate/installer/chuck_gate/$f"
done
UNITS="chuck-gate.service chuck-gate-install.service chuck-gate-install.path chuck-gate-host.service"
[ "$TRIAL" = 1 ] && UNITS="$UNITS chuck-gate-made-up-provider.service"
for unit in $UNITS; do
  install -m 0644 "$REL/server/$unit" "/etc/systemd/system/$unit"
done
chown -R root:root /opt/chuck-gate
chmod -R u=rwX,go=rX /opt/chuck-gate     # readable by the gate's user, writable by root only

# 4. The gate's own user and folder, its settings, and the setup code.
id chuck-gate >/dev/null 2>&1 || \
  useradd --system --home-dir /var/lib/chuck-gate --shell /usr/sbin/nologin chuck-gate
install -d -m 0700 -o chuck-gate -g chuck-gate /var/lib/chuck-gate
install -d -m 0755 /etc/chuck-gate
if [ "$TRIAL" = 1 ]; then SETTINGS=gate.trial.json; else SETTINGS=gate.example.json; fi
# the page's name and the address releases are fetched from go into the settings
# (The two words to replace are written with [E] and [S] here on purpose: a
# "replace all" that fills in the four values at the top must not change them.)
sed -e "s/GATE-NAM[E]\.TAILNET-NAM[E]\.ts\.net/$PAGE_NAME/g" \
    -e "s#https://RELEASE-ADDRES[S]#$RELEASE_URL#g" \
    "$REL/server/$SETTINGS" > /etc/chuck-gate/gate.json
chmod 0644 /etc/chuck-gate/gate.json
# No word that was meant to be filled in may be left in the settings: with one
# left, the gate does not start, or can never fetch an update.
if grep -qE 'RELEASE-ADDRES[S]|TAILNET-NAM[E]' /etc/chuck-gate/gate.json; then
  echo "the gate's settings still hold a word that was meant to be filled in"; exit 1
fi
install -m 0644 "$REL/server/install.json" /etc/chuck-gate/install.json
if [ "$TRIAL" = 1 ]; then
  # The made-up provider and its certificate, made here and trusted by this
  # gate only. Its key protects nothing: the provider is made up.
  install -d -m 0755 /etc/chuck-gate/made-up-provider
  [ -e /etc/chuck-gate/made-up-provider/cert.pem ] || \
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
      -subj "/CN=api.fake-provider.example" \
      -addext "subjectAltName=DNS:api.fake-provider.example" \
      -keyout /etc/chuck-gate/made-up-provider/key.pem \
      -out /etc/chuck-gate/made-up-provider/cert.pem
  chmod 0644 /etc/chuck-gate/made-up-provider/key.pem /etc/chuck-gate/made-up-provider/cert.pem
  install -m 0644 "$REL/server/made-up-provider.json" /etc/chuck-gate/made-up-provider.json
fi
# Written by the gate's own user, readable by that user only. Root does not
# write inside the gate's folder: on a later run, something put there under
# this name (a link, say) would be followed with root's rights.
printf '%s\n' "$SETUP_CODE" | \
  runuser -u chuck-gate -- sh -c 'umask 077; cat > /var/lib/chuck-gate/setup-code'
SETUP_CODE=""

# 5. The two doors on the private network. The page and the laptop's door get
#    separate addresses; the network's own rules decide which device reaches
#    which (set on the phone, in the network's admin page). Nothing listens
#    behind them yet.
tailscale serve --bg --https=443 http://127.0.0.1:8443     # the page
tailscale serve --bg --https=8444 http://127.0.0.1:8444    # the laptop's door
# If "HTTPS" is not switched on in the private network's settings, the lines
# above can end without an error and the page is never reachable. Ask the
# network program what it really serves, and stop if a door is missing.
# CHECK: the field name "TCP" is read from the program's source, not tried.
tailscale serve status --json | python3 -c 'import json,sys; t=json.load(sys.stdin).get("TCP") or {}; sys.exit(0 if "443" in t and "8444" in t else 1)' || \
  { echo "the private network did not accept the two doors: is HTTPS switched on?"; exit 1; }

# 6. No door from the internet, no login, automatic security updates.
#    BEFORE the gate is started.
# "mask", not only "disable": a masked service cannot be started again by
# another program (Google's guest agent restarts the login service).
systemctl mask --now ssh.service ssh.socket || true        # CHECK unit names on the image
passwd --lock root || true
systemctl mask --now serial-getty@ttyS0.service || true    # CHECK: Google's serial console
systemctl enable --now unattended-upgrades
# Security updates of the system itself take effect only after a restart.
# Nobody logs in here, so the server restarts itself when an update needs it,
# at 09:00 server time (UTC). A restart takes about a minute.
printf 'Unattended-Upgrade::Automatic-Reboot "true";\nUnattended-Upgrade::Automatic-Reboot-Time "09:00";\n' \
  > /etc/apt/apt.conf.d/52chuck-gate-reboot
# The gate's service waits for "the clock is set". On Ubuntu that wait ends as
# soon as the clock program has started, unless one more service is on.
# CHECK which clock program the image uses (chrony or systemd's own).
systemctl enable chrony-wait.service 2>/dev/null || \
  systemctl enable systemd-time-wait-sync.service 2>/dev/null || true
# Google's guest agent adds login keys from the project's settings. Its
# supported switch for that; start-up scripts have their own switch and stay.
# CHECK: takes effect at the next start; whether the file already has the section.
grep -qs '^accounts_daemon *= *false' /etc/default/instance_configs.cfg || \
  printf '[Daemons]\naccounts_daemon = false\n' >> /etc/default/instance_configs.cfg
# The firewall of the Google project must allow nothing in from the internet,
# and a new project comes with rules that do (ports 22 and 3389). That is set
# in Google Cloud when the server is created, not from inside.
# CHECK: the text pasted into the start-up script box (with the network key
# and the setup code) stays readable from inside the server, at Google's
# "metadata" address. Both are used up by then; the gate's service is also
# kept away from that address. Create the server WITHOUT a service account.

# 7. The marker, and only then the gate. The services refuse to start
#    without the marker, so a script that stopped above never leaves a gate
#    running on a server whose logins are still open.
#    The installer's own service is not started here: the watcher starts it
#    when the gate leaves a request, and the system starts it once at every
#    start of the server (it then finishes an update that was cut off). The
#    small service that notes which server this is runs before the gate. If
#    starting fails, the marker is taken away again, so the next start of
#    the server runs this script once more.
START="chuck-gate.service chuck-gate-install.path chuck-gate-host.service"
[ "$TRIAL" = 1 ] && START="$START chuck-gate-made-up-provider.service"
systemctl daemon-reload
touch "$MARKER"
systemctl enable chuck-gate-install.service
systemctl enable --now $START || { rm -f "$MARKER"; echo "the gate did not start"; exit 1; }

# 8. "Started" only means the program was launched. A gate that stops a moment
#    later (a wrong setting, a port in use) would leave a server that looks
#    set up, with a page that never opens and no login to see why. So: wait
#    until the gate runs AND answers on its page. If it does not, show its
#    last lines (the start-up script's output can be read in Google Cloud,
#    under the server's serial console), stop it, and take the marker away, so
#    that the next start of the server runs this script again.
ok=0
for _ in $(seq 1 15); do
  sleep 2
  if systemctl is-active --quiet chuck-gate.service && \
     curl -fsS -o /dev/null -m 5 -H "Host: $PAGE_NAME" http://127.0.0.1:8443/; then ok=1; break; fi
done
if [ "$ok" != 1 ]; then
  echo "the gate started but does not answer; its last lines:"
  journalctl -u chuck-gate.service -n 30 --no-pager -o cat || true
  systemctl disable --now $START chuck-gate-install.service || true
  rm -f "$MARKER"
  exit 1
fi
echo "setup is done: the gate answers on its page"
