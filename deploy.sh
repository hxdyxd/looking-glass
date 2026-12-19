#!/bin/sh
set -eu

HOST=${LG_HOST:?set LG_HOST to the looking glass host}
PORT=${LG_SSH_PORT:-22}
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8 -p $PORT root@$HOST"
SCP="scp -o BatchMode=yes -P $PORT"

$SSH 'mkdir -p /tmp/lg-deploy /usr/lib/looking-glass/www /etc/looking-glass'
$SCP lg.py looking-glass.init root@$HOST:/tmp/lg-deploy/
$SCP www/index.html www/app.css www/app.js www/i18n.js www/admin.html www/admin.css www/admin.js root@$HOST:/tmp/lg-deploy/

$SSH 'sh -s' <<'EOF'
set -eu
cp /tmp/lg-deploy/lg.py /usr/lib/looking-glass/lg.py
cp /tmp/lg-deploy/index.html /tmp/lg-deploy/app.css /tmp/lg-deploy/app.js /tmp/lg-deploy/i18n.js \
   /tmp/lg-deploy/admin.html /tmp/lg-deploy/admin.css /tmp/lg-deploy/admin.js \
   /usr/lib/looking-glass/www/
cp /tmp/lg-deploy/looking-glass.init /etc/init.d/looking-glass
chmod 755 /usr/lib/looking-glass/lg.py /etc/init.d/looking-glass
chmod 644 /usr/lib/looking-glass/www/*
chmod 700 /etc/looking-glass

/etc/init.d/looking-glass enable
/etc/init.d/looking-glass restart
rm -rf /tmp/lg-deploy
sleep 2
echo ===LISTEN===
netstat -lntp 2>/dev/null | grep -E ':80|:443|:8080' || true
echo ===HEALTH===
wget -q -O - http://127.0.0.1/healthz
echo ===ADMIN===
ls -l /etc/looking-glass
EOF
