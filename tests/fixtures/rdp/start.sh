#!/bin/sh
# sesman starts the Xorg session for `tester` (an xterm); xrdp listens on 3389.
set -eu
printf '#!/bin/sh\nxsetroot -solid "#336699"\nexec xterm -geometry 100x30+0+0\n' > /home/tester/.xsession
chmod +x /home/tester/.xsession
chown tester:tester /home/tester/.xsession
mkdir -p /run/xrdp /var/log/xrdp
xrdp-sesman --nodaemon &
exec xrdp --nodaemon
