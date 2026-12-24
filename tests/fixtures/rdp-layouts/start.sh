#!/bin/sh
# sesman starts the Xorg session for `tester`, a terminal; xrdp listens on 3389.
# The session gets a UTF-8 locale so that the terminal accepts characters
# outside Latin-1; sesman does not pass the container's environment on.
set -eu
printf '#!/bin/sh\nexport LANG=C.UTF-8\nxsetroot -solid "#336699"\nexec xterm -geometry 100x30+0+0\n' > /home/tester/.xsession
chmod +x /home/tester/.xsession
chown tester:tester /home/tester/.xsession
# xrdp gives the session whatever keyboard layout the client advertises. Pin
# it to German (0x00000407), so that a client that asks for nothing and one
# that asks for German both type into the same layout.
sed -i \
    -e 's/^#\?xrdp\.override_keyboard_type=.*/xrdp.override_keyboard_type=0x04/' \
    -e 's/^#\?xrdp\.override_keyboard_subtype=.*/xrdp.override_keyboard_subtype=0x00/' \
    -e 's/^#\?xrdp\.override_keylayout=.*/xrdp.override_keylayout=0x00000407/' \
    /etc/xrdp/xrdp.ini
mkdir -p /run/xrdp /var/log/xrdp
xrdp-sesman --nodaemon &
exec xrdp --nodaemon
