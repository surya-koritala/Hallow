#!/bin/sh
# The user that Hallow runs as. It may read the logs that these groups are for.
set -e
if ! getent group hallow >/dev/null; then
  groupadd --system hallow
fi
if ! getent passwd hallow >/dev/null; then
  useradd --system --gid hallow --home-dir /var/lib/hallow --no-create-home \
    --shell /usr/sbin/nologin hallow
fi
for group in adm systemd-journal; do
  if getent group "$group" >/dev/null; then
    usermod -a -G "$group" hallow
  fi
done
