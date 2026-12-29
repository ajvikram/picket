#!/bin/sh
# Picket enforcement: block a probing source with ufw. Reversible.
#
# Wire it in config.toml:
#   [action]
#   command = ["/home/you/picket/scripts/block-ufw.sh"]
#   min_level = "act"
#
# It needs passwordless sudo for ufw. Add with `sudo visudo`:
#   youruser ALL=(root) NOPASSWD: /usr/sbin/ufw
#
# To undo a block: sudo ufw status numbered, then sudo ufw delete <n>.
set -eu
ip="${PICKET_DEVICE:-}"
[ -z "$ip" ] && exit 0
# Only a bare IPv4 address, never a name or anything with shell characters.
case "$ip" in
  *[!0-9.]*) echo "picket block: refusing non-IP '$ip'" >&2; exit 1 ;;
esac
sudo /usr/sbin/ufw insert 1 deny from "$ip" to any
logger -t picket "blocked $ip after a decoy touch"
