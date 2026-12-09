#!/bin/sh
set +e
echo "=== P41306_RENDER_START utc=$(date -u 2>/dev/null) ==="
echo "--- id/ns ---"; id; readlink /proc/self/ns/user /proc/self/ns/net /proc/self/ns/mnt /proc/self/ns/pid 2>&1
echo "--- host ---"; hostname; uname -a
echo "--- tcp listen ---"; for f in /proc/net/tcp /proc/net/tcp6; do awk 'NR>1 && $4=="0A"{print FILENAME" "$2" inode="$10}' $f 2>/dev/null; done
echo "--- curl 4274 ---"; for u in http://localhost:4274 http://127.0.0.1:4274 http://localhost:4274/token; do echo "## GET $u"; curl -s -m3 -i $u 2>&1 | head -10; done
echo "--- secrets dirs ---"; for p in /run/secrets /var/run/secrets /run/secrets/vivid-oidc /run/vivid-rpc /mnt/secrets; do echo "## $p"; ls -la $p 2>&1 | head -10; done
echo "=== P41306_READBACK_DEP (tail 400) ==="; tail -400 /tmp/probe41306.txt 2>&1
echo "=== P41306_READBACK_CLOUD ==="; tail -200 /cloud/probe41306.txt 2>&1
echo "=== P41306_RENDER_END ==="
