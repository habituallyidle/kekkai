#!/bin/sh
# Build a sandbox image: the root filesystem of a container image, plus the Kekkai guest agent
# as /sbin/kekkai-guest, as one ext4 file.
#
#   tools/build-image.sh <container-image> <kekkai-guest binary> <images dir> <name> [size-MiB]
#
# Needs Docker. The filesystem is assembled inside a container so files keep root ownership.
set -eu
[ $# -ge 4 ] || { echo "usage: $0 <container-image> <kekkai-guest> <images-dir> <name> [size-MiB]" >&2; exit 2; }
source_image=$1 guest=$(realpath "$2") images=$(realpath "$3") name=$4 size=${5:-512}
work=$(mktemp -d)
trap 'docker rm -f "$container" >/dev/null 2>&1; rm -rf "$work"' EXIT
container=$(docker create "$source_image" true)
docker export "$container" -o "$work/rootfs.tar"
mkdir -p "$images/$name"
docker run --rm -v "$work:/work" -v "$guest:/kekkai-guest:ro" -v "$images/$name:/out" alpine:latest sh -euc '
  apk add --quiet --no-cache e2fsprogs >/dev/null
  mkdir /root.fs && tar -C /root.fs -xf /work/rootfs.tar
  install -D -m 0755 /kekkai-guest /root.fs/sbin/kekkai-guest
  mkdir -p /root.fs/proc /root.fs/sys /root.fs/dev /root.fs/tmp /root.fs/run /root.fs/work /root.fs/data
  mke2fs -q -t ext4 -L kekkai -d /root.fs /out/rootfs.ext4.tmp '"$size"'M
  chown '"$(id -u):$(id -g)"' /out/rootfs.ext4.tmp
  mv /out/rootfs.ext4.tmp /out/rootfs.ext4
'
echo "built $images/$name/rootfs.ext4 (${size} MiB) from $source_image"
