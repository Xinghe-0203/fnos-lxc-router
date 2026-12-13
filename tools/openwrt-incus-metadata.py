#!/usr/bin/env python3
"""Reproduce only the local Incus metadata for the signed OpenWrt lab rootfs.

This is not signature verification or an official Incus image. See
docs/openwrt-incus-metadata.zh-CN.md for the independent OpenPGP check.
"""

import argparse
import hashlib
import io
import json
import lzma
import os
import secrets
import stat
import tarfile

ROOTFS_SIZE = 4828527
ROOTFS_SHA = "55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4"
METADATA_SHA = "b9743ed83da6d51e2b525a893af9395d215cf05646f1b6ff29c6655852520e5d"
FINGERPRINT = "34c923402d05e06935affcfde85839a8e098eedb1bbd9bac7d59a0dca9727006"
METADATA = b"""architecture: x86_64
creation_date: 1792293523
properties:
  description: OpenWrt 25.12.6 - offline loopback-only fixture
  os: OpenWrt
  release: "25.12.6"
templates:
  /etc/config/network:
    when: [create]
    create_only: true
    template: loopback.tpl
"""
LOOPBACK = b"""config interface 'loopback'
    option device 'lo'
    option proto 'static'
    option ipaddr '127.0.0.1'
    option netmask '255.0.0.0'
"""


def render():
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in (("metadata.yaml", METADATA), ("templates/loopback.tpl", LOOPBACK)):
            info = tarfile.TarInfo(name)
            info.mode, info.size, info.mtime = 0o644, len(data), 1792293523
            archive.addfile(info, io.BytesIO(data))
    packed = lzma.compress(raw.getvalue(), preset=6)
    if hashlib.sha256(packed).hexdigest() != METADATA_SHA:
        raise ValueError("本地 tar/xz 输出与实测元数据不一致")
    return packed


def verify(rootfs, packed):
    # Bound the read, never unpack the input. One file descriptor, two digests.
    fd = os.open(rootfs, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != ROOTFS_SIZE:
            raise ValueError("不是指定大小的普通 rootfs 文件")
        data = source.read(ROOTFS_SIZE + 1)
    if len(data) != ROOTFS_SIZE or hashlib.sha256(data).hexdigest() != ROOTFS_SHA:
        raise ValueError("OpenWrt 25.12.6 x86-64 rootfs 摘要不符")
    combined = hashlib.sha256(packed)
    combined.update(data)
    if combined.hexdigest() != FINGERPRINT:
        raise ValueError("与已测试的 Incus 组合指纹不符")


def publish(directory, packed):
    # Link the complete file into place only if the final name is still unused.
    d = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(d)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("请指定本人所有、权限为 0700 的输出目录")
        temp = ".metadata-" + secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=d)
        try:
            with os.fdopen(fd, "wb") as dest:
                os.fchmod(fd, 0o600)
                dest.write(packed)
                dest.flush()
                os.fsync(fd)
            os.link(temp, "incus.tar.xz", src_dir_fd=d, dst_dir_fd=d, follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=d)
        os.fsync(d)
    finally:
        os.close(d)


def main():
    parser = argparse.ArgumentParser(description="仅生成本地回环元数据，不验签、不导入、不启动。")
    parser.add_argument("rootfs", help="已验签的 OpenWrt 25.12.6 x86-64 rootfs.tar.gz")
    parser.add_argument("directory", help="私有输出目录，拒绝覆盖已有 incus.tar.xz")
    args = parser.parse_args()
    try:
        packed = render()
        verify(args.rootfs, packed)
        publish(args.directory, packed)
    except ValueError as exc:
        parser.exit(1, f"{exc}\n")
    except (OSError, lzma.LZMAError):
        parser.exit(1, "请检查本地文件、压缩支持和输出目录，目标必须不存在。\n")
    print(json.dumps({"rootfs_sha256": ROOTFS_SHA, "metadata_sha256": METADATA_SHA,
                      "incus_fingerprint": FINGERPRINT}, sort_keys=True))


if __name__ == "__main__":
    main()
