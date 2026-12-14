# OVSDB 事务离线复核

这是可选开发测试，**不是网络接入工具**。普通 Go 构建、FPK、默认单测都不需要 C 驱动或 OVS。只在无特权、可丢弃的隔离构建目录运行；不要在飞牛或生产主机安装 OVS 来运行这个测试。

[Go 夹具](../../internal/lxcnic/activation_engine_linux_test.go)把生成事务的 `params` 原样通过管道交给[测试驱动](driver.c)，后者调用 Open vSwitch 3.5.0 的 [ovsdb_execute](https://github.com/openvswitch/ovs/blob/v3.5.0/ovsdb/execution.c#L223-L243) 和无持久后端的内存数据库，使用官方 [schema 8.8.0](https://github.com/openvswitch/ovs/blob/v3.5.0/vswitchd/vswitch.ovsschema)。JSON-RPC 外层由夹具封装；不启动服务器、不接套接字、不给网卡发包、不改系统网络。数据库和行版本由上游实现生成；拓扑、`cur_cfg` 应答和内核属性仅为合成数据。

## 复跑

Linux amd64，需要 Go 1.24+、C 工具链、GNU Make、Python 3、dpkg-deb。先通过可信 Debian trixie 签名索引独立验证 [openvswitch-source 3.5.0-1](https://packages.debian.org/trixie/openvswitch-source)，将 `OVS_SOURCE_DEB` 指向已核对的本地包。下面的命令不联网、不执行安装脚本，在仓库根目录运行。不要复用他人提供的测试驱动二进制。

```sh
set -eu
test "$(id -u)" != 0
test -f "$OVS_SOURCE_DEB"
test "$(sha256sum < "$OVS_SOURCE_DEB" | cut -d' ' -f1)" = aca60ac8c4ad49a6908c9d8201b97bd75898c54357f880ad50540b0461461bb9
scratch=$(mktemp -d)
scratch=$(cd "$scratch" && pwd)
driver="$PWD/tests/ovs-memory/driver.c"
dpkg-deb -x "$OVS_SOURCE_DEB" "$scratch/unpack"
mkdir "$scratch/bin"
(
  cd "$scratch/unpack/usr/src/openvswitch"
  cp vswitchd/vswitch.ovsschema "$scratch/bin/"
  ./configure --disable-ssl --disable-shared --enable-static --disable-libcapng CFLAGS='-O0 -g0'
  printf 'include Makefile\ncodec-generated: $(BUILT_SOURCES)\n' > codec.mk
  make -f codec.mk -j2 codec-generated
  make -j2 lib/libopenvswitch.la ovsdb/libovsdb.la
  cc -I. -Ilib -Iinclude "$driver" ovsdb/.libs/libovsdb.a lib/.libs/libopenvswitch.a -latomic -lm -pthread -o "$scratch/ovs-memory"
)
OVSDB_FIXTURE_TOOLS="$scratch" go test -race -tags ovsfixture -count=5 -run '^TestOVSDBPrivateFixture$' ./internal/lxcnic
```

结束后仅清理自己创建的 `scratch` 临时目录。测试不打包上游源码、测试程序或库。

## 判读

- 旧行版本（字段改回原值）、其他对象占用归属标记、重放事务均须拒绝。在两次插入和两次修改后故意使最后一个条件失败，验证原有配置计数、成员和行版本不变。
- 接入成功后只增加一对 Port 和 Interface，且为指定 access VLAN；未收到模拟确认时不能撤回。归属被改、ifindex／MAC／MTU 漂移、外部 Mirror 弱引用时，撤回必须被拒绝。
- 恢复正确前提后，撤回只移除本轮两行，原有两对端口和接口的投影保持一致。并未证明物理链路、守护进程确认、磁盘耐久性、运行时失联撤回或飞牛生产可用。
