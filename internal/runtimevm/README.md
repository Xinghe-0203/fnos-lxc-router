# 宿主虚拟化适配层

复用飞牛系统已有的 **QEMU/KVM + libvirt + Open vSwitch**。不自行启动 QEMU，无自制网桥或虚拟机进程守护，不捆绑也不下载这些依赖。已有的 [QVMConsole 飞牛版](https://github.com/QVMConsole/fn-fpk) 是通用管理器的参考，不是本应用的二进制依赖或 API；本模块直接使用上游的标准工具和格式，未复制第三方代码。

- [virsh 命令](https://libvirt.org/manpages/virsh.html)：仅访问本机 `qemu:///system`。读查询使用 `--readonly`；写操作仅定义、启动、发 ACPI 关机请求，以及用 `update-device --live` 调整应用自有网卡。先用 `domif-setlink --print-xml` 生成并检查设备描述，避免来宾恰好关机时将接通状态写入下次启动配置。
- [libvirt 设备定义](https://libvirt.org/formatdomain.html)：x86_64、传统 BIOS、1～8 个 raw 格式的 virtio 磁盘（合计 ≤64 GiB）、1 个 virtio 网卡、首个 ISA 串口与 PTY。只接入已有的 OVS 网桥；虚拟网线默认拔出，健康确认与超时回退由上层实现。**虚拟网卡断链不等于没有 TAP**：libvirt 启动时可在所选桥上管理来宾的端口。来宾主动重启会转成关机，需在面板重新启动、确认接入。请在隔离网络测试。
- [OVS 桥接](https://docs.openvswitch.org/en/latest/howto/kvm/) 与 [ovs-vsctl 手册](https://www.openvswitch.org/support/dist-docs/ovs-vsctl.8.html)：仅执行 `ovs-vsctl --timeout=4 --dry-run --no-wait --real list-br`，防止查询初始化空数据库。不去掉保护参数重试，不添加/删除网桥、不重绑物理口、不修改宿主路由和防火墙。MAC 核对覆盖本机网卡、正在运行的来宾网卡和其他持久定义，不能代替局域网地址冲突检查。
- `.libvirt.json` 只存于本机实例目录；跨设备迁移须重新选择网桥并生成新的 UUID，禁止直接导入宿主 XML。定义超时后应先核对同名虚拟机与该记录，不得直接删除实例磁盘。不要在其他工具中同时编辑已托管的虚拟机、启动或做快照，尤其不要在停机导出期间启动它。系统 QEMU 账号必须有沿实例目录访问已托管磁盘的权限；自检不等于通过安全策略检查，不可通过开放整个数据目录来绕过权限限制。
- 串口方式：管理机本地执行 `virsh --connect qemu:///system console fnos-router-<实例ID>`，要求镜像已启用 ttyS0。无公网 VNC，无远程任意命令执行接口。

## 验证

在模块根目录执行 `go test -race ./internal/runtimevm`。测试替换所有外部命令、网络接口和 KVM 探测，不连接真实宿主。该验证不覆盖具体飞牛版本的虚拟化授权、SELinux/AppArmor、磁盘目录权限、网桥端口行为、来宾串口、ACPI 关机能力或物理机间迁移。
