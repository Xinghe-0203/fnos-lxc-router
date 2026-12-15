# 原生 LXC：未接桥 veth 的单次分配演练

[生命周期代码](activation_veth_create_linux.go)只在离线回归中演练：为已获本轮独立确认的来宾准备一对保持关闭的 veth，保留待核查记录，成功回读后生成供管理员核查的清理提议。**没有生产发送器，不创建真实端点，不接桥、启用、删除或发布端口。** 原来无网启动及 [OVS 接入门槛](activation.zh-CN.md)不变。

1. 独立原生所有者必须先固定来宾及宿主的命名空间、来宾根目录和 init 代次、两条专用路由套接字、双向已有 NSID 及独立隔离监督。完整计划绑定同一网卡档案、尝试、桥的起始状态和有效时限。取得不发布且只分配一次的同意，在重新取得锁后确认仍无同名或同索引对象、预留与隔离仍有效。来宾 FD 是本进程中从受保护的原始描述符取得的，不是用户传入路径。
2. 先在原私有记录目录独占创建 `.veth-create-pending`，模式 0600，同时同步文件与目录，回读本次计划和**实际请求摘要**。调度前再次核对独立见证、来宾 FD 对应代次及原记录。该标记存在就阻止普通档案操作和无网启动；截断、替换或伪造的标记也不授予权限。不会因收到 ACK 或重启而自动删除标记。
3. [编码器](activation_veth_create_wire_linux.go)按 [Linux v6.12 veth 创建](https://github.com/torvalds/linux/blob/v6.12/drivers/net/veth.c#L1666-L1789)和 [iproute2 v6.12 请求结构](https://github.com/iproute2/iproute2/blob/v6.12.0/ip/link_veth.c#L24-L65)构建一个 `RTM_NEWLINK`：只有 `REQUEST|ACK|CREATE|EXCL`；宿主和来宾使用原计划指定的名字、索引、MAC 与 MTU。两端均要求关闭、无网桥、IP 或路由配置。不使用替换、改名或按名称重试。只接受同一套接字与序号、原始报文头、零错误的[单一 ACK](https://github.com/torvalds/linux/blob/v6.12/net/netlink/af_netlink.c#L2306-L2352)。失败、短写、回执丢失、冲突或歧义均保持待核查。
4. ACK 只表明请求获确认，不证明紧接着看到的接口就是原对象。必须由独立所有者从创建时保留原始双端代次，并与本次回执绑定。再次 [核对双端、隔离身份、地址及原桥](veth.zh-CN.md)，全部一致才记录清理提议。即使生成提议，也仍返回 `ErrPending`，不取得连接、删除或开启权限。

## 为什么没有自动删除

[Linux 的 `RTM_DELLINK`](https://github.com/torvalds/linux/blob/v6.12/net/core/rtnetlink.c#L3107-L3157)按命名空间内的索引或名称找设备，不支持同一事务内比较 sysfs 代次和对端。单次回读后马上按索引删除，仍可能在中间误删换入的端点；给请求多附一个名字也不能增加校验。**这里不编码或发送删除请求。** 真正使用前需要可独立证明连续持有这些对象的隔离所有者、从创建时捕获真实代次的方式、与实际内核相符的退出/回收机制，以及验证失联或中途掉电仍维持隔离。不能以 ACK、散列、同名网卡或模拟回调替代。

## 离线回归

`go test -race -vet=all -shuffle=on -count=20 -run '^TestOwnedVeth' ./internal/lxcnic`

[测试](activation_veth_create_linux_test.go)用内存报文和临时文件核对双端编码、严格 ACK、普通无网启动互锁、拒绝重发、并发尝试、换卡、失联和监督确认失败。没有打开真实路由套接字或调用 fnOS、LXC 及 OVS。它不证明目标内核接受该字节串、来宾链路可用或能由独立进程实地清理。
