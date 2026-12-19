# 原生 LXC：未接桥 veth 的单次创建与核验

[创建流程](activation_veth_create_linux.go)只允许为本轮已核准的来宾创建一对处于关闭状态的 veth。[包内发送端](activation_veth_native_linux.go)已有真实的 Linux 请求发送和回执校验代码。**目前没有为 fnOS 配置可信的注册时捕获服务，应用和面板不能发起创建，实机链路也没有通过验收。** 该流程不接桥、不启用或删除端点，原来的无网启动和 [OVS 接入条件](activation.zh-CN.md)保持不变。

1. 独立原生所有者必须先固定来宾及宿主的命名空间、来宾根目录和 init 代次、两条专用路由套接字、双向已有 NSID 及独立隔离监督。完整计划绑定同一网卡档案、尝试、桥的起始状态和有效时限。取得不发布且只分配一次的同意，在重新取得锁后确认仍无同名或同索引对象、预留与隔离仍有效。来宾 FD 是本进程中从受保护的原始描述符取得的，不是用户传入路径。
2. 先在原私有记录目录独占创建 `.veth-create-pending`，模式 0600，同时同步文件与目录，回读本次计划和**实际请求摘要**。独立捕获方必须先签名确认已准备就绪。发送前再次核对空位、隔离、来宾 FD 对应代次及原记录。该标记存在就阻止普通档案操作和无网启动；截断、替换或伪造的标记也不授予权限。不会因收到 ACK 或重启而自动删除标记。
3. [编码器](activation_veth_create_wire_linux.go)按 [Linux v6.12 veth 创建](https://github.com/torvalds/linux/blob/v6.12/drivers/net/veth.c#L1666-L1789)和 [iproute2 v6.12 请求结构](https://github.com/iproute2/iproute2/blob/v6.12.0/ip/link_veth.c#L24-L65)构建一个 `RTM_NEWLINK`：只有 `REQUEST|ACK|CREATE|EXCL`；宿主和来宾使用原计划指定的名字、索引、MAC 与 MTU。两端均要求关闭、无网桥、IP 或路由配置。不使用替换、改名或按名称重试。只接受同一套接字与序号、原始报文头、零错误的[单一 ACK](https://github.com/torvalds/linux/blob/v6.12/net/netlink/af_netlink.c#L2306-L2352)。失败、短写、回执丢失、冲突或歧义均保持待核查。
4. ACK 只表明请求获确认，不证明紧接着看到的接口就是原对象。必须由独立所有者从创建时保留原始双端代次，并与本次回执绑定。再次 [核对双端、隔离身份、地址及原桥](veth.zh-CN.md)，全部一致才记录清理提议。即使生成提议，也仍返回 `ErrPending`，不取得连接、删除或开启权限。

## 发送端需要哪些外部条件

- 原生所有者和独立捕获方必须是预先核准的两个宿主服务。目标计划、两个进程的身份、捕获公钥、独占路由套接字及专用本地连接均由外部配置。面板、环境变量、历史记录和请求内容都不能提供这些权限。
- [Linux 6.12 的网络命名空间检查](https://github.com/torvalds/linux/blob/v6.12/net/socket.c#L1239-L1245)要求调用者对套接字所属网络命名空间具备相应的 `CAP_NET_ADMIN`；[写入路由消息](https://github.com/torvalds/linux/blob/v6.12/net/core/rtnetlink.c#L6218-L6225)也受权限约束。应用以 root 运行并不会补齐独立隔离、对象来源证明和实际授权。
- [Linux 的成功回执](https://github.com/torvalds/linux/blob/v6.12/net/netlink/af_netlink.c#L2306-L2352)不返回两个网卡对象的目录句柄。外部服务须能在注册时连续保管这两个原始对象，独立核对本次请求，并在断联时继续隔离。按名称重新打开目录、核对同名接口或只记录一次成功回执都不符合要求。当前仓库实现的是[签名和句柄接收端](activation_veth_native_rights_linux.go)，没有提供或验证上述捕获能力。

## 为什么没有自动删除

[Linux 的 `RTM_DELLINK`](https://github.com/torvalds/linux/blob/v6.12/net/core/rtnetlink.c#L3107-L3157)按命名空间内的索引或名称找设备，不支持同一事务内比较 sysfs 代次和对端。单次回读后马上按索引删除，仍可能在中间误删换入的端点；给请求多附一个名字也不能增加校验。**这里不编码或发送删除请求。** 真正使用前需要可独立证明连续持有这些对象的隔离所有者、从创建时捕获真实代次的方式、与实际内核相符的退出/回收机制，以及验证失联或中途掉电仍维持隔离。不能以 ACK、散列、同名网卡或模拟回调替代。

## 离线回归

`go test -race -vet=all -shuffle=on -count=20 -run '^Test(OwnedVeth|NativeVethBirth)' ./internal/lxcnic`

[测试](activation_veth_create_linux_test.go)用内存报文和临时文件核对双端编码、严格 ACK、普通无网启动互锁、拒绝重发、并发尝试、换卡、失联和监督确认失败。[发送端回归](activation_veth_native_linux_test.go)另用模拟的控制消息和真实临时目录副本检查签名、进程凭据不符、重复或缺失的句柄、丢失 ACK 后留置和异常回收。测试没有打开真实路由套接字或调用 fnOS、LXC 及 OVS。它不证明目标内核接受该字节串、来宾链路可用或能由独立进程实地清理。
