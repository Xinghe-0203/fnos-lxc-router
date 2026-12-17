# router-lxc-cold：本机冷备与隔离恢复

只处理 [原生 LXC 受管目录](../../internal/lxcportable/README.md)。这是独立运行的 Linux 管理员工具。FPK 只归档其文件，不自动部署。工具不接受面板指令，不提供网络服务。它不安装系统、创建实例、开机或挂网。Incus、KVM 和首次导入发行镜像不走此流程。

## 使用前

- 限专用隔离测试环境。需要 Go 1.24 或更新版本构建：`go build ./cmd/router-lxc-cold`。仅由本机管理员在前台控制终端使用，真实及有效 UID/GID 都必须为 0，禁止 setuid、提权代理和后台任务。FPK 工具归档只负责携带不可执行的数据副本。独立核验并获准部署的可执行文件不得放在应用或面板可写的目录，也不能接入 Web 服务。
- 源端需有 [本机控制器](../../internal/lxclocal/README.md) 已登记且已停机的实例；目标端需预先核定子 UID/GID、独占的来宾父目录及本机存储。工具不会创建或修复这些条件，也不会尝试强制停机。
- 备份**有签名但不加密**，可能包含口令、订阅、证书和旧 IP。仅放在私有加密卷，使用受保护的传输通道。不要上传仓库、工单或公开网盘。不要复制整个工作目录或源私钥。
- 只接受 ext、Btrfs 或 XFS 上与 `/var/lib` 同一挂载的固定目录 `/var/lib/fnos-router-lxc-cold`。目录和下列文件均由 root:root 持有，无扩展属性或 ACL。禁止符号链接、硬链接和替换挂载。目录祖先不可由组或其他用户写入。小文件精确按字节验证。

| 预先准备的条目 | 权限 | 内容 |
| --- | --- | --- |
| 工作目录和其下的 `spool/` | 0700 | 私有临时空间，与实例根目录分开 |
| `.lock` | 0600 | 空普通文件，操作全程独占 |
| `host.pin` | 0400 | 本机独立生成的 32 字节密码学随机值，无换行，不随备份迁移 |
| `source.pub` | 0400 | 从独立可信渠道确认的来源 Ed25519 公钥，PKIX PEM（PUBLIC KEY） |
| `source.key` | 0400 | 仅正式导出审查与提交时需要，与公钥匹配的 Ed25519 PKCS#8 PEM（PRIVATE KEY），只在受保护的加密卷内使用 |
| `request.json` | 0400 | 本次操作单，最多 4096 字节 |
| `<artifactSHA256>.incoming` | 0400 | 仅接收端需要，完整未改写的签名备份流 |

PEM 只能有一个规范块，使用 LF。通过本机受保护的编辑器或密钥管理流程准备输入，不把密钥、操作单、批准值或备份正文写进命令行、环境变量、终端历史或日志。

**来宾数据和工作目录的规则不同。** 来宾根盘可以保留[同盘普通文件硬链接](../../internal/lxcportable/README.md#数据范围和保护)。来宾普通文件和目录还支持[白名单范围内的用户扩展属性](../../internal/lxcportable/README.md#数据范围和保护)。若签名清单有 `hardLinks` 或 `userAttrs`，接收端也须支持该扩展，旧版只能拒绝，不能跳过。先核验原包，再在恢复盘核对别名是否共享同一 inode；两个主机的 inode 编号无需相同。需要静态 LAN 改址时，`network` 和 `dhcp` 仍必须各自独立，这两个文件和 `etc`、`etc/config` 两个目录须无扩展属性。工作目录及其中凭证、归档的限制不变。

## 操作单

JSON 必须严格按示例字段顺序，单行、无额外空白、末尾一个 LF。下方尖括号均为占位符，不是可用值。每次新操作都要独立生成随机 `ticket`（16 字节，32 位小写十六进制），不可复用。所有 SHA-256 为 64 位小写十六进制。`hostSHA256` 是本机 `host.pin` 的原始文件摘要，`signerSHA256` 是经独立核对的 `source.pub` 整份 PEM 文件摘要，含最后换行。两端的主机摘要应不同。

### 源端

```json
{"version":1,"action":"export","ticket":"<新票号>","hostSHA256":"<本机摘要>","signerSHA256":"<公钥文件摘要>","maxTarBytes":1073741824,"sourceId":"<登记的32位实例ID>"}
```

**先量容量（可选）。** `maxTarBytes` 限制的是**未压缩规范 tar**，不是下载包大小。上例 1 GiB 仅供说明。两套原厂 iStoreOS 衍生盘不含用户数据时，普通文件就已分别占 796,151,319 和 734,484,206 字节，原来的 512 MiB 示例不够。安装软件、规则和缓存会继续增加用量。此处比较的是[离线衍生盘](../../docs/istoreos-offline.zh-CN.md#验证与边界)，不能用它代替已登记的停机实例。

用版本 1 的 `export` 操作单执行 `router-lxc-cold measure-export`。预先选定本次愿意检查的上限（最大 5 GiB）；测量也不会越过它。命令核对本机与来源公钥，在同一停机锁和所有权规则下完整读取根盘，按导出格式计入路径、PAX 头和填充，只输出三个字段：

- `scope: "size-only"`：未读取签名私钥，未留下备份、审查或批准记录。
- `tarBytes`：本次实际测得的未压缩归档字节数。正式导出时，`maxTarBytes` 至少应为这个值，仍须在允许范围内。
- `freeBytesAbove`：**若按实测值设置上限**，导出时工作卷可用字节必须大于此数。若采用更大的上限，按 `2 × maxTarBytes + 8192 + 64 MiB` 重新估算。此数不含目标端恢复空间，不代表已预留容量或保证成功。

测量不检查 LAN 模板，也不批准迁移。超限时分别核对操作单和[格式硬上限](../../internal/lxcportable/README.md#数据范围和保护)；不跳过文件，不自动扩大限额。正式操作重新核实源盘，使用新票号，按以下步骤完成：

1. 运行 `router-lxc-cold review-export`。它核对停机状态、身份和代次，在独占的停机租约下读盘并计算完整签名流摘要，丢弃输出，仅写私有 `<ticket>.review`。
2. 按下节独立核对并批准。运行 `router-lxc-cold export`。它重新核对身份、停机代次及数据，必须产生完全相同的签名字节，重新读取并验签后才以不覆盖方式发布 `<ticket>.cold`，再核对最终文件和 `<ticket>.receipt`。
3. 核对回执结果为 `exported` 后，仅传输该 `.cold` 文件。用独立受信渠道核对回执中的 `review.artifactSHA256` 和 `review.manifest` 的来源、代次、内容摘要。目标端文件名按完整流摘要命名，以 `.incoming` 结尾。

### 源端可选：留存静态 LAN 证据（版本 3）

若迁移后需要改址，且旧参数已经独立核实，可**改用**下面的导出流程，不需要先做一次普通导出。版本 3 只用于源端操作单，生成的仍是一个原样的版本 1 签名备份。不会修改源盘、追加归档字段、另存第二份根盘或覆盖原备份。若只需原样备份，沿用版本 1。

```json
{"version":3,"action":"export-lan","ticket":"<源端新票号>","hostSHA256":"<本机摘要>","signerSHA256":"<公钥文件摘要>","maxTarBytes":1073741824,"sourceId":"<登记的32位实例ID>","operatorSourceLAN":{"mac":"02:00:00:00:01:09","addressMode":"static","address":"10.91.1.9/24","gateway":"10.91.1.1","dns":["10.91.1.1"]}}
```

1. 在本机私有目录填写实际旧参数，保留 DNS 顺序。**MAC 是管理员核对的历史记录**，来宾模板没有这个字段，程序只检查格式；文件摘要不能证明 MAC、桥或 VLAN。不要填写目标地址、映射或预期文件摘要。
2. 运行 `router-lxc-cold review-export-lan`。在同一停机锁内重读本轮导出使用的匿名暂存，核对整盘和两份规范文件，逐字节比对旧参数对应的 `network`、`dhcp` 后，记录实际文件摘要。只写私有审查记录，不发布备份。审核被拒绝且尚未提交时，自定义配置可另用新票号按版本 1 原样导出，不能为通过检查而改写源文件。
3. 独立核对旧参数、`sourceFiles` 中的两项摘要、来源身份和代次、清单、完整流摘要及大小，按下节批准并运行 `router-lxc-cold export-lan`。重新在停机锁内测量，两轮完整记录一致才可能发布；每轮比普通导出多一次整盘暂存读取。仍需不覆盖发布、最终文件回读，只有正常完成且回执为 `exported-with-lan-evidence` 后才能使用。若提交结果待核对，禁止另换票号绕过。
4. 将本机回执和批准记录独立安全保管。**回执不是签名证明或接收端批准。** 仅传输原始 `.cold`；通过独立受信渠道核对同一回执的 `review.request.signerSHA256`、`review.manifest`、`review.artifactSHA256` 及 `review.artifactBytes`。在版本 2 操作单中，分别把 `review.request.operatorSourceLAN` 和 `review.sourceFiles.sourceNetworkSHA256` 填入 `lan.source` 和 `lan.sourceNetworkSHA256`。`sourceDHCPSHA256` 留在源端供复核，接收端另核实规范 DHCP 原文。不要上传回执、私钥或操作单，不能从旧备份补造记录。

### 接收端

```json
{"version":1,"action":"restore","ticket":"<目标端新票号>","hostSHA256":"<目标端本机摘要>","signerSHA256":"<已确认的源端公钥文件摘要>","maxTarBytes":1073741824,"sourceId":"<manifest.sourceId>","sourceBinding":"<manifest.sourceBinding>","revision":2,"rootfsSHA256":"<manifest.sha256>","artifactSHA256":"<完整签名流摘要>","uidBase":700000,"gidBase":900000}
```

- `revision` 必须是该次导出的真实停机代次。两个映射起点仅为示意，各自覆盖连续 65,536 个 ID，必须是目标管理员实际核定的分配。`rootfsSHA256` 是规范根目录归档的摘要，不等于完整签名流的 `artifactSHA256`。
- **只验证文件**：把 `action` 改成 `verify` 并去掉末尾两个映射字段，运行 `router-lxc-cold verify`。结果只有 `verified-only` 回执，不探测接收分配，不能用于批准恢复。
- **准备隔离磁盘**：用 `action: restore` 的新操作单运行 `router-lxc-cold verify`，核验整个签名流和目标分配并保存 `<ticket>.review`。核对并批准后运行 `router-lxc-cold restore`。再次全量验签、比对完整流和来源信息，在接收锁内复核目标位置及映射后才写入新目录。提交后独立重开、校验封存数据，成功回执为 `prepared-only`，含 `preparedIdentity`。
- `preparedIdentity` 仅标识待用磁盘，不能当成已创建的实例身份。封存成功即占用目标映射，不必等到创建实例。核验和提交前都会拒绝已存在的根盘摘要或已占用的映射；核验本身不预留名额。若另一操作在最后一次预检后抢先占用，实际写入仍会在锁内拒绝，按下节保留待核对记录。任何后续创建、启动及联网都需要单独审查，尤其是旧 IP、DHCP、密钥和目标 OVS 冲突。此工具不执行这些动作。

### 另存静态 LAN 候选盘（版本 2）

**先确认源端证据。** 可使用上面的版本 3 源端回执。版本 1 的 `review-export` 和 `export` 不单独保存原 LAN 参数，也不提供 `/etc/config/network` 单文件的 SHA-256。必须事先在源端独立保留同一停机代次的文件摘要、旧 MAC、静态 IPv4/前缀、网关和有序 DNS。整盘及封装摘要均不能替代单文件摘要；不能从接收包、恢复副本或参数模板反算后填回。未留存时只能按版本 1 原样恢复并保持隔离。工具能校验摘要是否匹配，不能证明摘要的取得渠道。

版本 2 只接受 `action: restore-lan`。以下示例的地址、映射和 MAC 只示意格式。请另选未占用的接收映射和新票号；`rootfsSHA256` 仍填签名清单内**原始根盘 tar** 的 SHA-256（`manifest.sha256`）。

```json
{"version":2,"action":"restore-lan","ticket":"<新票号>","hostSHA256":"<本机摘要>","signerSHA256":"<来源公钥文件摘要>","maxTarBytes":1073741824,"sourceId":"<原实例ID>","sourceBinding":"<来源绑定>","revision":2,"rootfsSHA256":"<原始根盘摘要>","artifactSHA256":"<签名流摘要>","uidBase":800000,"gidBase":1000000,"lan":{"sourceNetworkSHA256":"<源端独立留存的单文件摘要>","source":{"mac":"02:00:00:00:01:09","addressMode":"static","address":"10.91.1.9/24","gateway":"10.91.1.1","dns":["10.91.1.1"]},"target":{"mac":"02:00:00:00:02:19","addressMode":"static","address":"10.91.2.19/24","gateway":"10.91.2.1","dns":["10.91.2.1"]}}}
```

1. `router-lxc-cold preview-lan` 只读操作单，在内存比对旧参数对应的规范模板和填写的单文件摘要，并检查是否为有效静态变更。**不读归档、不验签、不核实映射、不生成暂存或审查文件，也不授权。** 终端只显示固定提示。
2. `router-lxc-cold review-lan` 才核实公钥、原始签名流和真实文件，按[静态条件](../../docs/service-policy-migration.zh-CN.md#从签名备份另存隔离候选盘)重算候选内容，在匿名暂存中核验完整根盘，预查新摘要和映射是否空闲，再写私有 `<ticket>.review`。不发布磁盘。请预留两份归档暂存、展开空间和元数据空间。逐项核对操作单、来源、目标映射、接收位置、`unsignedLAN.changes` 的精确行差异、完整目标 `network` 和文件及新根盘摘要。原签名不覆盖 `unsignedLAN`。
3. 另行批准后运行 `router-lxc-cold restore-lan`。它从原始备份重做审核，在写入前逐字节比对整份审查记录。仅使用 `unsignedLAN.unsignedRootfsSHA256` 预查、锁内准备及回读新的隔离盘。成功为 `prepared-lan-only`，不是签名备份或新实例。不会修改原盘、原样恢复盘或宿主网卡，不能凭此联网。

提示区分缺少源摘要、参数或配置不支持、接收或暂存未就绪。若出现提交结果待核对的提示，不能推断磁盘不存在，按下节处理。仅完成合成输入及模拟接收方回归，尚未完成真实 fnOS 的跨机权限映射与整盘验收。

### 核对应用数据（版本 4）

**适用情形**：换机时需要证明冷备里不只是一张系统盘，还保留了指定布局的 iStoreOS 和 OpenClash 文件。普通 `verify` 能证明签名冷备完整，但一张从没装过插件的合格系统盘也能通过。版本 4 是可选的**操作单**，不是新的归档格式；仍只生成原版签名 `.cold`，无需第二份数据包。必须两端均支持此检查。

1. **源端留证**：沿用版本 1 的 `export` 或版本 3 的 `export-lan` 操作单，**只把 `version` 改为 `4`**，不填应用摘要。命令和单次人工批准方式不变。审查与提交分两次在停机锁内从实际归档测量，提交时还要验签回读。仅在取得成功导出回执后，独立核对并保存其中的 `review.appData`、原始清单、整包摘要、签名公钥摘要，以及改址所需的源端 LAN 证据。
2. **目标端先验文件**：只传输原始 `.cold`。使用另一张新票号，按下例准备操作单，运行 `router-lxc-cold verify`。最后的 `sourceAppDataSHA256` 必须来自**独立确认的源端成功回执**中的 `review.appData.appDataSHA256`，不能从接收包自行计算回填，也不能用根盘或整包摘要代替。成功仍仅是 `verified-only`，不占用目标映射。
3. **目标端准备新盘**：原样恢复沿用版本 1 的 `restore`，改址沿用版本 2 的 `restore-lan`。均把 `version` 改为 `4`，**在最后一个字段之后**追加 `sourceAppDataSHA256`（改址时在整个 `lan` 对象之后），另用新票号。审查、批准和提交使用各自原有命令。目标端先验签、逐项检查并重算应用摘要，匹配才核对目标分配；提交前重新读包核对整份审查，写盘时重新认证原始完整流，恢复后仍须整盘回读。结果只可能是待用盘，不自动创建、启动或接网。

```json
{"version":4,"action":"verify","ticket":"<新票号>","hostSHA256":"<目标端本机摘要>","signerSHA256":"<独立确认的源端公钥文件摘要>","maxTarBytes":1073741824,"sourceId":"<manifest.sourceId>","sourceBinding":"<manifest.sourceBinding>","revision":2,"rootfsSHA256":"<manifest.sha256>","artifactSHA256":"<原始完整签名流摘要>","sourceAppDataSHA256":"<源端成功回执的应用文件摘要>"}
```

`review.appData` 只列发行版本、包管理器、条目数、核心和选中配置的文件摘要，以及应用文件组摘要。不列配置名、订阅、规则正文或密钥。它是私有的**本机观察记录**，不是签名清单新增字段。原始全盘签名覆盖文件，但不证明发布者身份、核心可信、已开机、服务正常或分流正确。

| 核对项 | 支持范围和拒绝条件 |
| --- | --- |
| 系统与插件 | 限 x86-64，按[离线清单核对](../openclash-check/README.md)中的 iStoreOS 24.10.8-2026073111（opkg）或 25.12.6-2026112721（apk）识别发行标记和单一软件包数据库；需有完整的 `luci-app-openclash` 0.48.002 记录。数据库上限 4 MiB。只看包记录不足以通过。 |
| 核心和脚本 | `/etc/openclash/core/clash_meta`、`/etc/init.d/openclash`、`/usr/share/openclash/openclash.sh` 必须为非空、来宾 root 所有、属主可读可执行、组和其他用户不可写的普通文件。**不接受 setuid/setgid**，不自动改权限。 |
| 选中配置 | `/etc/config/openclash` 不超过 256 KiB，UTF-8、LF 结尾、单行最多 8 KiB。只接受单行字面量 UCI 子集；唯一的具名 `config openclash 'config'` 段内，`small_flash_memory` 须明确为 `0`，`config_path` 须指向 `/etc/openclash/config/` 下直接存在的非空普通 `.yaml` 或 `.yml` 文件。不解释转义、多行、命令或 YAML 语义。不因为存在其他配置而替选。 |
| 应用文件组 | 摘要包含发行标记、对应数据库、apk 架构文件（适用时）、上述 UCI 文件和启动脚本，以及 `/etc/openclash`、`/usr/share/openclash` 两棵目录中的全部规范条目和元数据。包括实际存在的历史、规则和未选配置。链接仅接受直接指向同组普通文件；如存在 `clash` 入口须为指向上述核心的软链接，若 `cache.db` 是软链接则须指向该配置对应的 `history/*.db`。不追随指向临时目录、外部路径、缺失数据或其他链接的引用。其他受支持的根盘数据仍由整盘摘要和签名保护。 |

**如果核对失败**：先保留源机与原备份。查看源端是否使用了[临时存储模式](https://github.com/vernesong/OpenClash/blob/v0.48.002/luci-app-openclash/root/etc/init.d/openclash#L566-L608)、选中的配置是否缺失、核心是否使用了[不受支持的特殊权限](https://github.com/vernesong/OpenClash/blob/v0.48.002/luci-app-openclash/root/usr/share/openclash/openclash_core.sh#L149)，以及是否有未纳入根盘的数据卷。不要为通过检查修改唯一数据、关闭验证或绕过失败提交标记。版本 4 不执行 `measure-export` 或 `preview-lan`，可另用原版本的操作单独立做容量或静态参数检查。旧归档没有源端应用摘要时，普通核验仍可用，不能补称通过了此项。

### 本机批准与失败处理

核对 `<ticket>.review` 的操作、主机、公钥、来源绑定、代次、容量、档案摘要，以及接收端的目标位置和映射。批准必须是独立步骤，不能由脚本自动回填。手工创建同目录下的 0400 普通文件 `<ticket>.allow`，只含下列对应一行，末尾一个 LF：

```text
APPROVE export <本次.review整份文件的SHA256>
```

或

```text
APPROVE restore <本次.review整份文件的SHA256>
```

版本 2 须使用独立批准，旧版批准或回执不能复用：

```text
APPROVE restore-lan <本次.review整份文件的SHA256>
```

版本 3 仅批准本次源端原样导出及证据留存，不批准接收或改址：

```text
APPROVE export-lan <本次.review整份文件的SHA256>
```

- 有效期从生成审查记录起 300 秒，提交时与写入期间都会重查；过期且尚未开始提交时请使用新票号重新审查。操作单、密钥、输入档案和本机目录都绑定本次审查，不能用同内容的其他文件替换。
- `maxTarBytes` 必须是 512 的倍数，范围 1024 至 5 GiB。导出预检要求约两倍该上限外加余量；恢复还需展开空间、文件元数据和可用 inode。检查不代表容量预留。特别慢的设备或过大的备份可能超过本机控制器时限并被拒绝。
- 提交前持久化 `.pending`。遇到提交结果不明、写入中断、封存复查失败或出现 `.part`，保留现场，停止重试。不要删除标记、改名覆盖已有文件或手工拼接待用磁盘。由管理员对照原审查、源文件、实际目标及最终回执核查；本工具没有自动解锁或强制重试功能。仅在成功回执同步并读回后才移除标记。若最后的目录同步失败，即使标记不可见仍应按结果未明处理。
- 除只读容量测量输出以上数字和固定标记外，所有命令仅给固定提示，不把密钥、票号、归档正文或操作历史输出到标准输出。具体审查及回执仅留在私有目录。

## 离线回归

`go test -race -count=3 ./cmd/router-lxc-cold ./internal/lxcportable`。使用临时文件、合成签名和模拟的控制器；真实解析、验签、锁、权限、拒绝覆盖、持久化及回读均走实际代码。x86-64 下另测[版本 4 的应用数据检查](../../internal/lxcportable/apps_linux_amd64_test.go)及[对应的命令审批与回执](apps_linux_amd64_test.go)，使用合成的非运行文件。需要特权的 UID/GID 转换和运行时回调使用替身，不能据此声称已完成 fnOS 真机迁移、启动或网络验收。

若已有[两套固定的离线缓存](../openclash-check/README.md#回归测试)，可将仅供测试的环境变量 `FNOS_COLD_LAYOUT_FIXTURES` 指向含 `24/downloads` 和 `25/downloads` 的目录，再运行 `go test -count=1 -run '^TestIStoreColdLayout$' -v ./internal/lxcportable`。两张未配置的衍生盘应当通过基础归档布局检查、**不通过**应用文件核对。此项不解包到来宾或启动程序。
