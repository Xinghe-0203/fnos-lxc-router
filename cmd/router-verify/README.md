# router-verify：离线验包

用于在另一台 Linux 设备上**只读核对** [`fnos-router/incus-v1` 迁移包](../../internal/lxcmigrate/README.md)。它不随 FPK 安装，不要求 root 或 Incus 权限，不连管理 socket、不读取网络配置、不启动实例。请用本地普通账户运行，不授予 setuid，不作为网页上传接口。

## 先准备三项

1. 已封存的外层 tar，必须属于运行账户，权限为 `0400` 或 `0600`。**不能**传入裸 Incus 导出、LXC 根文件系统、初装镜像或 KVM 的 `.fnrb`。
2. 从源设备**通过独立可信渠道**预先固定的 Ed25519 公钥文件。只认单个标准 PKIX/SubjectPublicKeyInfo PEM（`BEGIN PUBLIC KEY`），不认私钥、SSH 公钥、证书或随包下载的来源声明。文件所有者应为当前账户或 root，不允许组或其他用户写入，建议权限 `0600`。临时新生成的公钥不能用于核验旧包。没有可信公钥时停止，不跳过验签。
3. 已有的工作目录。它必须属于当前账户、权限 `0700`，建议在加密卷上，至少预留外层包大小再加 1 MiB，另计文件系统和配额开销。程序只在该目录内创建匿名临时文件，先解除目录链接再写入压缩数据，关闭后释放；不会把来宾目录解压到磁盘。

所有路径必须是规范的本机绝对路径。拒绝符号链接、硬链接输入、管道、设备、非可信所有者或可被他人替换的目录。系统带 sticky 位的受信临时父目录可用，但不是工作目录本身。不要传入订阅、密钥正文或密码。

## 使用

从仓库根目录构建（Go 1.24 或更新版本，Linux）：

```sh
go build -o ./router-verify ./cmd/router-verify
./router-verify --help
```

将下列路径替换为实际路径。若已单独保存完整外层 tar 的 SHA-256，可追加 `--expected-sha256` 和 64 位小写十六进制值。该值不是 `incus.tar.gz` 的摘要。

```sh
./router-verify \
  --archive /private/transfer/router.tar \
  --trusted-public-key /private/pins/source-public.pem \
  --work-dir /private/verify-work
```

- 成功时退出码为 0，标准输出只有一行 JSON。核对 `archiveSHA256`（外层 tar）、`nativeSHA256`（原生压缩流）、相应字节数、`expandedBytes`（展开 tar 字节数）、架构、卷和快照数、是否有网卡/TUN、网络复核标记。`expectedSHA256Matched` 仅在**明确提供**外层摘要且匹配时出现。`checksPassed` 列出清单验签、原生摘要、gzip、tar 结构和目录覆盖检查。
- 失败返回非零，标准输出无成功摘要。请核对来源配对、文件是否完整、目录权限、可用空间与格式，不要为通过检查而放宽权限。中断或两小时超时会取消验证，阻塞的文件系统操作仍需操作系统返回。
- `scope: archive-only` 指**只核对归档**。不据此推断旧包仍最新、所有自定义路径都已写入持久盘、OpenClash 可用、Incus 能接受来宾配置或新主机有匹配的内核与网桥。后续导入仍需[独立预检与确认](../../docs/migration.md)。工具不打印旧实例名、标记、路径、设备名、UUID、密钥或配置正文。

若提示系统快照的根文件系统没有普通文件，请保留原件并核对源端的每份快照。即使旧版已验签，只有目录或附属卷数据的系统快照也不能当成完整系统备份。不要手动补空文件或删去快照绕过检查；[覆盖要求](../../internal/lxcmigrate/README.md#1-来源核实与导出)不限制空数据卷。

## 可选：目标还缺哪些能力？

归档验签通过，不代表目标机器能恢复它。如果已有同一目标、同一轮核对的静态记录，可在上面的验包命令后追加其中一项或两项：

- `--target-extensions /private/transfer/extensions.json`：目标服务端 `/1.0` 报告的 `api_extensions` 数组。只保存数组，不传完整 API 响应、主机信息或版本号。文档目录和源码中的扩展表不能代替现场记录。
- `--target-import-flags /private/transfer/import-flags.json`：目标本机客户端导入帮助中实际定义的长选项名，包含全局选项，例如 `["--force-local","--project","--storage"]`。不要传入命令、短别名、参数值、帮助全文或用法示例。

两个文件都必须是当前账户所有、权限 `0400` 或 `0600` 的本地普通文件，路径限制与归档相同。每份只接受一个非空 JSON 字符串数组，最多 64 KiB、1,024 个不重复的名称，每个名称最多 128 个 ASCII 字符。扩展名以小写字母开头，可含小写字母、数字、下划线和连字符。选项名以 `--` 和小写字母开头，其后只允许小写字母、数字和连字符。采集失败时省略对应参数，不要用猜测值或空数组代替。工具不会替你连接服务或运行目标客户端。

不传清单时，原报告格式不变。传入任一清单后，多出 `targetEvidence`，其中 `serverExtensions` 与 `importFlags` 分别报告：

| 状态 | 如何处理 |
| --- | --- |
| `not-checked` | 没提供这一侧的清单，不能判断。 |
| `missing` | `missing` 数组列出清单里没看到的必需名称。先检查是否漏采或过期，不要跳过要求。 |
| `observed` | 这份清单列出了该侧所需名称，仅此而已。 |

例如这组**合成样例**：[扩展清单](testdata/target-extensions-no-copy.json)缺少 `backup_import_copy`，但[导入选项清单](testdata/target-import-flags.json)列出了 `--copy`。报告会显示服务端 `missing`、客户端 `observed`。这不是任何真实目标的记录，不要拿样例代替现场核对。

[所需名称](../../internal/lxcmigrate/plan.go)与能力检测共用。除复制导入所需项，还对照目标导出所需的 `backup_compression_algorithm`；有依赖卷时另查 `dependent`，带网卡时另查 `nic_attached_connected`。不检查导出客户端选项（包括依赖卷所需的 `--root-only`）、TUN 权限、网桥、内核、项目隔离或可用空间。

**退出码 0 也可能有缺项。** 它表示验包及所请求的文件比对已完成。清单不在归档签名范围内，来源、完整性、时效和服务器身份均未验证。即使两边都是 `observed`，`exportFlags` 与 `preflight` 仍为 `not-checked`，`restoreAuthorized` 始终为 `false`。这不是目标兼容判定、升级许可或可恢复证明。归档或任一指定清单读取、校验失败时，退出非零且不输出部分报告。

## 复现测试

```sh
go test -race -count=1 ./cmd/router-verify ./internal/lxcmigrate
go vet ./cmd/router-verify ./internal/lxcmigrate
```

命令入口测试使用临时密钥和合成数据，覆盖错误来源、损坏与截断、错误外层摘要、重复参数、权限、链接和取消。系统存在 GNU tar、OpenSSL 3 及以上版本和 `sha256sum` 时，`TestExternalSignatureAndDigest` 还会实测外部工具互通。**运行命令本身不依赖这些工具。**

可选压力回环：临时目录至少预留 250 MiB 空间。测试生成 96 MiB 确定性二进制和 32,768 个小文件，执行封装、验包和授权后的模拟读回，比对输入输出摘要，不访问 Incus。

```sh
go test -run '^$' -bench '^BenchmarkPortableStream$' -benchtime=1x \
  -exec 'env GOMEMLIMIT=32MiB GOMAXPROCS=2' ./internal/lxcmigrate
```

`GOMEMLIMIT` 是 Go 运行时的软目标，不代表整机内存峰值；结果不是实际 NAS、Incus 或 OpenClash 的性能数据。
