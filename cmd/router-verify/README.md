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
