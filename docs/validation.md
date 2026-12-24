# Arbor 验收记录

[使用说明](../README.md) · [部署与恢复](operations.md)

本次在 macOS arm64 上使用临时目录、合成密钥和上游公开测试材料。Release 模式下 50 项测试全部通过，其中 6 项需要显式启用。自动化 TLS 测试只连接本机临时服务。自动化测试不使用个人密钥库，也不向真实外部目录发送证书。以下结果针对已测构建，不能推断其他版本、卡片或整套生产环境也能工作。

## 手工复现

基础测试不需要真实卡、外部网络服务、GnuPG 或 `sq`。macOS 和 Linux 的终端测试使用系统的 `/usr/bin/script` 分配伪终端，Linux 上使用 util-linux 版本。第一次构建仍需要下载 Rust 依赖。开启 `vendored` 时需要用于构建 OpenSSL 的工具链。

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo check --locked --no-default-features --all-targets
cargo check --locked --all-features --all-targets
cargo test --release --locked --all-targets
```

完整验收还需要将指定的 `gpg`、`gpg-agent` 和 `sq` 放在 `PATH` 中。把 `ARBOR_IETF_SAMPLES` 指向 `sequoia-openpgp-2.6.0` 源码树中的 `tests/data/pqc/ietf`。Cargo 的常规 crates.io 缓存可按以下方式定位。仅使用该上游公开测试集，切勿把个人私钥放入样本目录。

```sh
export ARBOR_IETF_SAMPLES="$(find "${CARGO_HOME:-$HOME/.cargo}/registry/src" -type d -path '*/sequoia-openpgp-2.6.0/tests/data/pqc/ietf' -print -quit)"
cargo test --release --locked --all-targets -- --include-ignored --nocapture
```

本次工作区在 `target/interop/prefix/bin` 和 `target/tools/bin` 中保留了隔离构建的 `gpg` 和 `sq`。可在仓库根目录用 `export PATH="$PWD/target/interop/prefix/bin:$PWD/target/tools/bin:$PATH"` 选择这两个样本。它们不随源码分发，执行 `cargo clean` 会清除。安装不同工具版本后，可单独运行 `cargo test --release --locked --test interop -- --ignored --nocapture`。`capability_matrix` 记录每个工具的回读结果，并检查 Arbor 对成功及失败的报告是否一致。测试通过不代表所有工具支持表中所有格式。

## 已测范围

终端回归测试用替身检查 GnuPG 子进程的环境和管道，覆盖未设置 `GPG_TTY`、旧终端路径、标准输入重定向、无终端时保留显式设置，以及部分导出失败后重试。另在 macOS 上用隔离的 GnuPG 2.5.24 密钥库、keyboxd 和真实终端 pinentry 验证了受口令保护的 v4 主密钥与五把软件子密钥的整批导入，包含两把 GnuPG v5 混合加密子密钥。额外添加三个模拟卡片引用，关闭实体卡访问。经模拟 SSH 入口和本地 HTTPS 签发器导入 3 个 UID 和 8 把公钥，只托管选中的 5 把软件子密钥。中途取消后没有新增主密钥或托管密文。

针对 0.4.1 的导入测试覆盖原口令与托管口令相同和不同两种情况，检查了序列化请求、主密钥密文和子密钥密文使用的口令。旧的带口令请求、错误保护格式、跨签发器证明、修改过的证书或密文都被拒绝。临时签发器在超时、主动锁定和重启后恢复锁定。测试扫描工作目录并核对没有测试口令明文。该检查不涵盖第三方代理缓存、操作系统交换空间或进程内存取证。

| 测试文件 | 通过的行为 |
| --- | --- |
| [crypto.rs](../tests/crypto.rs) | v4、v6 的 25519 与 P-256，独立 S、A、E，正反向签名验证，E 挑战，跨请求拒绝，撤销与保护格式。 |
| [algorithms.rs](../tests/algorithms.rs) | 已有 RSA 3072/4096 子密钥的续期和撤销，拒绝初次绑定 RSA。覆盖七个后量子编号 30–36、五种 v6 后量子主密钥和签名子密钥，v4 仅允许编号 35。 |
| [admin.rs](../tests/admin.rs) | 版本 1 数据库升级后原设备继续签发。九种主密钥配置的备份和撤销、部分编辑事务回滚、停用和恢复、WKD 清理、永久删除中断重试及多主密钥隔离。 |
| [管理通道](../src/admin/channel.rs) | 管理消息的请求和响应认证、篡改、跨服务、时钟偏差、重放、身份撤销和凭据文件权限。 |
| [cli.rs](../tests/cli.rs) | 本机独立签发进程、TLS 网关和设备 CLI。覆盖模拟 SSH 进程入口、独立 HTTPS 管理、第二台电脑配对、撤销后拒绝、管理员审计和从隔离 GnuPG 密钥库导入。执行分离、导入、限时解锁、邀请注册、签发、定时续期、撤销和公钥比对。验证代理套接字隔离、健康检查、固定连接地址后的 TLS 域名检查，以及无需初始化即可运行更新命令。 |
| [更新测试](../src/update/tests.rs) | 拒绝可变版本、预发布、降级、错误来源及不匹配的资产，验证文件大小、摘要、版本探测、权限和原子替换。模拟 25 分钟的慢速传输、一小时总时限和读取中断后的清理。 |
| [lifecycle.rs](../tests/lifecycle.rs) | 两种注册方式、重复或错设备的邀请、设备权限、两种换钥策略、主密钥隔离、短期主密钥限制续期时无新增待办、密码错误、两把托管 E 的独立授权、历史挑战解密、换口令、撤回授权和锁定后的撤销补签。 |
| [protocol.rs](../tests/protocol.rs) | 请求篡改、重放、错误服务、旧证明、缺失旧钥证明、并发换钥、迟到的续期、确认前断线和策略收紧、撤销新钥后重试。 |
| [import.rs](../tests/import.rs) | v4 和 v6 软件子密钥选择、已注册设备逐把领取、首次及补充导入时复用源口令托管、拒绝复用签发器口令、合并 UID 与撤销、失败回滚、幂等重试及含已有托管数据的版本 2 数据库升级。 |
| [migration.rs](../tests/migration.rs) | 从多子钥备份分离主私钥和指定子私钥，拒绝明文、错钥与截断密文，错误回读保留已激活的版本。以软件解密器模拟 v4 卡内 E 的设备协议，拒绝 v6 卡接入。 |
| [publication.rs](../tests/publication.rs)、[hkps.rs](../tests/hkps.rs)、[WKD 回读测试](../src/publication/worker.rs) | 本地 HKPS 发包和按指纹回读、拒绝 307/308 转发，WKD 标准样例路径与 HTTPS 回读，逐地址 UID 筛选、下架、冲突保护、符号链接拒绝、旧版本回执拒绝。 |
| [recovery.rs](../tests/recovery.rs) | 从早于撤销与设备停用的离线快照还原。阻断旧邀请、授权、发布回执和未复核密文，用独立公开记录重新合并撤销并复核权限。 |
| [interop.rs](../tests/interop.rs) | 从 GnuPG 新建的临时 v4 主密钥导入并试签。GnuPG 和 `sq` 的四种同步组合、签发和撤销回读、单目标失败恢复，以及显式导入选定 v4 签名子私钥后用两种工具分别签名，由 Sequoia 验证。 |

[Sequoia 随附的 IETF 测试材料](https://docs.rs/crate/sequoia-openpgp/2.6.0/source/tests/data/pqc/ietf/)用于比对公私证书指纹、试签和混合 E 端到端挑战。生成式测试独立覆盖签发与撤销。尚未对 [RFC 9980 附录 A](https://www.rfc-editor.org/rfc/rfc9980.html#appendix-A) 每一条中间值做逐字节比对。在 SLH-DSA-SHAKE-256s 主密钥与同算法 S、A 的样本中，每把子密钥完成首次绑定、两次续期和撤销，最后的公开副本为 478491 字节。体积取决于历史签名数量。当前单张证书上限为 4 MiB。

## 外部互操作

当前主构建使用 Rust 1.96、Sequoia OpenPGP 2.6.0 和 OpenSSL 4.1.0。外部 `sq` 1.5.1 使用 Sequoia OpenPGP 2.5.0 与 OpenSSL 4.1.0。GnuPG 2.5.25 样本使用 libgcrypt 1.12.5，来自[发布方源码](https://lists.gnupg.org/pipermail/gnupg-announce/2026q4/000518.html)，已用[发布签名密钥](https://gnupg.org/signature_key.html)核对下载包。该隔离构建只用于本地密钥库测试，未启用智能卡服务。另用系统 GnuPG 2.5.24 通过了 v4 签名、导入与撤销同步测试。

| 操作 | GnuPG 2.5.25 | Sequoia `sq` 1.5.1 |
| --- | --- | --- |
| v4 软件签名子密钥的公开绑定、撤销回读 | 通过 | 通过 |
| 显式安装一把 v4 软件签名子私钥并生成可验证的分离签名 | 通过 | 通过 |
| v4 证书加传统 E，再加入 ML-KEM-768 + X25519 后导出比对 | 通过 | 通过 |
| v6 证书的 X25519 E 公开绑定回读 | `--import` 退出码 2，未确认 | 通过 |
| 同一 v6 证书加入 ML-KEM-768 + X25519 后回读 | `--import` 退出码 2，未确认 | 通过 |

GnuPG 2.5.24、2.5.25 的独立密钥库测试覆盖一把 Ed25519 v4 主密钥及软件 S、A、Cv25519 E、`ky768_cv25519` E 和 `ky1024_cv448` E。先导入部分证书，再补一把 v5 子密钥备份并从 GnuPG 补齐其余密文。重复导入保持相同版本、密文摘要和授权。新设备在授权前领取失败，授权后能将五把子密钥恢复至空白 GnuPG 密钥库，主私钥仍为占位符。两种 GnuPG Kyber 均验证了实际加解密。在 2.5.24 中额外验证了导入外部 Kyber 撤销后，重新合并旧证书不会恢复领取权限，GnuPG 回读保留撤销。智能卡仅验证持钥标记分类和模拟协议。

导出回读只验证公开包是否保留预期的绑定和撤销。它不证明目标工具能使用某个后量子私钥、自动选中某个 E 或解密相应邮件。v6 用户可只启用 `sq`。已知设备上的工具失败时，先查 `sync.json` 的 `desired`、`verified` 和 `error`，修复后运行 `arbor sync`，不要重复签发。

## 跨主机验收

使用 GitHub Actions 生成的 Linux x86_64 候选程序，在 AlmaLinux 10 上以两个独立 systemd 账户和临时目录运行。macOS 设备通过 Tailscale Serve 的 HTTPS 入口连接。确认服务端进程没有直接监听 TCP，网关用户不能读取签发数据库和管理套接字。健康检查通过，向设备接口发送未签名的管理消息被拒绝。

在临时签发器上分别用 GnuPG 导出流和受保护的备份导入合成主密钥。完成待审批注册和邀请注册，签发 S、P-256 A 及 ML-KEM-768 + X25519 E。第二台设备在授权前和撤回后均不能下载托管 E，授权期间回读并导入成功。锁定主密钥后执行撤销，先冻结权限，随后限时解锁补签，设备刷新可见撤销。

在隔离的 Linux 签发器上使用正式发行的 0.1.1 导入 GnuPG v4 主密钥、审批设备、签发 S，再用 0.2.0 打开同一数据目录。升级后服务标识、设备授权和公开证书字节保持一致，设备可以继续申请 A。已配对的 HTTPS 管理员在重启后仍可访问，进入灾难恢复并恢复服务后，旧凭据被拒绝。

使用 0.2.0 发行程序验证 SSH 默认连接、独立 HTTPS 配对和无 SSH 账户的票据注册。测试覆盖本地新建 v6、签名编辑 UID、权限审计、设备邀请、签发与撤销、停用、恢复、确认清除、从备份重新导入，以及撤销管理员后拒绝访问。

## 尚需实机和部署验收

- 非 FIPS 版 YubiKey 5 及其他 OpenPGP 卡的实际 PC/SC 访问、PIN 键盘、触摸、移除重插、换卡与历史消息解密。当前首版没有 v6 卡内私钥操作。
- 实际 HKPS 目录的上传策略、大小限制、邮箱验证、传播延迟和缓存。实际 WKD 域名的 DNS、HTTPS、反向代理及缓存清理。测试未对外发布。
- 生产凭据提供器、系统计时器和跨主机备份恢复。建议在使用真实身份前独立复核系统与代码安全。
- 硬件或离线主密钥后端、自动主密钥撤销与迁移没有交付。首版仅提供受保护的文件签名器和 Sequoia `Signer` 接口，签发主机需要单独保护。
