# Arbor

Arbor 用已有 OpenPGP 主密钥给设备签发子密钥。设备保留专用私钥，服务端用主密钥签发标准绑定、更新期限和撤销子密钥。需要跨设备解密时，用户可单独选择软件 E 子密钥，在本地用独立口令保护后再上传密文。

本仓库提供 Rust 实现、设备端 `arbor`、服务端 `arbord` 和可重复运行的测试。使用真实身份前，请先用测试密钥验证部署、备份和恢复。离线保存原始主密钥和撤销凭据。

[下载发行版](https://github.com/chang196700/arbor/releases/latest) · [系统架构](docs/architecture.md) · [部署、导入与更新](docs/deployment.md) · [运行与恢复](docs/operations.md) · [测试与限制](docs/validation.md)

## 安装与更新

GitHub Actions 为 macOS 和 GNU/Linux 的 x86_64、ARM64 发布独立可执行文件。首次安装请按[部署指南](docs/deployment.md)选择平台并校验文件。后续可匿名运行以下命令。

```sh
arbor update --check
arbor update
arbord update --check
sudo /usr/local/bin/arbord update --restart
```

最后一条适用于仓库提供的 systemd 部署，安装新版后会重启签发器和网关。手动解锁的主密钥会重新锁定。

## 构建

目标平台为 macOS 和 Linux，使用 Rust 1.96、Sequoia OpenPGP 2.6、OpenSSL 和随程序构建的 SQLite。默认构建启用 PC/SC。Linux 需要 C 工具链、pkg-config、OpenSSL 开发文件和 PC/SC 开发文件，macOS 使用系统 PC/SC 框架。PQC 取决于 Sequoia 与实际 OpenSSL 后端的能力，当前验收使用 OpenSSL 4.1.0。

```sh
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
arbor --help
arbord --help
```

无读卡器的机器可用 `cargo build --release --locked --no-default-features`。需要随项目编译 OpenSSL 时加 `--features vendored`。GnuPG 和 `sq` 只在启用相应同步目标或运行互操作测试时需要。

## 在本机走通一次签发

以下示例使用两个终端，均从仓库目录执行。请先准备一把**已有的、主私钥有口令保护的测试密钥**和完整主指纹。也可以直接运行 `cargo test --release --locked --test cli`，该测试会自行准备临时身份、TLS 证书、签发器和网关。

### 1. 启动签发器

在终端一运行。默认管理和设备通道都在私有目录下，只供本机使用。

```sh
umask 077
export ARBORD_HOME="$PWD/.arbor/server"
target/release/arbord run
```

### 2. 分离和导入主密钥

在终端二设置环境变量。将示例值替换为自己的完整指纹及文件名。`prepare-primary` 在原持有端执行，迁移包只保留主私钥和公开证书。远程部署时，仅向签发主机安全传递这份受保护的迁移包。原始备份留在可信环境。

```sh
umask 077
export PATH="$PWD/target/release:$PATH"
export ARBORD_HOME="$PWD/.arbor/server"
export ARBOR_HOME="$PWD/.arbor/laptop"
PRIMARY='完整的主密钥指纹'
arbor prepare-primary --primary "$PRIMARY" --file /path/to/test-secret.pgp --out .arbor/primary.pgp
arbord import --primary "$PRIMARY" --file .arbor/primary.pgp
arbord unlock "$PRIMARY" --seconds 900
arbord info
```

导入时验证口令、主指纹和试签结果，成功后保持锁定。`unlock` 只解锁指定主密钥。默认签发期限 90 天，最后 14 天可自动续期，均受主密钥到期时间限制。通过第二次 `import` 添加其他主密钥，各自维护策略和证书版本。

### 3. 注册设备

把 `arbord info` 输出里的 `service` 填入下方。设备身份、业务子密钥和缓存保存在 `ARBOR_HOME` 中。每个服务、主指纹和设备组合使用独立的目录。

```sh
SERVICE='签发器的服务标识'
arbor init --server "unix://$ARBORD_HOME/device.sock" --service "$SERVICE" --primary "$PRIMARY"
```

将 `arbor init` 返回的完整 `device` 指纹经可信渠道交给管理员。以下两条注册路径任选一条。

**预发一次性邀请**。管理员把邀请绑定到设备指纹，并指定允许申请的用途。示例中 S 和 A 各有一个初始名额，所有类型的 E 共享三个名额。邀请文件需要安全交给该设备，使用后妥善清理。

```sh
DEVICE='设备身份指纹'
arbord invite "$PRIMARY" --device "$DEVICE" --issue s,a,e --managed --e-slots 3 --out .arbor/invite
arbor enroll --invitation-file .arbor/invite
```

**先申请，后审批**。设备执行 `arbor enroll`。管理员用 `arbord show "$PRIMARY"` 查看待审批记录，核对指纹后执行下列命令。设备随后运行 `arbor status`。注册回执丢失时也先查询状态。

```sh
arbord approve "$PRIMARY" "$DEVICE" --issue s,a,e --managed --e-slots 3
arbor status
```

### 4. 签发、续期、撤销

每次申请生成独立密钥。S 用于签名，A 用于认证，E 用于加密。下例分别生成 S、A 和设备专用 E。

```sh
arbor issue --usage s
arbor issue --usage a --algorithm p256
arbor issue --usage e
arbor status
arbor tick
```

签发成功后，`$ARBOR_HOME/certificate.pgp` 是验证过的公开证书。`tick` 每次先拉取最新证书和撤销，再尝试续期窗口内的自有子密钥。可由设备现有的系统定时器定期运行 `arbor --password-file /private/device.pass tick`。无人值守时不会尝试卡 PIN。`arbor renew "$SUB"` 可手工触发同钥续期，仍须进入窗口。

若操作中断，使用 `arbor pending` 找到原请求编号，再用 `arbor resume "$ID"` 继续。需要撤销时，管理员指定完整子指纹和原因。

```sh
arbord revoke "$PRIMARY" "$SUB" --reason compromised
arbord show "$PRIMARY"
arbor status
```

主密钥锁定时先冻结该子密钥的 Arbor 权限，随后在解锁时补签撤销。只有实际包含撤销签名的公开证书才能向外部验证者传递撤销。外部工具和目录的回读结果另行记录。

## 算法范围

| 输入 | 用途 | 版本 |
| --- | --- | --- |
| `25519` | S、A 或 E。v4 使用传统 EdDSA/ECDH，v6 使用 Ed25519/X25519 | v4、v6 |
| `p256` | S、A 使用 ECDSA，E 使用 ECDH | v4、v6 |
| `mlkem768` | ML-KEM-768 + X25519，E | v4、v6 |
| `mlkem1024` | ML-KEM-1024 + X448，E | v6 |
| `mldsa65`、`mldsa87` | ML-DSA-65 + Ed25519、ML-DSA-87 + Ed448，S 或 A | v6 |
| `slhdsa128s`、`slhdsa128f`、`slhdsa256s` | SLH-DSA-SHAKE，S 或 A | v6 |
| 已有 RSA 3072 / 4096 | 导入已有主密钥，沿用和续期已经绑定的子密钥，拒绝新增 RSA 绑定 | 按导入身份核验 |

依照 [RFC 9580 的绑定格式](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.1.8)，设备对主钥和子钥产生 `0x19` 反向签名。Arbor 对 S 和纯 A 都要求该签名，并另验一次新鲜的持钥证明。签发器在 `0x18` 绑定签名中嵌入反向签名。E 使用单收件人的 OpenPGP 加密挑战。续期按子密钥原始创建时间计算新的有效期。撤销使用 `0x28`。七种后量子算法的组合与版本限制见 [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html#section-2.1)。

## 多把 E 与本地工具

```sh
arbor issue --usage e --managed --algorithm p256
arbor issue --usage e --managed --algorithm mlkem768
arbor upload "$E1"
arbor upload "$E2"
arbord grant "$PRIMARY" "$OTHER_DEVICE" "$E1" "$E2"
```

在另一台已注册设备上运行 `arbor download "$E1" "$E2"`。批量领取使用同一个用户口令，口令不同时分开领取。领取成功后，密钥在本机改用该设备的口令保护。用 `arbord grant "$PRIMARY" "$OTHER_DEVICE" "$E1" --withdraw` 阻止后续下载。已经保存的副本无法远程收回。每把新 E 都要单独授权。

卡内 E 使用 `arbor issue --usage e --card "$CARD_SUB"`，需要已有 v4 OpenPGP 卡解密槽的完整指纹。卡内私钥始终由卡操作。卡内 E 不进入托管或软件导入流程。

默认只更新 Arbor 本地公开证书。以下命令按需启用外部公开同步，两个目标独立回读并记录结果。`install` 需要显式确认，才会把选中的软件子私钥另存到相应工具。请先用隔离的测试密钥库试用。

```sh
arbor sync --gpg-home "$PWD/.arbor/gpg" --sq-home "$PWD/.arbor/sq"
arbor install "$SUB" --target gpg --confirm
arbor sync --disable-sq
```

更多操作见[运行与恢复](docs/operations.md)，其中包含 HTTPS 分权部署、自动解锁、换钥审批、目录发布和备份还原。
