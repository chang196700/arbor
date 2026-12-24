# Arbor

Arbor 用已有或新建的 OpenPGP 主密钥给设备签发子密钥。设备保留专用私钥，服务端用主密钥签发标准绑定、更新期限和撤销子密钥。已有软件签名（S）、认证（A）和加密（E）子密钥可以按指纹选择，在本机用托管口令加密后上传。智能卡私钥留在卡上。

本仓库提供 Rust 实现、设备与管理客户端 `arbor`、服务端 `arbord` 和可重复运行的测试。使用真实身份前，请先用测试密钥验证部署、备份和恢复。离线保存原始主密钥和撤销凭据。

[下载发行版](https://github.com/chang196700/arbor/releases/latest) · [客户端管理](docs/administration.md) · [系统架构](docs/architecture.md) · [部署、导入与更新](docs/deployment.md) · [运行与恢复](docs/operations.md) · [测试与限制](docs/validation.md)

## 安装与更新

GitHub Actions 为 macOS 和 GNU/Linux 的 x86_64、ARM64 发布独立可执行文件。首次安装请按[部署指南](docs/deployment.md)选择平台并校验文件。后续可匿名运行以下命令。

```sh
arbor update --check
arbor update
arbord update --check
sudo /usr/local/bin/arbord update --restart
```

最后一条适用于仓库提供的 systemd 部署，安装新版后会重启签发器和网关。手动解锁的主密钥会重新锁定。

## 从本机管理远程签发器

首次导入或创建主密钥前，先将签发器 `arbord` 和客户端 `arbor` 都升级至 **0.4.0 或更高版本**。核对 SSH 主机密钥，确保 SSH 账户能访问管理套接字。

```sh
arbor admin init --ssh root@signer.example.org
arbor admin info
gpg --list-secret-keys --with-fingerprint
PRIMARY='完整主指纹'
arbor admin import --primary "$PRIMARY" --from-gpg
arbor admin edit "$PRIMARY" --label work
arbor admin show "$PRIMARY"
```

`init` 保存连接与服务标识。标准部署无需指定远程目录。首次 `import` 在本机用新的 Arbor 签发器口令重新保护主私钥副本，发送公开证书、加密副本和持钥证明。**导入请求不携带口令**。GnuPG 密钥库不会被改写。重复导入会按主指纹合并，保留现有密文、设备授权、策略和锁定状态。也可以用 `arbor admin create --uid 'Example <me@example.org>'` 在本机新建主密钥，先保存备份与撤销凭据，再导入。

默认手动解锁。需要签发时运行 `arbor admin unlock "$PRIMARY"`，输入 **Arbor 签发器口令**。该口令此时通过管理通道交给可信签发器，服务端不保存口令，默认 15 分钟后重新锁定。用 `arbor admin lock "$PRIMARY"` 可提前锁定。原 OpenPGP 口令和子密钥托管口令只在持钥端使用。自客户端 0.4.1 起，两者可以相同。请为签发器设置不同的口令。

[客户端管理指南](docs/administration.md)介绍独立 HTTPS 凭据、设备授权、证书编辑和删除恢复。管理端可以同时配置 SSH 与 HTTPS，单次选择用 `arbor admin --via https info`。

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

### 2. 导入主密钥

在终端二配置本机管理套接字。示例用独立管理目录，避免改变已经配好的远程连接。将示例值替换为测试主指纹和备份路径。

```sh
umask 077
export PATH="$PWD/target/release:$PATH"
export ARBORD_HOME="$PWD/.arbor/server"
export ARBOR_ADMIN_HOME="$PWD/.arbor/test-admin"
export ARBOR_HOME="$PWD/.arbor/laptop"
arbor admin init --socket "$ARBORD_HOME/admin.sock"
PRIMARY='完整的主密钥指纹'
arbor admin import --primary "$PRIMARY" --file /path/to/test-secret.pgp
arbor admin unlock "$PRIMARY" --seconds 900
arbor admin info
```

客户端在本机验证源口令和新副本。签发器核对主指纹、保护格式和持钥证明，成功后保持锁定。`unlock` 只解锁指定主密钥。默认签发期限 90 天，最后 14 天可自动续期，均受主密钥到期时间限制。通过第二次 `import` 添加其他主密钥，各自维护策略和证书版本。

如需同时托管已有软件子私钥，先预览，再按用途或完整子指纹选择。同一命令可以重复执行。省略 `--managed` 时仅处理主密钥和公开证书。

```sh
arbor admin import --primary "$PRIMARY" --from-gpg --managed --dry-run
arbor admin import --primary "$PRIMARY" --from-gpg --managed "$SUB1,$SUB2"
```

单独写 `--managed` 会选择全部有效且受支持的软件 S、A、E。签名和认证密钥的每个副本都能代表同一身份，建议只向确有需要的设备授权。详见[导入与合并](docs/administration.md#导入已有主密钥)。

### 3. 注册设备

把 `arbor admin info` 输出里的 `service` 填入下方。设备身份、业务子密钥和缓存保存在 `ARBOR_HOME` 中。每个服务、主指纹和设备组合使用独立的目录。

```sh
SERVICE='签发器的服务标识'
arbor init --server "unix://$ARBORD_HOME/device.sock" --service "$SERVICE" --primary "$PRIMARY"
```

将 `arbor init` 返回的完整 `device` 指纹经可信渠道交给管理员。以下两条注册路径任选一条。

**预发一次性邀请**。管理员把邀请绑定到设备指纹，并指定允许申请的用途。示例中 S 和 A 各有一个初始名额，所有类型的 E 共享三个名额。邀请文件需要安全交给该设备，使用后妥善清理。

```sh
DEVICE='设备身份指纹'
arbor admin invite "$PRIMARY" --device "$DEVICE" --issue s,a,e --managed --e-slots 3 --out .arbor/invite
arbor enroll --invitation-file .arbor/invite
```

**先申请，后审批**。设备执行 `arbor enroll`。管理员用 `arbor admin show "$PRIMARY"` 查看待审批记录，核对指纹后执行下列命令。设备随后运行 `arbor status`。注册回执丢失时也先查询状态。

```sh
arbor admin approve "$PRIMARY" "$DEVICE" --issue s,a,e --managed --e-slots 3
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
arbor admin revoke "$PRIMARY" "$SUB" --reason compromised
arbor admin show "$PRIMARY"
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

依照 [RFC 9580 的绑定格式](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.1.8)，设备对主钥和子钥产生 `0x19` 反向签名。Arbor 签发和续期时对 S 和纯 A 都要求该签名，并另验一次新鲜的持钥证明。签发器在 `0x18` 绑定签名中嵌入反向签名。E 使用单收件人的 OpenPGP 加密挑战。续期按子密钥原始创建时间计算新的有效期。撤销使用 `0x28`。七种后量子算法的组合与版本限制见 [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html#section-2.1)。

## 托管子密钥与本地工具

```sh
arbor issue --usage e --managed --algorithm p256
arbor issue --usage e --managed --algorithm mlkem768
arbor upload "$E1"
arbor upload "$E2"
arbor admin grant "$PRIMARY" "$OTHER_DEVICE" "$E1" "$E2"
```

在另一台已注册设备上运行 `arbor download "$E1" "$E2"`。批量领取使用同一个用户口令，口令不同时分开领取。领取成功后，密钥在本机改用该设备的口令保护。用 `arbor admin grant "$PRIMARY" "$OTHER_DEVICE" "$E1" --withdraw` 阻止后续下载。已经保存的副本无法远程收回。每把托管子密钥都要单独授权。已导入的软件 S、A 也使用相同的 `grant` 与 `download` 命令。

卡内 E 使用 `arbor issue --usage e --card "$CARD_SUB"`，需要已有 v4 OpenPGP 卡解密槽的完整指纹。卡内私钥始终由卡操作。卡内 E 不进入托管或软件导入流程。

默认只更新 Arbor 本地公开证书。以下命令按需启用外部公开同步，两个目标独立回读并记录结果。`install` 需要显式确认，才会把选中的软件子私钥另存到相应工具。请先用隔离的测试密钥库试用。

```sh
arbor sync --gpg-home "$PWD/.arbor/gpg" --sq-home "$PWD/.arbor/sq"
arbor install "$SUB" --target gpg --confirm
arbor sync --disable-sq
```

更多操作见[运行与恢复](docs/operations.md)，其中包含 HTTPS 分权部署、自动解锁、换钥审批、目录发布和备份还原。
