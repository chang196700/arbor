# 从客户端管理 Arbor

[快速上手](../README.md) · [部署与升级](deployment.md) · [系统架构](architecture.md) · [运行与恢复](operations.md)

在可信电脑上运行 `arbor admin` 即可管理签发器中的多把主密钥。无需注册成业务设备，也不必把主密钥备份复制到服务器。管理员可以签发授权、编辑公开证书、停用身份和永久删除数据，请只向可信人员授予权限。

## 连接一次，后续直接使用

### SSH

先通过可信渠道核对 SSH 主机密钥。标准部署使用 `/usr/local/bin/arbord` 和 `/var/lib/arbor`。指定一个有权访问 `admin.sock` 的 SSH 账户或本机 SSH 别名。

```sh
arbor admin init --ssh root@signer.example.org
arbor admin config
arbor admin info
```

初始化会连接服务器并固定 `service`。已有可信服务标识时可增加 `--service "$SERVICE"`。自定义签发目录可在初始化时加 `--server-home /srv/arbor`。SSH 非标准端口、身份文件和跳板机可配置在 `~/.ssh/config`。一次性连接用 `arbor admin --ssh signer info`，不会修改已保存的连接。

### 将同一台电脑配对到 HTTPS

```sh
SERVER=https://signer.example.ts.net:10443
arbor admin --via ssh pair --name laptop --server "$SERVER"
arbor admin --via https info
arbor admin administrators
```

首次配对在本机生成独立的 `credential.key`，通过 SSH 登记公钥并校验 HTTPS 连接。配对成功后 HTTPS 可独立工作。既有 SSH 默认连接保持不变。遇到 DNS 或代理干扰时可给 `pair` 增加 `--connect-ip 100.64.0.1`，替换为实际的内网地址。TLS 始终验证 `--server` 中的域名。自建 CA 用 `--ca-file /path/to/ca.pem`。

```sh
arbor admin use https
arbor admin info
arbor admin use ssh
```

`use` 验证连接后保存默认方式。`--via` 只覆盖本次操作。连接失败时会报错，不会自动切换。管理员名单中的 `id` 对应 `arbor admin config` 中的 `https.id`。丢失设备时，立即在可信终端执行 `arbor admin --via ssh deauthorize "$ID"`。该操作撤销 HTTPS 权限，SSH 账户和密钥需单独处理。

### 授权另一台只有 HTTPS 的电脑

1. 新电脑执行 `arbor admin keygen`，把输出的 `public_key` 交给管理员。私钥留在新电脑。
2. 管理员独立核对公钥及接收人，执行 `arbor admin --via ssh authorize --name workstation --public-key "$PUBLIC" --out ticket.json`。
3. 通过可信渠道传输票据和服务标识。新电脑执行 `arbor admin init --ticket ticket.json --server "$SERVER" --service "$SERVICE"`，再用 `arbor admin info` 验证。票据内有签发器公钥，需防止被替换。只有持有匹配私钥的客户端能使用它。

HTTPS 管理员有该签发器内所有主密钥的日常管理权，包括删除和永久删除。管理员登记、取消授权以及灾难恢复仅允许 SSH 或本机管理套接字。HTTPS 要求时钟偏差不超过 90 秒。进入灾难恢复模式会撤销所有 HTTPS 授权，复核完成后重新配对。

### 本机管理和配置目录

本机签发器可用 `arbor admin init --socket /absolute/path/to/admin.sock`。管理配置默认保存在 `$XDG_CONFIG_HOME/arbor/admin`，未设置时使用 `~/.config/arbor/admin`。每个目录绑定一个服务，切换服务用 `--admin-home` 或 `ARBOR_ADMIN_HOME`。设备用的 `--home` 和 `ARBOR_HOME` 独立生效。

目录权限为 `0700`，`config.json` 与 `credential.key` 为 `0600`。凭据文件本身没有额外的解锁口令。保护好电脑账户、磁盘与备份，勿提交或发送此文件。配置查询不会显示私钥。

## 导入已有主密钥

**请先将两端升级至 0.4.0 或以上。** 旧客户端会随首次导入发送原口令，不能靠单独升级服务端阻止旧客户端发送。新版客户端在读取公开证书后检查签发器能力，发现旧服务端会在从 GnuPG 导出私钥前停止。离线预览仍可用。

先离线备份密钥和撤销凭据。`sec` 下的完整主指纹去掉空格后，v4 为 40 位十六进制，v6 为 64 位。首次导入需要可导出、具备认证能力、受口令保护的主私钥。卡内主私钥和离线占位符不能用于文件签发器。

```sh
gpg --list-secret-keys --with-fingerprint --with-subkey-fingerprint
PRIMARY='完整主指纹'
arbor admin import --primary "$PRIMARY" --from-gpg --managed --dry-run
```

预览在本机读取公开证书和 GnuPG 持钥标记，无需管理连接，不会导出私钥。`storage` 标明 `software`、`card`、`missing` 或 `stub`，`eligible` 表示密钥可以选择，`selected` 表示本次已选。按 `fingerprint` 复制完整子指纹，不要使用短 ID 或截断的分组显示。需要指定 GnuPG 密钥库时添加 `--gpg-home /private/gnupg`。

下列方式任选一种。之后可以重复执行或更改所选子密钥，补齐缺失的密文。

```sh
# 默认仅导入主密钥和完整公开证书
arbor admin import --primary "$PRIMARY" --from-gpg

# 选择指定的两把软件子密钥
arbor admin import --primary "$PRIMARY" --from-gpg --managed "$SUB1,$SUB2"

# 按用途选择已有的签名和认证子密钥
arbor admin import --primary "$PRIMARY" --from-gpg --managed s,a

# 包含所有符合条件的软件 S、A、E，跳过卡片和占位符
arbor admin import --primary "$PRIMARY" --from-gpg --managed

# 从同一身份的 OpenPGP 备份导入，选取软件 E
arbor admin import --primary "$PRIMARY" --file /private/backup.pgp --managed e
arbor admin show "$PRIMARY"
```

**首次导入的口令提示**

GnuPG 可能先通过 pinentry 询问本地导出口令。Arbor 会分开导出公开证书、主私钥和每把选中的软件子私钥。以下提示按操作顺序列出，未涉及的步骤会跳过。

| 终端提示 | 输入内容 | 使用范围 |
| --- | --- | --- |
| `New Arbor signer passphrase` 和 `Repeat Arbor signer passphrase` | 为签发器副本新设的独立口令，输入两次 | 导入时仅本机使用。日后 `unlock` 使用这一口令。 |
| `Original OpenPGP primary passphrase` | 现有 GPG 主私钥或备份的原口令 | 仅供本机解密源主私钥。 |
| `New escrow passphrase` 和 `Repeat escrow passphrase` | 托管口令，输入两次。可以与原 GPG 口令相同 | 持钥端加密，获授权的设备领取时自行输入。 |
| `Source passphrase for <指纹>` | 对应软件子私钥当前的源口令 | 本机逐把解锁。即使与原主密钥口令相同，也可能需要重新输入。 |

**首次导入结束后仍处于锁定状态。** 原密钥库和备份不变。客户端不会把上述口令写入管理配置或放入导入请求。源密钥解锁失败、确认口令不一致或中途取消时，本批密钥不会提交。

从客户端 0.4.1 起，**托管口令可以与原主密钥或软件子密钥的口令相同**。在托管提示中输入并确认即可，无需额外参数。Arbor 仍会逐把询问源口令。复用时，领取设备上输入的托管口令也是原 GPG 口令，请只在可信设备上使用。

签发器口令在手动解锁时会传给服务器，因此应单独设置。客户端会拒绝本次导入中与签发器口令相同的源口令或托管口令。补充导入时不会重新询问已有的签发器口令，也无法替你核对它。

**手动解锁是默认模式。** 只在需要签发时执行以下命令。

```sh
arbor admin unlock "$PRIMARY" --seconds 900
arbor admin info
# 完成操作后可提前锁定
arbor admin lock "$PRIMARY"
```

`Arbor signer passphrase (sent to signer for unlock)` 要求输入新设的签发器口令。此时输入的值通过选定管理通道发送到可信签发器，包括输错的值。请勿输入 GPG 原口令或托管口令。签发器解密后释放口令，签名器只保留在内存中，默认 900 秒、最长 86400 秒。手动锁定、超时或进程退出都会结束本次解锁。`--auto` 仅用于明确选择[外部凭据自动解锁](operations.md#主密钥与凭据)的部署。

**凭据文件可选。** `import` 的 `--password-file` 是本机源主口令文件，`--signer-pass-file` 是新的签发器口令文件，`--escrow-pass-file` 是本机托管口令文件。标准子密钥优先读取 `--source-pass-file`，其次读取 `--password-file`，均未提供时逐把提示。`create` 和 `unlock` 的 `--password-file` 指签发器口令文件。不要把 `import` 用的源口令文件传给 `unlock`。所有凭据文件只能本人读取。默认交互流程无需创建任何口令文件。

**预览成功，导出时报 `Inappropriate ioctl for device`**

预览不会触发私钥解锁。实际导出时，终端版 pinentry 需要知道在哪个终端询问口令。从 0.3.1 起，Arbor 会通过 `GPG_TTY` 把当前前台终端传给本地 GnuPG 子进程。即使标准输入被重定向，也会检查标准错误和标准输出。找不到前台终端时沿用已有环境设置。Arbor 不会修改 shell 配置，也不会把上述口令文件传给 GnuPG。

遇到这个错误时，在交互终端运行 `arbor --version`，旧客户端先用 `arbor update` 升级。确认两端都已升级后，检查 `tty` 是否显示设备路径。可按 [GnuPG 的说明](https://www.gnupg.org/documentation/manuals/gnupg/Invoking-GPG_002dAGENT.html) 执行 `export GPG_TTY="$(tty)"`，在同一终端重试原命令。若仍报错，检查本机 gpg-agent 的 pinentry 程序能否在该终端或图形会话中显示。

**重复导入会发生什么**

同一主指纹在服务端已有记录时，客户端无需再次导出主私钥，可以使用纯公钥文件、部分子密钥备份或 GnuPG。每次处理一张证书。客户端读取单个输入上限为 16 MiB，发送的证书包最多 4 MiB。服务端合并 UID、子密钥、签名和撤销，保留原有主私钥、解锁配置、标签、策略及有效的设备授权。旧备份不能撤回已经合并的撤销。停用的身份需要先 `restore`。

| 输出 | 含义 |
| --- | --- |
| `status: imported` | 首次录入主密钥 |
| `status: merged` | 公开证书有更新，或补充了子私钥密文 |
| `status: unchanged` | 无需改动，可以安全重试 |
| `managed_added` / `managed_kept` | 本次新增以及保留原密文的子密钥指纹 |

只有公开证书发生变化时才增加 `revision`，按已有 UID 白名单重新安排发布，并清理基于旧证书的未完成申请。若发布设置不再适用，目标会标记为 `needs-review`。导入不会给设备自动授权，不会覆盖现有密文或把已登记的设备专用、卡内子密钥转成托管。发生冲突时本批回滚。通信中断后可查 `arbor admin show "$PRIMARY"` 或重试。

**领取与恢复**

```sh
# 管理员授权一台已注册设备
arbor admin grant "$PRIMARY" "$DEVICE" "$SUB"
# 在目标设备执行
arbor download "$SUB"
arbor sync --gpg-home "$HOME/.gnupg"
arbor install "$SUB" --target gpg --confirm
# 管理员撤回后续领取权限
arbor admin grant "$PRIMARY" "$DEVICE" "$SUB" --withdraw
```

领取后密钥由设备口令保护。`install` 是单独的显式操作。授权不会授予续期或换口令权限，撤回授权无法收回已有副本。S 和 A 的副本可用于代表相同身份签名或认证，请限制领取设备。

GnuPG v4 证书上的 `ky768_cv25519` 和 `ky1024_cv448` 使用 GnuPG v5 子密钥格式。Arbor 支持验证绑定、保留原指纹、加密托管和恢复至支持该算法的 GnuPG。恢复保留原 GnuPG 保护，请保留原口令和托管口令。不要给这两类密钥的 `install` 指定 `--protection-file`。它们不能通过 `sq` 恢复或在 Arbor 内签发、续期、签发撤销。需要撤销时在 GnuPG 中操作后重新导入公开证书。标准 RFC 9980 ML-KEM 走独立的原生路径。

## 新建主密钥

```sh
arbor admin create --uid 'Example <me@example.org>' --key-version 6 --algorithm 25519
```

客户端要求输入两次新的 Arbor 签发器口令，在本机生成仅用于认证的主密钥。创建请求也不携带口令，签发器默认锁定。默认 v4、`25519`、无到期日，可多次传入 `--uid`。可选 `p256`。v6 还支持 `mldsa65`、`mldsa87`、`slhdsa128s`、`slhdsa128f`、`slhdsa256s`，先确认收件人软件兼容。`--expires-in` 指定有效秒数。设备的 S、A、E 待注册后分别签发。

客户端**先保存本机备份，再导入签发器**。默认路径为管理目录下的 `backups/<主指纹>/`，可用 `--backup-dir /private/archive` 指定父目录。输出中的 `primary` 是完整主指纹，`backup` 是实际目录。请将三个文件离线妥善保存。

| 文件 | 内容 |
| --- | --- |
| `primary.pgp` | 受新口令保护的主私钥和初始证书。导入中断时可作为 `--file` 的输入。 |
| `public.pgp` | 初始公开证书。后续以 `admin export` 取得更新。 |
| `revocation.sig` | 可撤销整个主密钥的 OpenPGP 签名包。未经决定撤销前应保密。 |

## 编辑与签发授权

```sh
arbor admin list
arbor admin edit "$PRIMARY" --label work --window 1209600 --self-rotate false
arbor admin unlock "$PRIMARY" --seconds 900
arbor admin edit "$PRIMARY" --add-uid 'Example <other@example.org>'
arbor admin show "$PRIMARY"
arbor admin export "$PRIMARY" --out current.pgp
arbor admin audit "$PRIMARY"
arbor admin lock "$PRIMARY"
```

- `edit` 只修改指定字段。`--label` 是内部标签。`--lifetime`、`--window`、`--auto true|false` 和 `--self-rotate true|false` 调整签发策略。自动解锁还要求服务主机预置独立凭据。`--auto false` 会立即锁定。
- 新增 UID、用 `--revoke-uid` 撤销完整 UID、用 `--expires-in` 修改主密钥剩余有效秒数都需要先解锁。`0` 取消到期日。撤销 UID 会留下签名记录，不能删除最后一个有效 UID。发布清单按目标单独维护。策略或签名变更会使未使用邀请和未签发的审批失效。
- 邀请、票据和导出文件都写入运行命令的电脑，拒绝覆盖已有文件。`audit` 返回最近 500 条相关记录，HTTPS 管理变更带有 `administrator` 凭据编号。SSH 和本机调用按操作系统账户管理。

```sh
arbor admin invite "$PRIMARY" --device "$DEVICE" --issue s,a,e --managed --e-slots 3 --out invite
arbor enroll --invitation-file invite
```

第一条由管理员执行，第二条由持有邀请的设备在初始化后执行。也可先 `arbor enroll` 再 `arbor admin approve`。用 `admin grant` 分配托管 E 领取权限，`admin decide` 审批换钥，`admin revoke` 撤销指定子密钥，`admin target` 配置 WKD 和 HKPS。完整操作见[运行与恢复](operations.md)。

## 停用、恢复与永久删除

| 操作 | 影响 |
| --- | --- |
| `arbor admin delete "$PRIMARY"` | 立即锁定、关闭自动解锁、停止设备访问和发布，取消邀请与在途申请，安排清理自建 WKD 文件。保留密钥、证书、设备、托管密文、授权和审计。 |
| `arbor admin restore "$PRIMARY"` | 恢复原有设备与领取授权。主密钥保持锁定。自动解锁和发布目标需要显式重设。已中断的换钥需核对新旧子密钥。 |
| `arbor admin purge "$PRIMARY" --confirm "$PRIMARY"` | 只接受已停用的主密钥，要求重复完整主指纹，并等待 WKD 清理完成。永久移除服务中的主私钥文件、证书、设备关系、授权、托管密文和历史。保留删除事件及短期防重放记录。 |

`list` 和 `show` 中的 `deleted_at` 标识停用时间。停用与清除都不会生成 OpenPGP 撤销签名，也无法收回已经发布或下载的副本。永久清除不等同于磁盘安全擦除。离线备份、设备副本、系统解锁凭据需另外管理。丢失或泄露密钥时，先按[故障恢复流程](operations.md#备份与还原)处理撤销和通知。
