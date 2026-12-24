# Arbor 运行与恢复

[返回快速上手](../README.md) · [客户端管理](administration.md) · [系统架构](architecture.md) · [安装、远程导入与升级](deployment.md) · [验收记录](validation.md)

下文的指纹参数均为完整十六进制指纹。`PRIMARY`、`DEVICE`、`SUB`、`ID` 分别取自产生该对象的命令输出。时间长度以秒为单位，JSON 中的到期时间是 Unix 时间戳。示例中的域名、目录和指纹变量应替换成部署值。

## 进程与权限

| 进程 | 权限与职责 |
| --- | --- |
| `arbord run` | 签发账户持有私有数据目录、自动解锁凭据和管理套接字，串行处理 SQLite 写入和主密钥操作。 |
| `arbord gateway` | 网络账户可连接设备套接字，持有 HTTPS 证书和 TLS 私钥，可对外访问已配置的 HKPS 与 WKD，可写独立的静态文件目录。 |
| `arbord` 管理子命令 | 使用签发账户连接 `$ARBORD_HOME/admin.sock`。该套接字不监听 TCP。 |
| `arbor admin` | 在可信电脑上经 SSH 或独立配对的 HTTPS 凭据管理签发器。管理方式见[客户端管理](administration.md)。 |
| `arbor` | 每台设备保存自己的身份密钥、业务子密钥、待办和已验证证书。 |

生产环境应使用不同的系统账户。签发目录用 `0700`，管理套接字用 `0600`。把共享运行目录交给签发账户，组内只包含需要连接的网络账户。共享目录允许组搜索和读取，禁止组写入、禁止其他用户访问。例如在 Linux 上可使用签发账户所有、共享组所属的 `2750` 目录，让新设备套接字继承组。启动后核对设备套接字的属组和 `0660` 模式。网关无需访问签发目录。

签发进程示例。省略 `--credentials-dir` 时也可使用宿主系统提供的 `CREDENTIALS_DIRECTORY` 环境变量。没有凭据目录时，所有主密钥均从锁定状态开始。

```sh
export ARBORD_HOME=/var/lib/arbor/signer
arbord run --socket /run/arbor/device.sock --credentials-dir /run/credentials/arbor
```

网络进程示例。TLS 证书文件包含证书链，私钥只能由服务账户读取。签发器与网关可独立重启。

```sh
arbord gateway --socket /run/arbor/device.sock \
  --listen 0.0.0.0:8443 \
  --tls-cert /etc/arbor/chain.pem --tls-key /etc/arbor/tls.key \
  --wkd-root /srv/arbor/public --interval 60
```

设备从可信渠道取得 HTTPS 地址、服务标识和完整主指纹。使用私有 CA 时额外指定签发该 HTTPS 证书的根证书。`--ca-file` 在系统信任库之外增加根证书，服务标识用于请求作用域检查。使用公网受信证书时可省略 `--ca-file`。

```sh
arbor init --server https://arbor.example.org:8443 \
  --ca-file /path/to/ca.pem --service "$SERVICE" --primary "$PRIMARY"
```

设备请求使用 `POST /v1/request`，要求签名设备信封。管理请求使用 `POST /v1/admin`，仅转交认证加密的管理信封，外层请求体上限为 8 MiB。另有 `GET /healthz` 仅报告状态和版本，签发器不可达或恢复暂停时返回 503。每个来源 IP 限制为每分钟 240 次请求，最多同时处理 16 个，设备请求体上限 2 MiB。遇到反向代理时按实际 TCP 对端计数。使用 `--proxy-socket` 时所有设备与管理员共享同一配额，网关仅在私有 Unix 套接字上接收 HTTP，由本机代理终止 TLS。签发器独立检查设备签名、作用域、授权版本、时间偏差和请求随机数。设备和服务时钟需同步，允许的请求时间偏差为 90 秒，持钥挑战有效期为 5 分钟。

网络进程能看见所转交的公开数据、一次性邀请和用户口令保护的托管密文，也能延迟响应或影响发布结果。优先预绑定邀请的设备指纹。对关键撤销应独立核对目录。持钥证明只证明能使用密钥，无法远程证明设备从未导出过私钥，亦不提供硬件远程证明。签发主机或解锁进程被完全控制时，在线主密钥存在被滥用的风险。

## 主密钥与凭据

子密钥的新有效期受主密钥到期日限制。如果子密钥已经到达该上限，`arbor tick` 在续期窗口内会报告 `primary key expiration prevents renewal`。这时需要管理员处理主密钥有效期。重复解锁、换设备或重试同一请求都无法延长这个上限。Arbor 不会自动延长主密钥的有效期。

- 默认使用手动模式。执行 `arbor admin unlock "$PRIMARY" --seconds 900`，交互输入 Arbor 签发器口令。签发器在解密后释放口令，只在内存中保留签名器。默认超时 15 分钟，最长 24 小时。`arbor admin lock "$PRIMARY"` 可立即移除运行中的签名器，重启后手动模式始终锁定。
- 自动模式需另行在签发主机配置外部凭据。首次导入时添加 `--auto`，或在重设策略时添加该参数。开启此选项只记录策略，导入不会在服务端生成口令文件。外部凭据内容为 Arbor 签发器口令。重启时签发器逐把读取 `凭据目录/完整大写主指纹`。凭据错误只阻止对应主密钥解锁。手工锁定自动模式的密钥后，下一次自动解锁发生在服务重启时。
- 需要口令的 CLI 默认从终端读取。使用凭据文件时请区分[导入和解锁的参数](administration.md#导入已有主密钥)。`import` 的 `--password-file` 只在本机解密原密钥，`--signer-pass-file` 保护新副本。`unlock` 的 `--password-file` 会交给签发器。凭据文件必须是 `0600` 或 `0400` 的普通文件，禁止符号链接，内容为一行非空 UTF-8 文本，最多 4096 字节。不要在命令行、日志或 SQLite 中记录明文口令。
- 主密钥文件、设备身份、本地软件子密钥和标准托管子密钥采用 OpenPGP 的 Argon2 S2K 与 AES-256-OCB 保护。托管口令在用户设备输入，可以与原 GPG 口令相同。签发器口令应单独设置。用户遗失全部副本和口令后，签发器无法还原托管子密钥。GnuPG v5 Kyber 的专用封装与限制见[兼容说明](architecture.md#重复导入与密文托管)。

`arbor admin edit "$PRIMARY" --window 1209600` 只调整续期窗口，其他字段保持不变。`arbor admin policy` 执行**整项替换**。以下示例启用自动解锁和自助换钥。省略 `--self-rotate` 表示重新要求管理员审批。省略 `--auto` 回到手动解锁并锁定该主密钥。变更策略会清除未用邀请和未签发的审批，已经签发但尚未确认的换钥需要复核。

```sh
arbor admin policy "$PRIMARY" --lifetime 7776000 --window 1209600 --auto --self-rotate
arbor admin info
arbor admin show "$PRIMARY"
arbor admin audit "$PRIMARY"
```

## 注册和换钥

`arbor admin invite` 默认有效 900 秒，最长 7 天。签发器只存邀请摘要。`arbor admin cancel-invite "$PRIMARY" "$HASH"` 使其失效。注册、消费邀请和最初的领取授权在同一事务中完成。

`arbor admin scope "$PRIMARY" "$DEVICE" --issue s,a,e --managed --e-slots 4` 修改设备的初始签发额度，已使用的名额继续计入。该命令不改变已有子密钥归属或下载权。需要停止设备全部访问时使用 `arbor admin disable "$PRIMARY" "$DEVICE"`，按输出复核已签发的密钥和领取历史。停用不会自动撤销其他设备正在使用的共享 E。

```sh
arbor rotate "$SUB" --algorithm p256
arbor admin show "$PRIMARY"
arbor admin decide "$PRIMARY" "$DEVICE" "$ID" --approve
arbor resume "$ID"
```

自助模式要求同一设备证明持有新旧专用子密钥。审批模式中，管理员应先核对注册、用途、新旧指纹和申请编号，可用 `--reject` 拒绝尚未签发的申请。新绑定签发后，设备验证证书和本地密钥，再请求撤销旧钥。中途断线时两把密钥可能同时有效。确认阶段的授权过期或发生策略变更时，管理员复核后重新批准原编号。若不准备继续使用已经签发的密钥，需要显式撤销它。

若需在注册设备前托管软件 S、A、E，可用 [`arbor admin import --managed`](administration.md#导入已有主密钥)。已注册设备可以直接用 `arbor import-sub "$SUB" --from-gpg` 或 `--file /private/backup.pgp` 导入一把已分配的标准软件子密钥，仅存本机。`assign` 面向该证书中用途匹配、仍有效的子密钥。对于签名 S，必须有有效反向签名。GnuPG 既有纯认证 A 可省略反向签名。分配所有者不会同时授予密文领取权限。

```sh
arbor prepare-sub --primary "$PRIMARY" --sub "$SUB" --file /path/to/backup.pgp --out /private/sub.pgp
arbor admin assign "$PRIMARY" "$DEVICE" "$SUB" --usage e --custody managed
arbor import-sub "$SUB" --file /private/sub.pgp
arbor upload "$SUB"
```

`upload` 由拥有该标准托管子密钥的注册设备发起。客户端重新保护私钥，上传、回读并解锁自测成功后才确认新版本。再次上传可更换口令。授权下载不会自动授予续期、换口令或给其他设备发放权限。更换共享 E 时先新签发、上传和分配新指纹，验证新设备可用后再决定何时撤销旧 E。保留旧密钥的本地副本用于历史密文。撤销或过期的子密钥不再通过在线领取接口下发。

卡内 E 使用 v4 解密槽。`arbor card "$CARD_SUB" --out /private/card-public.pgp` 可比对卡内指纹和读出的公钥。若卡片不能完整重建 KDF 参数，可从可信来源取得精确二进制 Public-Subkey 包，通过 `--card-packet` 提供，解密证明阶段仍需匹配卡内指纹。既有 RSA 卡只能用 `assign --usage e --custody card` 接续。无人值守的 `tick` 会提示需要插卡，交互时用 `arbor tick --interactive-card`。

## 公开发布

每个目标以主指纹与目标名唯一标识。`arbor admin show` 列出完整 UID。按原始字符串逐个允许，包含姓名、备注及邮箱。若过滤后主密钥到期时间改变，发布会被拒绝。

```sh
arbor admin target "$PRIMARY" external --hkps https://keys.example.org \
  --uid 'Work <alice@example.org>'
arbor admin target "$PRIMARY" local --wkd \
  --uid 'Work <alice@example.org>' --uid 'Other <other@example.org>'
arbor admin show "$PRIMARY"
```

外部 HKP 只通过 HTTPS 访问。上传使用 `/pks/add`，再用 `/pks/lookup` 按完整主指纹回读，禁止跟随重定向。密钥服务器可能另行要求邮箱验证、过滤 UID，或不支持某种算法。绑定回读成功不代表邮箱可检索。

自建 WKD 采用[高级目录方式](https://datatracker.ietf.org/doc/html/draft-koch-openpgp-webkey-service-22#section-5)，每个地址只发布该地址获准的 UID。需要由现有静态 HTTPS 服务将 `https://openpgpkey.example.org/.well-known/openpgpkey/example.org/` 对应到 `$WKD_ROOT/.well-known/openpgpkey/example.org/`。为 `hu/` 下的无扩展名文件提供二进制内容。发布进程生成 `policy` 文件，原子替换公钥，并通过实际 HTTPS 地址回读。静态站点与签发数据目录必须分开。

网关默认每 60 秒重试待发布目标。`--interval 0` 关闭网关内的发布循环。手动重试用 `arbord publish --socket /run/arbor/device.sock --wkd-root /srv/arbor/public`。私有发布站点可以添加 `--publish-ca` 指向受信 CA。发布失败不回滚签发。

| `arbor admin show` 字段 | 意义 |
| --- | --- |
| `desired`、`config` | 最新证书版本和该目标的配置版本。 |
| `verified`、`verified_config` | 已回读确认的版本。禁用时表示清理或停发已处理。 |
| `delivery-failed` | 提交失败，下次重试当前版本。 |
| `submitted-readback-unconfirmed` | 已提交但尚未验证。HKPS 下次只回读，重新设置目标可显式重发。 |
| `needs-review` | 从备份或停用状态恢复后尚未重新批准该目标。 |
| `withdraw-wkd` | 在 WKD 清理完成前恢复了主密钥，旧文件仍待清理。 |

重复配置同名目标会替换 UID 清单。更换 HKPS 端点请另用目标名。用 `arbor admin target "$PRIMARY" local --wkd --disable` 停发并清理受管 WKD 文件。HKPS 停发使用 `--hkps 原始地址 --disable`。移除某个 UID 无法撤回第三方已经保存的副本。已经停发的历史目标需要单独核实旧证书与撤销传播情况。

## 备份与还原

离线保留原始主密钥备份和主密钥撤销凭据。定期安全备份签发目录中的 `arbor.sqlite3`、`keys/` 及存在时的 `admin.key`。简单做法是关闭网关和签发器，连同现存 WAL 文件一起复制数据库。解锁凭据单独保存。每台设备的私有目录也需独立备份，服务端没有设备专用私钥。妥善保存备份之后的独立可信记录，例如 `arbor admin export "$PRIMARY" --out public.pgp`、`arbor admin show "$PRIMARY"` 的证书版本、密文版本与校验值，以及最新停用、撤销和 UID 配置。备份自身不能证明自己是最新版本。

1. 在网络入口关闭的情况下恢复到私有目录，以 `arbord run --recovery` 启动。每次传入该参数都会重新进入隔离状态。旧 HTTPS 管理凭据、邀请、下载授权和未完成的签发审批失效，设备需复核，自动解锁和旧发布配置被停用。
2. 用 `arbor admin use ssh` 切回 SSH，或从签发器本机使用管理套接字。逐主密钥核对独立保存的公开证书和最近可信版本。使用 `arbor admin reconcile "$PRIMARY" --file public.pgp --revision "$REVISION"` 合并已签名的公开记录，补回撤销。无可靠依据的主密钥保持隔离。
3. 用 `arbor admin recovery --resume` 结束全局暂停。逐台核实设备后重新 `approve`，对已经失陷的设备执行 `disable`。需要恢复托管密文时用 `arbor admin review-escrow "$PRIMARY" "$SUB" --version "$VERSION" --checksum "$CHECKSUM"` 验证独立记录，再重新 `grant`。丢失的新密文不能靠旧快照重建。
4. 核查 WKD 路径、主密钥策略和 UID 清单后，显式重设各个目标及所需解锁方式。检查待撤销队列和 `arbor admin info`，再开放网关，重新配对可信管理员，确认设备刷新、密文领取及目录回读。

如果主密钥可能已经泄露，应先隔离签发主机，按独立保存的主密钥撤销和迁移流程处理。只撤销一把子密钥无法恢复主密钥的可信性。
