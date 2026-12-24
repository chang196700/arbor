# 安装、远程导入与更新

[使用说明](../README.md) · [客户端管理](administration.md) · [系统架构](architecture.md) · [运行与恢复](operations.md) · [发行版](https://github.com/chang196700/arbor/releases/latest)

## 首次安装

每个版本包含两种程序、四个平台的独立可执行文件和 `SHA256SUMS`。资产名称由程序名 `arbor` 或 `arbord` 加平台后缀组成。Linux 版本使用 glibc，在 Ubuntu 24.04 上构建。发布包随程序编译 OpenSSL，启用实体卡时还需要可用的 PC/SC 服务。

| 系统 | Apple Silicon 或 ARM64 | Intel 或 AMD x86_64 |
| --- | --- | --- |
| macOS | `aarch64-apple-darwin` | `x86_64-apple-darwin` |
| GNU/Linux | `aarch64-unknown-linux-gnu` | `x86_64-unknown-linux-gnu` |

在可信的终端中执行以下示例。修改 `target` 和 `program` 以匹配安装环境。下载、查询版本和校验 SHA-256 均可匿名完成。用 `gh` 复核签名证明是可选步骤。

```bash
set -e
repo=chang196700/arbor
tag=v0.2.1
target=aarch64-apple-darwin
program=arbor
asset="$program-$target"
work=$(mktemp -d)
curl -q -fsSL --proto '=https' --proto-redir '=https' \
  "https://api.github.com/repos/$repo/releases/tags/$tag" -o "$work/metadata.json"
digest=$(jq -er --arg tag "$tag" --arg asset "$asset" '
  select(.tag_name == $tag and .immutable and (.draft|not) and (.prerelease|not))
  | .assets[] | select(.name == $asset and .state == "uploaded")
  | .digest | select(test("^sha256:[0-9a-f]{64}$")) | ltrimstr("sha256:")
' "$work/metadata.json")
curl -q -fsSL --proto '=https' --proto-redir '=https' \
  "https://github.com/$repo/releases/download/$tag/$asset" -o "$work/$asset"
printf '%s  %s\n' "$digest" "$work/$asset" | shasum -a 256 -c -
```

在支持 [GitHub Release 证明校验](https://cli.github.com/manual/gh_release_verify-asset)的 GitHub CLI 中，可以额外执行以下操作。

```bash
gh release verify "$tag" -R "$repo"
gh release verify-asset "$tag" "$work/$asset" -R "$repo"
```

设备端安装到自己拥有且组和其他人不可写的目录。使用 Linux 服务时，先单独下载并校验目标服务器的 `arbord`，再以管理员权限安装。

```bash
if [ "$program" = arbor ]; then
  mkdir -p "$HOME/.local/bin"
  install -m 755 "$work/$asset" "$HOME/.local/bin/arbor"
  export PATH="$HOME/.local/bin:$PATH"
  arbor --version
else
  sudo install -m 755 "$work/$asset" /usr/local/bin/arbord
  /usr/local/bin/arbord --version
fi
```

## 仅限 Tailscale 内网的 Linux 服务

以下为首次安装示例，主机需要 systemd、运行中的 Tailscale、已启用的 HTTPS 功能和支持 Unix 套接字的 [Tailscale Serve](https://tailscale.com/docs/reference/tailscale-cli/serve)。在与发行版匹配的源码目录下以 root 执行。已有账户时先核对其组和权限。先确认所选端口空闲，保留机器上其他 Serve 映射。

```bash
groupadd --system arbor
useradd --system --gid arbor --no-create-home --home-dir /var/lib/arbor --shell /usr/sbin/nologin arbor-signer
useradd --system --user-group --groups arbor --no-create-home --home-dir /var/lib/arbor-wkd --shell /usr/sbin/nologin arbor-gateway
install -m 644 deploy/systemd/arbor-*.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/arbor-{signer,gateway}.service
systemctl daemon-reload
systemctl enable --now arbor-signer.service arbor-gateway.service
arbord --home /var/lib/arbor info
tailscale serve status
ss -lnt
tailscale serve --bg --https=10443 unix:/run/arbor-gateway/http.sock
tailscale serve status
```

用本机管理员身份读取 `info` 的 `service`。这是设备初始化要固定的服务标识。把 Serve 输出的完整 HTTPS 地址提供给设备。限制 tailnet 访问规则，只允许需要的设备连接该端口。无需公网入站规则或 Funnel。移除本示例的映射可用 `tailscale serve --https=10443 off`。

| 路径 | 用途 |
| --- | --- |
| `/var/lib/arbor` | 签发账户的私有状态、数据库、加密主钥与管理套接字 |
| `/run/arbor/device.sock` | 签发器与网关共享的设备和发布通道 |
| `/run/arbor-gateway/http.sock` | Tailscale Serve 与网关之间的私有 HTTP 套接字 |
| `/var/lib/arbor-wkd` | 可选的静态 WKD 输出目录。启用公开 WKD 需要另行配置域名和静态站点。 |

网关与签发器默认随系统启动。通过内网访问 `GET /healthz` 应返回版本和 `ok`，恢复暂停或签发器不可达时网关返回 503。健康检查不表示某把主密钥已解锁。

## 从已有主密钥导入

在持有主私钥的可信机器上操作。先离线备份主密钥和撤销凭据，并核对 SSH 主机指纹。主私钥需要可以导出、具备认证能力且受口令保护。离线主钥占位符和智能卡私钥引用无法用于文件签发器。选择 `sec` 下的完整主指纹，v4 为 40 个十六进制字符，v6 为 64 个。

```bash
HOST=root@signer.example.org
arbor admin init --ssh "$HOST"
arbor admin info
gpg --list-secret-keys --with-fingerprint
PRIMARY='完整主指纹'
arbor admin import --primary "$PRIMARY" --from-gpg
arbor admin show "$PRIMARY"
```

已有受保护的 OpenPGP 备份时，改用 `arbor admin import --primary "$PRIMARY" --file /private/backup.pgp`。默认在本机过滤子私钥。需要托管软件子密钥时，先用 `--managed --dry-run` 查看范围，再按[导入与合并](administration.md#导入已有主密钥)选择。在本机设置独立的 Arbor 签发器口令，并按提示输入原 OpenPGP 口令。导入只上传主私钥加密副本、公开证书、持钥证明及所选子密钥的密文。主密钥默认锁定。手动执行 `arbor admin unlock "$PRIMARY"` 时，可信签发器会短暂接触输入的签发器口令，并在内存中使用主私钥。重复导入只合并公开证书和新增的托管密文。

如需独立的 HTTPS 凭据，可继续执行 `arbor admin pair --name desktop --server https://signer.example.ts.net:10443`。既有 SSH 默认连接保留。详细的授权与撤销步骤见[客户端管理](administration.md)。`deploy/import-primary.sh` 调用 `arbor admin --ssh`，不再中转临时私钥文件。

## 注册设备与首次签发

在每台设备上选用独立的持久目录。`arbor init` 会要求设置设备口令。`SERVICE` 从已配对的管理配置获取。下例由同一操作者管理主机和设备，可在两端分开执行。

```bash
SERVER='https://signer.example.ts.net:10443'
SERVICE=$(arbor admin config | jq -er .service)
export ARBOR_HOME="$HOME/.local/share/arbor/$PRIMARY"
arbor init --primary "$PRIMARY" --service "$SERVICE" --server "$SERVER"
arbor enroll
```

如果系统 DNS 或本地代理未正确处理内网域名，在初始化命令中附加 `--connect-ip 100.64.0.1`，替换为真实的 Tailscale 地址。该配置直接连接指定地址，保留 `--server` 域名用于 TLS 验证。

`enroll` 返回 `pending-approval` 时，由管理员通过可信渠道核对设备指纹。以下示例允许签名、认证和三把 E，允许申请托管 E。实际按需缩小范围。也可使用[指纹绑定的一次性邀请](../README.md#3-注册设备)。

```bash
DEVICE='设备身份指纹'
arbor admin approve "$PRIMARY" "$DEVICE" --issue s,a,e --e-slots 3 --managed
arbor admin unlock "$PRIMARY" --seconds 900
arbor status
arbor issue --usage s
arbor status
arbor admin lock "$PRIMARY"
```

确认签发结果为 `verified`。`$ARBOR_HOME/certificate.pgp` 可供验证。以后运行 `arbor tick` 刷新证书并检查续期。手动模式必须在签发或续期时解锁。托管领取、外部发布和自动解锁需要分别配置，见[运行与恢复](operations.md)。

## 日常更新

**0.4.0 更新了管理端导入协议，SQLite 版本仍为 3。** 先更新服务端，再更新所有管理客户端，期间暂停导入和创建。旧客户端会在请求到达服务端前发送原口令。新版拒绝带口令的旧导入请求，也不会向旧服务端降级发送。现有身份、配对和权限保留。升级不会更换已导入主密钥的保护口令。重复导入只合并公开信息和缺失的子密钥密文。旧版已经成功导入的主密钥仍使用其原有签发器口令，升级无法撤回此前向签发主机披露的口令。

0.3.0 的签发器首次启动将 SQLite 版本 1 或 2 升级至 3，使管理员能在设备注册前导入受保护的子私钥。升级保留服务标识、主密钥、设备、密文、授权和审计。请先做一致备份，再升级服务端和客户端。原有 SSH 与 HTTPS 配置可以继续使用。旧版签发器拒绝打开版本 3，回退时需同时恢复旧程序和相应数据，并核对备份后的所有变更。


```bash
arbor update --check
arbor update
ssh "$HOST" '/usr/local/bin/arbord update --check'
ssh "$HOST" '/usr/local/bin/arbord update --restart'
curl -fsS "$SERVER/healthz"
```

- 默认查找最新稳定版。`--check` 只查询，`--tag vX.Y.Z` 选择特定发行版，`--reinstall` 允许用同版本官方文件覆盖当前程序。更新拒绝降级。无需 GitHub 登录或令牌。
- 程序核对 GitHub 仓库 ID、不可变状态、平台、文件大小和 GitHub 提供的 SHA-256，验证版本输出后在同一目录内原子替换。优先使用 [GitHub 的 Release 资产接口](https://docs.github.com/en/rest/releases/assets#get-a-release-asset)，连接超时或接口临时不可用时尝试官方发布直链。摘要不匹配时停止安装。内置更新信任 HTTPS 和 GitHub API，独立签名证明可用前文的 `gh` 命令复核。
- 自 0.2.1 起，下载期间每分钟在标准错误输出进度。连接限时 12 秒，单次读操作限时 45 秒，接收文件的总时限为一小时。网络中断或校验失败时保留原程序。旧版在慢速连接上可能超过 15 分钟总时限。遇到这种情况，可按[首次安装](#首次安装)在可信电脑下载对应平台的文件，传至主机，再用 `arbord update --check --tag "$tag"` 返回的 `sha256` 复核。安装后重启两项服务。
- `arbord update` 只替换磁盘文件。标准部署建议在维护窗口以 root 运行 `arbord update --restart`，实际安装后会重启两项服务，手动解锁状态会清除。若之前已替换文件，单独执行 `systemctl restart arbor-signer.service arbor-gateway.service`。重启异常时检查 `systemctl status` 与 `journalctl -u arbor-signer -u arbor-gateway`。
- 升级前备份签发目录。发现下载或校验错误时保留原程序。遇到安装后的服务异常，核对版本、配置和数据库兼容性后再决定恢复方式。更新命令不会修改系统服务文件或 Tailscale 配置。

## 发行维护

[Release 工作流](../.github/workflows/release.yml)手动运行时只构建和测试。推送与 `Cargo.toml` 匹配的 `vX.Y.Z` 标签才会触发发布。发布前确认仓库已启用 [GitHub 不可变发行版](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases)。工作流先创建草稿，验证八个程序文件及 `SHA256SUMS` 的摘要，再公开并核验不可变标志及发布证明。发布后修复问题需使用新版本号和新标签。
