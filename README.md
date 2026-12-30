# SideRescue

轻量级 iOS 自签应用管理工具，运行于 ARM64 Linux 环境（推荐 [Pocket Distro](https://github.com/pocketdistro/pocketdistro)），提供本地 Web 界面。无需电脑即可在手机上续签应用、管理开发证书及签名安装 IPA。

基于 Rust 开发，以 ARM64 Linux 静态二进制分发，无需额外运行时依赖。

## 功能

- 自签应用识别、单应用及批量续签
- Apple ID 双重认证、开发者会话保存与自动恢复
- 命令行续签，供 Pocket Distro 快捷指令调用
- 开发证书、App IDs 和描述文件管理
- P12 证书导入及导出
- IPA 签名与安装
- 本地 Web 界面，支持深色模式

## 兼容性

### 设备通信

SideRescue 基于传统 **Lockdown** 协议与 iOS 设备通信，需要有效的 Lockdown 配对文件（含 Lockdown 证书和私钥的 `.plist` 或 `.mobiledevicepairing` 文件），暂不支持 **Remote Pairing（RPPairing）**。

- **iOS 17.3.1** 已通过真机验证。
- **其他 iOS 版本（包括 iOS 17.4 及以上）** 可在 LocalDevVPN 能建立 Lockdown 连接的条件下尝试使用，兼容性尚未逐一验证。
- **iOS 26.4 及以上** 受系统对本机 VPN 下 Lockdown 连接的限制，可能无法正常工作。

### 运行环境

推荐使用 [Pocket Distro](https://apps.apple.com/app/id6838355342)，该应用要求 iOS 17.0 及以上。

其他 Linux 运行环境需支持 AArch64 ELF 可执行文件、通过 TCP 访问 LocalDevVPN 对端 `10.7.0.1:62078`，以及访问本地 Web 服务。这些环境的兼容性尚待验证。

## 快速开始

### 环境要求

- ARM64 Linux 环境（推荐 [Pocket Distro](https://apps.apple.com/app/id6838355342)，iOS 17.0 及以上）
- LocalDevVPN
- 有效的 Lockdown 配对文件（可通过 idevice_pair 的 Lockdown 模式获取）
- Apple ID

### 安装与启动

在 Pocket Distro 或其他兼容的 ARM64 Linux 终端执行：

```sh
curl -fsSL https://raw.githubusercontent.com/nildeveloper/SideRescue/main/install.sh | sh
siderescue
```

升级前用 `Ctrl+C` 停止正在运行的 SideRescue，再执行安装命令。安装脚本下载 ARM64 成品，校验 SHA-256 并运行自检。要安装指定版本，将命令中的 `| sh` 改为 `| sh -s -- v0.4.0`。

手动安装时，下载 `siderescue-linux-arm64.tar.gz` 和 `SHA256SUMS`。校验安装包后解压，在 ARM64 Linux 环境执行 `chmod +x siderescue && ./siderescue`。[GitHub Releases](https://github.com/nildeveloper/SideRescue/releases)

### 配对与登录

1. 在 Pocket Distro 的 **Ports** 中打开端口 `8765`，输入终端显示的会话密钥。
2. 开启 LocalDevVPN，保持设备解锁。在设置中导入配对文件，再连接并读取设备上的应用。
3. 登录 Apple ID，选择原签名所属的开发者团队。

使用自有 Anisette V3 服务时，在登录页的 Anisette 下拉框选择「自定义」，填写 HTTPS 基础地址，例如 `https://anisette.example.com`。恢复会话时会使用登录时选择的服务。

从 v0.1.0 升级时，请在 Web 重新登录 Apple ID。登录成功后，SideRescue 保存开发者会话及所选团队，重启时向 Apple 验证。启动时可点「跳过自动登录」。连接失败可点「重试连接」，会话失效时请重新登录。

「记住此浏览器（30 天）」用于下次自动打开本地界面，可在设置中取消信任。操作期间建议保持 Pocket Distro 在前台，使用其内置浏览器。

### 续签与 IPA 安装

- 要**续签** App，在应用列表中选择刷新。网页和 CLI 都按 Apple 当前有效的开发证书核对描述文件和签名权限。通过后更新描述文件，保留已安装的 App。实际有效期请在 iPhone 上验证。
- 要**签名安装** App，先导入 IPA。常规签名在本地使用私钥。为兼容部分自签工具，可在信任 IPA 来源时授权将含私钥的加密 P12 写入 App。
- 签名时只暂存需要处理的签名文件和可执行文件，其余资源从原 IPA 分块读取并计算哈希。生成安装包时复用这些资源的压缩字节。确认安装和重试时，SideRescue 都将已校验的 IPA 作为一个文件上传。
- 有扩展时，签名前可选择分别注册、检查通配描述文件后共用 App ID，或移除扩展以仅签主 App。共用要求 Apple 的描述文件授权当前设备、开发证书及所有签名目标和权限。共用签名续期时需用通配描述文件重新签装。
- 重新签名时，SideRescue 会把描述文件中的钥匙串通配组收敛为授权的具体组名。覆盖安装要求已装主 App 的钥匙串及 App Group 与新签名一致。采用共用签名的 App 可凭可核对的安装记录保留扩展并覆盖。采用分别注册的 App 可选择移除扩展，在主 App 通过覆盖检查后继续。
- 在「证书备份」中导入当前团队的有效 P12 后，后续签名和证书备份使用导入的身份。可点击「切回原签名身份」恢复原来的选择。
- **安装中断后**，连接原设备并读回设备清单，在 iPhone 上确认安装已结束。签名包仍可用时，选「清理并重试安装」。签名包已清理时，选「重新选择 IPA」，签名完成后可回到原记录重试。也可选择「仅清理暂存」。

## CLI 与快捷指令

先在 Web 中登录 Apple ID、选择团队并完成设备配对，再用 `Ctrl+C` 停止 Web 服务。CLI 需要使用与 Web 相同的数据目录。

```sh
siderescue refresh                       # 当前团队剩余不超过 48 小时的自签候选
siderescue refresh --all                 # 当前团队的全部自签候选
siderescue refresh --app com.example.app # 指定设备上的签名 Bundle ID，可重复 --app
```

默认按 App 及其扩展中最早到期的描述文件筛选，正好剩余 48 小时也会入选。`--all` 和 `--app` 跳过时间筛选，仍会校验团队、证书和描述文件。每批最多处理 32 份描述文件，同一个 App 的描述文件和扩展一起处理。每批写入后读回核对，再继续下一批。

### 在快捷指令中运行

先连接 LocalDevVPN 并等待网络就绪，再用 Pocket Distro 的 **Run Command and Get Output** 执行 `siderescue refresh --timeout 22`。Pocket Distro 无界面动作最长 25 秒，实际续签耗时取决于网络和运行速度。遇到超时时，可在前台通过 **Run Command in Pocket Distro** 执行 `siderescue refresh`。

| CLI 输出 | 含义 |
| --- | --- |
| `RESULT: REFRESH_OK` | 本次描述文件均已读回核对 |
| `RESULT: NO_REFRESH_NEEDED` | 当前团队没有符合条件的续签候选 |
| `RESULT: READBACK_ONLY` | 本次完成上次中断操作的读回核对 |

写入中断后，下次会先核对原设备的描述文件。若只确认了部分结果或尚无结果可确认，CLI 会返回非零退出码。请在 Web 的待核对列表中查看记录，在 iPhone 核对应用后点击「确认核对」，再选择要续签的应用。Apple 返回设备上已有的相同描述文件时，SideRescue 会保留它并跳过安装。

## 从源码构建与发布

需要 Rust、Zig 0.15.2、cargo-zigbuild 0.24.1 和 Python 3。将 Zig 加入 `PATH` 后执行：

```sh
rustup target add aarch64-unknown-linux-musl
cargo install cargo-zigbuild --version 0.24.1 --locked
sh scripts/build.sh
```

本地测试包位于 `dist/siderescue-test.zip`。执行 `sh scripts/release.sh` 可生成正式发布的 ARM64 安装包、对应源码包及 `SHA256SUMS`。

GitHub Actions 支持手动构建。推送与 `Cargo.toml` 版本一致的 `v*` tag（例如 `v0.4.0`）后自动创建 Release。

## 数据与安全

- Web 服务监听 `127.0.0.1:8765`。本地数据默认放在 `~/.siderescue`，也可用 `serve --state-dir PATH` 或 `refresh --state-dir PATH` 指定源码目录以外的位置。
- 开发者会话、配对文件及私钥受目录权限 `0700` 和文件权限 `0600` 保护。Apple ID 密码和验证码只用于当前登录流程。退出登录时会清除本地会话。
- 会话可被拥有相应文件权限的程序读取。请妥善保管运行目录、配对文件和本地 Web 会话密钥。

## 致谢

- [SideStore](https://github.com/SideStore/SideStore)
- [idevice](https://github.com/jkcoxson/idevice)
- [isideload](https://github.com/nab138/isideload)
- [Pocket Distro](https://github.com/pocketdistro/pocketdistro)
- [Anisette Servers](https://github.com/SideStore/anisette-servers)

## 许可证

SideRescue 自身采用 [MIT License](LICENSE)。第三方依赖保留各自许可证，详见 [Third-party notices](THIRD_PARTY_NOTICES.md)。
