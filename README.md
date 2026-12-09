# SideRescue

轻量级 iOS 自签应用管理工具，运行于 ARM64 Linux 环境（推荐 [Pocket Distro](https://github.com/pocketdistro/pocketdistro)），提供本地 Web 界面。无需电脑即可在手机上续签应用、管理开发证书及签名安装 IPA。

基于 Rust 开发，以 ARM64 Linux 静态二进制分发，无需额外运行时依赖。

## 功能

- 自签应用识别、单应用及批量续签
- Apple ID 登录、双重认证与加密会话保存
- 开发证书、App IDs 和描述文件管理
- P12 证书导入及导出
- IPA 签名与安装
- 本地 Web 界面，支持深色模式

## 兼容性

### 设备通信

SideRescue 基于传统 **Lockdown** 协议与 iOS 设备通信，需要有效的 Lockdown 配对文件（含 Lockdown 证书和私钥的 `.plist` 或 `.mobiledevicepairing` 文件），暂不支持 **Remote Pairing（RPPairing）**。

- **iOS 17.3.1**：已通过真机验证。
- **其他 iOS 版本（包括 iOS 17.4 及以上）**：SideRescue 不以 17.4 为版本限制，只要能够通过 LocalDevVPN 建立有效的 Lockdown 连接，即可尝试使用；尚未逐一验证。
- **iOS 26.4 及以上**：受系统对本机 VPN 下 Lockdown 连接的限制，当前方案可能无法正常工作。

### 运行环境

推荐使用 [Pocket Distro](https://apps.apple.com/app/id6838355342)（要求 iOS 17.0 及以上）。这一最低系统版本要求来自 Pocket Distro，并非 SideRescue 自身的协议限制。

SideRescue 以 ARM64 Linux 静态二进制分发，不强制依赖 Pocket Distro。低于 iOS 17.0 的设备可自行尝试其他兼容的 Linux 运行环境；需要支持 AArch64 ELF 可执行文件、通过 TCP 访问 LocalDevVPN 对端 `10.7.0.1:62078`，以及访问本地 Web 服务。其他 Linux 运行环境尚未经过兼容性验证。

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

重新执行安装命令即可更新，也可在 `sh -s -- v0.1.0` 中指定版本。安装脚本下载 GitHub Releases 中的 ARM64 成品并校验 SHA-256，保留本地数据。

也可从 [Releases](https://github.com/nildeveloper/SideRescue/releases) 手动下载并解压，在 Linux 运行环境中执行 `chmod +x siderescue && ./siderescue`。

在 Pocket Distro 的 **Ports** 中打开端口 `8765`（其他 Linux 环境需提供等效的本地 Web 访问方式），首次输入终端显示的会话密钥。可选择「记住此浏览器（30 天）」以自动连接；在设置中可随时取消信任。

### 使用

1. 开启 LocalDevVPN，保持设备解锁。
2. 在设置中导入配对文件，连接并读取设备上的应用。
3. 登录 Apple ID，选择原签名所属的开发者团队。
4. 在应用列表中选择刷新，或导入 IPA 进行签名安装。

续签采用 Profile-only 模式，无需原始 IPA 或 P12，不覆盖原应用。仅在签名身份及权限匹配时更新描述文件；安装成功不保证应用实际签名期限已延长。

常规 IPA 签名只在 SideRescue 本地使用私钥。部分自签工具可使用兼容选项，只有确认信任 IPA 来源并授权后，才会将含私钥的加密 P12 写入 App。安装请求已发出但结果未知时，在签名卡片读回设备清单，核对手机上的 App 后再决定是否重试。

可在设置中启用加密会话保存，避免每次启动重新登录。操作期间建议保持 Pocket Distro 在前台，并使用其内置浏览器；iOS 后台挂起可能中断任务。按 `Ctrl+C` 停止服务。

## 从源码构建

需要 Rust、Zig 0.15.2、cargo-zigbuild 0.24.1 和 Python 3。将 Zig 加入 `PATH` 后执行：

```sh
rustup target add aarch64-unknown-linux-musl
cargo install cargo-zigbuild --version 0.24.1 --locked
sh scripts/build.sh
```

本地测试产物位于 `dist/siderescue-test.zip`。正式发布执行 `sh scripts/release.sh`，同时生成 ARM64 安装包、对应源码包及 SHA-256 校验文件。

GitHub Actions 支持手动构建；推送与 `Cargo.toml` 版本一致的 `v*` tag（例如 `v0.1.0`）后自动创建 Release。

## 数据与安全

服务仅监听 `127.0.0.1:8765`。本地数据默认保存在 `~/.siderescue`，可使用 `serve --state-dir PATH` 指定其他目录（请置于源码目录之外）。登录会话可加密保存；配对文件及私钥受本地文件权限保护。请勿上传运行数据或分享会话密钥。

## 致谢

- [SideStore](https://github.com/SideStore/SideStore)
- [idevice](https://github.com/jkcoxson/idevice)
- [isideload](https://github.com/nab138/isideload)
- [Pocket Distro](https://github.com/pocketdistro/pocketdistro)
- [Anisette Servers](https://github.com/SideStore/anisette-servers)

## 许可证

SideRescue 自身采用 [MIT License](LICENSE)。第三方依赖保留各自许可证，详见 [Third-party notices](THIRD_PARTY_NOTICES.md)。
