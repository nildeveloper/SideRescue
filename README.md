# SideRescue

轻量级 iOS 自签应用管理工具，运行于 ARM64 Linux 环境（推荐 [Pocket Distro](https://github.com/pocketdistro/pocketdistro)），提供本地 Web 界面。无需电脑即可在手机上续签应用、管理开发证书及签名安装 IPA。

基于 Rust 开发，以 ARM64 Linux 静态二进制分发，无需额外运行时依赖。

## 功能

- 自签应用识别、单应用及批量续签
- Apple ID 登录、双重认证、自动保持开发者会话
- 命令行续签，供 Pocket Distro 快捷指令调用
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

登录成功后自动保存开发者会话及所选团队，重启时自动恢复并向 Apple 验证。旧版加密会话需使用原密码迁移一次，或直接重新登录。网络失败不会删除缓存，退出登录时清除。操作期间建议保持 Pocket Distro 在前台，并使用其内置浏览器；iOS 后台挂起可能中断任务。按 `Ctrl+C` 停止服务。

### 快捷指令 / CLI 续签

先在 Web 中完成登录、选择团队及设备配对，然后停止 Web 服务。CLI 与 Web 共用同一个运行目录及续签引擎，不能同时运行。

```sh
siderescue refresh                     # 当前团队，剩余不超过 48 小时的自签候选
siderescue refresh --all               # 明确刷新当前团队全部自签候选
siderescue refresh --app com.example.app # 明确指定设备上的签名 Bundle ID，可重复 --app
```

在快捷指令中连接 LocalDevVPN，等待网络就绪，再选择 Pocket Distro 的 **Run Command and Get Output**，执行 `siderescue refresh --timeout 22`，发行版需与 Web 配置一致。当前 Pocket Distro 无界面动作最长 25 秒；续签受网络和解释执行性能影响，尚未验证能在这一时限内完成。超时可在前台使用 **Run Command in Pocket Distro** 执行同一命令，不带 `--timeout`。返回 `RESULT: REFRESH_OK` 表示描述文件已全部读回；`RESULT: NO_REFRESH_NEEDED` 表示无需刷新；`RESULT: READBACK_ONLY` 表示只核对上次中断的操作，本次未重新安装。失败时检查输出，不要直接重复安装。

如果 Web/CLI 在写入过程中中断，下次先读回核对设备描述文件，不自动重试上次安装请求。只有全部确认才清除待核对记录；部分或零确认时保留记录、CLI 返回非零退出码，并暂停后续自动续签。会话失效时回 Web 重新登录。快捷指令后台续签仍需真机验证。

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

服务仅监听 `127.0.0.1:8765`。本地数据默认保存在 `~/.siderescue`，可使用 `serve --state-dir PATH` 或 `refresh --state-dir PATH` 指定其他目录（请置于源码目录之外）。开发者 Token 等登录会话信息默认持久化，配对文件及私钥均由私有目录（0700）和文件（0600）权限保护；不额外加密登录会话，不保存 Apple ID 密码或验证码。同一 Linux 环境中有读取权限的程序可获取这些凭据，勿共享、上传或备份至不可信位置。退出登录会清除会话。请勿分享本地 Web 会话密钥。

## 致谢

- [SideStore](https://github.com/SideStore/SideStore)
- [idevice](https://github.com/jkcoxson/idevice)
- [isideload](https://github.com/nab138/isideload)
- [Pocket Distro](https://github.com/pocketdistro/pocketdistro)
- [Anisette Servers](https://github.com/SideStore/anisette-servers)

## 许可证

SideRescue 自身采用 [MIT License](LICENSE)。第三方依赖保留各自许可证，详见 [Third-party notices](THIRD_PARTY_NOTICES.md)。
