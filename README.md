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
- 要**签名安装** App，先导入 IPA。普通安装和续签都无需将私钥写入 App。
- 导入 SideStore、AltStore、StikStore 或内置 SideStore 的 LiveContainer 时，可选「将签名私钥写入目标 App」，默认关闭。开启后，SideRescue 会把含私钥的加密 P12 写入安装包，供目标工具签名其他 App。包内标识不能证明来源，只有在需要此功能且信任 IPA 来源时才勾选。
- 即使从 Pocket 关联的文件夹选择 IPA，网页仍会将它复制到本地暂存目录。签名时解码程序和签名文件，分块读取其余资源并计算哈希。打包时复用资源的压缩字节，安装和重试时上传单个已校验的 IPA。
- 签名优先复用当前团队中与本地私钥匹配的有效开发证书，机器名不限。确认签名后，普通签名在找不到匹配证书时才会申请新证书。查询失败、匹配多张证书、指定的 P12 不可用时会停止。SideRescue 不会自动吊销证书。
- **Apple 错误 7460** 表示 Apple 未接受新的开发证书申请，通常与证书额度或待处理的申请有关。请在「证书」中刷新并核对团队。若证书由其他工具申请，需在本机导入含对应私钥的 P12。仅在列表中看到证书无法用于签名。
- 打开「证书」可查看当前团队的 iOS 开发证书。首次进入会读取列表，之后可点「刷新」重新核对。**当前使用**表示下一次签名和备份会使用的有效证书。**P12 导入**标明来源。**本地私钥可用**表示本机保存的私钥与该证书匹配，证书本身仍须有效。仅查看列表不会申请证书。
- 在「证书备份」中导入并启用 P12 后，列表会立即更新。「切回原签名身份」会取消当前选择，已导入的私钥仍保留在本机。若原身份没有匹配的有效证书，页面会提示原因。
- 从 SideStore 导出时请选择「Export Full (.p12)」。部分版本导出的私钥未加密，即使导出时填过密码。若出现未加密提示，请确认来源后直接导入。识别到的未加密文件仅在当前服务的内存中待用，导入失败、退出账号或重启服务后需要重新选择。请妥善保管原文件，勿发给他人。需要备份时可在 SideRescue 重新导出加密 P12。
- **安装中断后**，连接原设备并读回设备清单，在 iPhone 上确认安装已结束。签名包仍可用时，选「清理并重试安装」。签名包已清理时，选「重新选择 IPA」，签名完成后可回到原记录重试。也可选择「仅清理暂存」。

#### 有扩展时如何选择

| 扩展处理 | App ID 用量 | 适用范围 |
| --- | --- | --- |
| 使用主描述文件（新装默认） | 共 1 个 | 保留所有扩展及各自的 Bundle ID。扩展使用主 App 的签名身份，可能共享钥匙串。iOS 可能拒装或限制扩展功能。 |
| 各自注册 | 主 App 和每个扩展各 1 个 | 保留全部扩展，分别获取描述文件。主描述文件模式不可用时，页面默认选此项。 |
| 选择保留的扩展 | 主 App 和每个保留的扩展各 1 个 | 只为勾选的扩展注册 App ID。未选中的扩展及相关功能会从安装包移除。 |
| 移除全部扩展 | 主 App 1 个 | 仅签主 App，扩展功能会缺失。 |

只支持保留主 App 的 `PlugIns` 目录下的直接扩展。LiveContainer、SideStore 等依赖专用签名配置的工具不可选「使用主描述文件」。选择共用时不能同时嵌入私钥。签名失败会停止，SideRescue 不会自动改用其他模式。App ID 名额与开发证书额度分开计算。

普通扩展按各自的原始权限和所用描述文件签名，钥匙串组使用当前授权范围内的具体组名。LiveContainer 保留专用签名规则。

**覆盖安装**时，先读取设备清单再导入 IPA，页面会为已识别的共用模式预选「使用主描述文件」。保留扩展更新时，新旧扩展的 Bundle ID 清单和签名方式必须一致。SideRescue 会逐项核对主 App 和扩展的签名身份、默认钥匙串组、其他钥匙串组和 App Group。缺少实际权限、混合签名或切换模式时会停止。历史描述文件和本地安装记录不能代替设备返回的实际权限。重试安装会重新检查，单纯续签无需覆盖安装。

若扩展的可执行文件没有原始代码签名，且文件结构允许补签，SideRescue 会保留该扩展并仅写入描述文件授权的基础签名权限。安装前会列出这些扩展，依赖共享数据等额外权限的功能可能受限。原签名损坏或不同架构的签名信息不一致时会停止，可在「选择保留的扩展」中取消勾选对应扩展。

#### 续签时如何识别扩展

Web 和 CLI 采用相同的识别顺序。

1. 如果设备返回完整的扩展签名信息，比较各扩展和主 App 的 `application-identifier`。共享签名身份的扩展随主 App 处理，独立签名的扩展分别续签。同一应用可以包含两种扩展。
2. 设备没有返回可核对的完整信息时，使用 SideRescue 在安装成功并读回应用后按设备保存的安装模式和扩展清单。
3. 如果也没有匹配的安装记录，才会按同团队的 Bundle ID 前缀推断扩展。这可能包含历史记录，Web 和 CLI 会在选到这类扩展时提示。

同一团队、设备和 App ID 下有多份候选时，按签发时间（`CreationDate`）选最新的一份。时间字段不全时统一按到期时间比较。并列的候选仍需通过权限核对。新描述文件必须覆盖可能仍在使用的有效签名证书。候选日期不能证明 iOS 当前实际采用了哪份描述文件。

若缺少独立扩展的描述文件，批量刷新会提示并跳过整个 App，其他应用照常处理。CLI 指定该 App 时会报错。续签只更新描述文件，不会改变已装扩展或重新签装 App。

## CLI 与快捷指令

先在 Web 中登录 Apple ID、选择团队并完成设备配对，再用 `Ctrl+C` 停止 Web 服务。CLI 需要使用与 Web 相同的数据目录。

```sh
siderescue refresh                       # 当前团队剩余不超过 48 小时的自签候选
siderescue refresh --all                 # 当前团队的全部自签候选
siderescue refresh --app com.example.app # 指定设备上的签名 Bundle ID，可重复 --app
```

默认按 App 及其扩展中最早到期的描述文件筛选，正好剩余 48 小时也会入选。`--all` 和 `--app` 跳过时间筛选，仍会校验团队、证书和描述文件。每批最多处理 32 份描述文件，同一个 App 的描述文件和扩展一起处理。每批写入后读回核对，再继续下一批。

### 只读检查扩展信息

在 Pocket Distro 执行 `siderescue extensions`，默认使用已导入的配对文件，也可以在命令后指定配对文件路径。命令只统计 `Lookup` 和补充 `Browse` 能识别的应用与扩展数量，不输出 App 名称、Bundle ID 或原始权限，不登录 Apple 或写入设备。不同 iOS 版本可返回的字段可能不同。`identified_apps=0` 表示这次没有读到完整的扩展签名身份，设备仍可能装有扩展。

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
