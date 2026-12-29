# 交接说明：为桌面应用接入自动更新

> 目标：让另一个 agent 在**不改动现有更新服务信任根**的前提下，把多款 Windows 桌面应用接入已上线的签名自动更新体系，替代「删除后重装」。
>
> 本文件是自包含的：另一 agent 只需读这一份即可完成接入，无需回溯历史对话。

---

## 1. 现状与基础设施

已上线一套**多应用、签名清单 + GitHub Releases** 的自动更新服务，公开仓库：

- 仓库：`https://github.com/doit111/desktop-app-releases`（SHA-256 对象格式，main 已启用分支保护）
- 客户端清单根地址：`https://raw.githubusercontent.com/doit111/desktop-app-releases/main`
- 单应用清单：`apps/<appId>/latest.json`，签名：`apps/<appId>/latest.json.sig`
- 安装包下载地址：`https://github.com/doit111/desktop-app-releases/releases/download/<appId>-v<version>/<assetName>`
- 总索引：`catalog.json`（仅用于定位应用，不参与信任判定）

**客户端必须固定的信任根（硬编码，禁止运行时从网络拉取）：**

| 项 | 值 |
|---|---|
| 公钥 XML | `keys/public.xml` 内容（见仓库，或本地 `github-updater/keys/public.xml`） |
| 公钥 SPKI SHA-256 指纹 | `706fa2c6fc6854d3bcf613e9258d4502a3e4aa77656f0e70bd6a86ee621f7cd0` |
| 代码签名证书指纹 | 由应用发布者提供，来自签署安装包的 Authenticode 证书 `Thumbprint` |

签名算法：`RSA-SHA256-PKCS1v15`。仓库里的 `tools/verify-update.ps1` 已实现全部校验逻辑，可直接复用或移植到目标技术栈。

---

## 2. 不可违背的安全契约

1. **公钥与指纹必须编译进客户端**。不得在运行时从 GitHub、配置文件或接口动态获取公钥；否则替换公钥即可接管信任根。
2. **Authenticode 校验强制必填**。仅校验 SHA-256 不够——哈希来自同一分发通道，私钥泄露时无法阻断投毒。安装包必须由有效代码签名证书签署，且客户端比对其证书指纹。
3. **清单必须先验签再解析**。任何 `latest.json` 在 RSA 验签失败时必须直接丢弃，不得读取其中字段。
4. **下载 URL 与文件名白名单**。`assetName` 仅允许 `[A-Za-z0-9._-]+`；`downloadUrl` 必须精确匹配本仓库 Releases 路径，防止路径穿越与任意域名下载。
5. **防重放与防降级**。持久化记录最后一次成功安装的 `seq`，新清单 `seq` 必须更大，且 `version > CurrentVersion`，`CurrentVersion >= minVersion`。
6. **先落临时文件，校验通过后再原子替换**。校验失败删除 `.part`，不得启动安装。
7. **禁止使用旧的 WorkBuddy 静态分享链接**（`desktop-app-updates.app.workbuddy.host`）与云数据库 `app_releases` 作为更新源，二者已弃用/收口。
8. **GitHub Actions 门禁是事后审计，不是信任根**。`publish-gate.yml` 只校验仓库内 `keys/public.pem` 与清单/资产的一致性，并不固定预期指纹常量；若仓库公钥被替换，门禁仍可能通过。最终判定永远依赖客户端硬编码的公钥指纹与 Authenticode 指纹。

---

## 3. 客户端接入步骤（推荐直接复用现成脚本）

### 步骤 1：把脚本与公钥带入目标项目

将 `github-updater/tools/verify-update.ps1` 复制到目标项目的安装/更新目录，并把 `keys/public.xml` 的内容与指纹 `706fa2c6fc6854d3bcf613e9258d4502a3e4aa77656f0e70bd6a86ee621f7cd0` 作为常量写进客户端代码（不要以独立可写文本文件形式从网上读取）。

### 步骤 2：应用启动时检查更新

在应用启动后（或定时每 6–24 小时）调用：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File "<安装目录>\verify-update.ps1" `
  -AppId "<目标应用 appId>" `
  -PublicKeyXml "<keys/public.xml 的完整内容>" `
  -ExpectedPublicKeyFingerprintSha256 "706fa2c6fc6854d3bcf613e9258d4502a3e4aa77656f0e70bd6a86ee621f7cd0" `
  -ExpectedSignerThumbprint "<安装包代码签名证书 Thumbprint>" `
  -CurrentVersion "<当前应用版本，如 1.2.0>" `
  -InstalledSeq <本地持久化的上次成功安装 seq，首次为 0> `
  -MainAppPid <主程序自身的操作系统进程 ID>
```

`-MainAppPid` 为**必填参数**：独立安装进程会等待该进程退出后再执行安装。若省略或传 0，脚本直接抛错，避免主程序未退出时安装因文件占用而失败。

**重要调用细节**：必须传**主程序自身的 OS PID**，而不是启动 `powershell.exe` 那个子进程的 PID。不同技术栈获取方式：.NET `System.Diagnostics.Process.GetCurrentProcess().Id`；Python `os.getpid()`；Node/Electron `process.pid`；Go `os.Getpid()`；C++ `GetCurrentProcessId()`。若从 PowerShell 直接调用且主程序本身就是该 PowerShell 进程，才使用 `$PID`。传错 PID 会导致安装进程立刻启动（等待一个瞬间退出的 PowerShell 子进程）或永远等待。

脚本输出 `Verified update vX.Y.Z (mandatory=...)` 表示：清单验签、指纹、版本号、防降级、URL 白名单、SHA-256、体积、Authenticode 指纹**全部通过**，安装包已下载至 `%TEMP%\wb-updater-<appId>\<assetName>`，并已启动隐藏的独立安装进程。

脚本输出 `Already up to date` 表示无需更新。任何异常均以 `throw` 抛出，调用方应捕获并记录日志，不阻断主程序正常使用（除非 `mandatory=true` 且业务要求强制升级）。

### 步骤 3：主程序退出，由独立进程完成替换

- 收到 `Verified update` 后，主程序**必须主动退出**（释放 `.exe`/`.dll` 文件占用）。
- `verify-update.ps1` 生成的 `run-install.ps1` 会等待 `-MainAppPid` 指定进程结束后，以清单中的 `silentArgs` 静默安装，并把结果写入 `%TEMP%\wb-updater-<appId>\install-result.json`：

```json
{"version":"1.3.0","seq":1767000000000000,"exitCode":0,"status":"success","finishedAt":"..."}
```

- **下一次启动应用时读取 `install-result.json`**：
  - `status == "success"`：把 `seq` 与 `version` 持久化到本地（供下次传入 `-InstalledSeq` / `-CurrentVersion`），然后删除结果文件；
  - `status == "failed"`：记录 `exitCode` 与日志，保留旧版可继续运行，提示用户重试或手动修复；不要把 `seq` 提前写入。
  - `exitCode` 约定：`0` 成功；`-2` 安装进程启动异常；`-3` 主程序 30 分钟内未退出（可能 PID 被复用，安装未执行）。每次启动安装进程前会先删除旧的 `install-result.json`，避免读到过期结果。

### 步骤 4：非 PowerShell 技术栈的移植要点

若目标应用是 Electron / Tauri / .NET / Go / Python，不必强依赖该 `.ps1`，但**必须逐项实现上述安全契约**：

- 用内置公钥验 RSA-SHA256-PKCS1v15 签名（签名对象是 `latest.json` 的**原始字节**，不是重新序列化后的字符串）；
- 校验 DER SPKI 指纹与硬编码值一致；
- 校验 `manifest.publicKeyFingerprintSha256`、`appId`、`published`、`seq`、`version`、`minVersion`；
- 校验 `downloadUrl == "https://github.com/doit111/desktop-app-releases/releases/download/" + appId + "-v" + version + "/" + assetName`；
- 下载到临时文件后校验 SHA-256 与 `sizeBytes`；
- Windows 上用 `WinVerifyTrust` / `Get-AuthenticodeSignature` 校验签名有效且证书 Thumbprint 与硬编码值一致；
- 主程序退出后由独立进程执行静默安装，回读退出码。

### 步骤 5：持久化状态

本地需保存两个值（推荐写入 `%APPDATA%\<AppName>\update-state.json`，属于用户数据目录，与程序目录分离）：

```json
{"installedVersion": "1.2.0", "installedSeq": 1767000000000000}
```

`seq` 是微秒时间戳，由发版工具生成，专用于防重放/防降级。

---

## 4. 若同时负责发布端：注册新应用与发版

### 4.1 首次注册新应用

在仓库 `catalog.json` 的 `apps` 数组追加一项（已存在则跳过）：

```json
{"appId": "my-tool", "name": "我的工具", "manifest": "apps/my-tool/latest.json"}
```

`appId` 必须匹配 `[a-z0-9][a-z0-9_-]*`。同时准备 `apps/my-tool/latest.json` 与 `apps/my-tool/latest.json.sig`（由发版工具生成）。

### 4.2 安装包要求

- 文件名仅含 `[A-Za-z0-9._-]`；
- **必须做 Authenticode 代码签名**，且证书链受 Windows 信任（否则 `Get-AuthenticodeSignature` 的 `Status` 不会是 `Valid`）。在已签名的安装包上执行以下命令取得证书指纹，交给客户端固定：

```powershell
(Get-AuthenticodeSignature "C:\build\my-tool-1.2.0-Setup.exe").SignerCertificate.Thumbprint
```
- 支持 Inno Setup（默认 `/VERYSILENT /NORESTART /FORCECLOSEAPPLICATIONS /CLOSEAPPLICATIONS`）、NSIS（默认 `/S`）；`zip` 类型仅是预留，现有运行器会直接对 `.zip` 调用 `Start-Process`，**不会自动解压覆盖**，若需 zip 分发必须自定义安装器/解压逻辑；
- Inno Setup 安装建议将应用安装到 `%LOCALAPPDATA%\<AppName>\`，避免 UAC 提权弹窗；并固定 `[Setup]` 中的 `AppId` GUID，使新版本被识别为升级而非独立安装。

### 4.3 发版命令

在 `github-updater` 目录下（PowerShell 5.1，逐行执行，不要用 `&&`）：

```powershell
$env:UPDATE_SIGNING_PASSPHRASE = & python tools\passphrase_store.py load
python tools\publish_release.py `
  --app-id my-tool --app-name "我的工具" --version 1.2.0 `
  --installer "C:\build\my-tool-1.2.0-Setup.exe" `
  --installer-type inno `
  --signing-key local-keys\private.pem `
  --release-notes "修复若干问题"
```

口令以 Windows DPAPI（CurrentUser）加密保存在 `%LOCALAPPDATA%\desktop-app-releases\passphrase.dpapi`，脚本 `tools/passphrase_store.py` 负责读取；**不要**输出、复制或提交口令。`passphrase_store.py load` 会把口令打印到 stdout，仅供 `$env:UPDATE_SIGNING_PASSPHRASE = & python ...` 这类赋值调用，切勿在终端直接裸跑导致口令回显或进入终端历史。

发版工具执行顺序：计算 SHA-256 → 上传 Release 资产（同名资产哈希不一致则拒绝覆盖）→ 生成并签名清单 → 提交 `latest.json` 与 `latest.json.sig` → 更新 `catalog.json` → 触发 `.github/workflows/publish-gate.yml` 门禁复核。

发版前可加 `--dry-run` 预演，只打印清单不写远端。

---

## 5. 环境约束、已知坑与残余风险

| 项 | 说明 |
|---|---|
| PowerShell 版本 | 目标机多为 Windows PowerShell 5.1，**不支持 `&&` / `||`**，多命令需分行或用 `; if ($?) {}`；续行用反引号 `` ` `` |
| 脚本执行策略 | 默认禁止直接运行 `.ps1`，调用 `verify-update.ps1` 时需 `-ExecutionPolicy Bypass` |
| Git 网络通道 | 当前环境代理对 `github.com` 的 Git 通道间歇 502；`api.github.com` 与 `raw.githubusercontent.com` 稳定。`publish_release.py` 的上传走 `gh release upload`，若遇 502 需重试或改用 API 上传资产。本地 git 与远端历史不同时，网络恢复后执行 `git fetch origin main` 与 `git reset --hard origin/main` 对齐 |
| 仓库对象格式 | `doit111/desktop-app-releases` 为 **SHA-256 对象格式**；本地克隆需完整 `git clone` 或 `git init --object-format=sha256`，否则报 `mismatched algorithms` |
| 公钥指纹计算 | 指纹是 DER SPKI 的 SHA-256（不是 PEM 文本的哈希）；`verify-update.ps1` 中 `Get-SpkiFingerprint` 已实现，实测与 Python 输出一致 |
| 版本号格式 | 仅支持纯数字 3 段或 4 段（如 `1.2.0`、`1.2.0.1`）；`verify-update.ps1` 的 `Compare-Version` 按整数段比较，不支持 `1.2.0-beta.1` 等预发布标签，`publish_release.py` 已拒绝此类版本 |
| `seq` 单调递增 | 发版工具会读取远端现有清单的 `seq`，确保新值严格大于旧值（即便本机时钟回拨），避免客户端误拒新版本 |
| 下载超时 | `verify-update.ps1` 使用 `System.Net.WebClient`，未设置超时；网络挂起时可能长时间等待，移植到正式产品时建议改用带超时的 `HttpClient` |
| 无障碍更新 | 客户端完全免登录，不需要 GitHub Token 或分享码；不要引入任何需要终端用户登录的取包逻辑 |
| GitHub 账号加固 | 建议确认 `doit111` 已开启 2FA；main 分支保护已启用（禁强推、禁删除、线性历史、对管理员生效） |
| **残余风险（重要）** | 加密私钥 `local-keys/private.pem`、DPAPI 口令与 GitHub 发布凭据（`gh` token）目前集中在**同一台机器、同一 Windows 用户**下。DPAPI 只防静态泄露，同一用户权限下的恶意进程仍可解密口令并读取私钥。若需更高安全等级，应将签名私钥迁至独立离线/硬件签名机（如 HSM、YubiKey、Windows DPAPI + 独立账户），与发布机物理隔离 |

---

## 6. 验收清单（另一 agent 完成后逐项自测）

- [ ] 客户端硬编码 `keys/public.xml` 与指纹 `706fa2c6...f7cd0`，代码中无网络拉取公钥的路径
- [ ] 篡改 `latest.json` 一个字节后，更新被拒绝并输出签名失败
- [ ] 替换公钥后，更新被拒绝（指纹 pin 生效）
- [ ] 篡改 `downloadUrl` 指向外部域名后，更新被拒绝
- [ ] 安装包哈希不符时，`.part` 被删除且不启动安装
- [ ] 安装包未签名或证书指纹不符时，更新被拒绝
- [ ] 传入较小的 `-InstalledSeq` 或旧版本号时，防重放/防降级生效
- [ ] 省略 `-MainAppPid` 时脚本报错；主程序进程存续期间安装不会启动；主程序退出后静默安装完成并写出 `install-result.json`
- [ ] 安装失败时旧版仍可正常启动，且 `seq` 未被错误持久化
- [ ] 至少完成一次真实发版（从 `publish_release.py` 到客户端自动升级成功）并核对 Actions 门禁通过

---

## 7. 本地文件索引

工作区：`C:/Users/vpi-1/WorkBuddy/2026-12-29-14-12-22/github-updater/`

| 文件 | 用途 |
|---|---|
| `tools/verify-update.ps1` | 客户端验签更新器（可直接复用） |
| `tools/publish_release.py` | 签名发版工具 |
| `tools/gen_signing_key.py` | 密钥对生成（已执行，勿重复执行） |
| `tools/passphrase_store.py` | DPAPI 口令读取/写入 |
| `keys/public.pem`、`keys/public.xml` | 已上线的公钥（客户端固定） |
| `local-keys/private.pem` | 加密私钥，仅本机、已入 `.gitignore`，**严禁提交或外发** |
| `.github/workflows/publish-gate.yml` | 发布门禁（事后审计，非信任根） |
| `catalog.json`、`apps/<appId>/latest.json` | 总索引与单应用清单 |
| `HANDOFF-ADD-UPDATER.md` | 本交接说明 |
