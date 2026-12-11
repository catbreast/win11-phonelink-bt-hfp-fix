# Windows 11 手机连接 (Phone Link) 蓝牙已连接但通话与短信不可用 —— 逆向抓包分析与修复

## 问题现象

在 Windows 11 的 **手机连接 (Phone Link)** 中，系统与手机端蓝牙设置均显示“已连接”，但依赖蓝牙的功能完全不可用：

- **呼叫 (Calling)** 页面报错：**“我们无法连接到你的移动设备 / 在电脑和移动设备上，尝试关闭蓝牙并重新打开。之后，单击重试以恢复设置。”**
- **短信 (Messaging)** 页面报错：**“通过蓝牙连接你的手机 / 通过蓝牙重新连接手机以发送和接收消息。”**
- 删除设备并在 Windows 设置 / 手机连接中**重新配对无效**。

---

## 为什么会同时锁死“通话”和“短信”？

1. **假连接状态（仅 BLE 在线，经典蓝牙未建连）**
   Windows 蓝牙设置页和手机侧显示的“已连接”实际上仅仅是低功耗蓝牙 **BLE (`BTHLE\DEV_...`)** 处于连接状态；而用于通话音频与控制的 **经典蓝牙 (`BTHENUM\DEV_...`)** 以及 **Hands-Free (`0000111F`)** 设备节点均处于未连接 (`DEVPKEY_Device_IsConnected = False`) 状态。
2. **国行 Android 的经典蓝牙邻近门控 (`PROXIMITY_MESSAGING`)**
   对于标记为 `"market": "China"` 且包含 `PROXIMITY_MESSAGING` 能力的已配对 Android 设备，`YourPhone.Messaging.Managed`（通过 `MessagingErrorFactory.CreateBluetoothClassicGateError`）会强制要求经典蓝牙连接处于活跃状态，否则同时阻断短信收发入口。因此 HFP 建连失败会同时锁死**呼叫**与**短信**两项核心功能。

---

## 三层根因链（逆向与 ETW 抓包实证）

> 以下偏移、版本号与行为均基于以下实测环境验证，非通用猜测值：
> - OS: Windows 11 Build `26300.10251` (`26100.1.amd64fre.ge_release.240331-1435`)
> - `ibtusb.sys`: `24.40.12.4` (Size: `5,868,760` bytes)
> - `BTAGService.dll`: `10.0.26100.9949` (Size: `1,146,880` bytes, `ImageBase = 0x180000000`)
> - `Microsoft.YourPhone`: `1.26102.184.0`

### 根因 1：Intel 蓝牙硬件 SCO Offload (`_HCIBYPASS`) 与声卡拓扑不匹配

- **二进制分析 (`ibtusb.sys` `24.40.12.4`)**：
  反汇编 `ibtusb.sys`（`RVA 0x61D43`、`0x6BDB0`、`0x6AB81`、`0x6D750`、`0x720A0`）证实，驱动默认在蓝牙 USB 控制器实例的 `Device Parameters` 下强制采用 `Sco Support Type = 2`，使 `BTHPORT` 枚举出带 `_HCIBYPASS` 后缀的 PnP 设备节点（`BTHENUM\{0000111F-0000-1000-8000-00805F9B34FB}_HCIBYPASS_...`）。
- **卡点**：
  该硬件旁路模式要求主板的 Intel Smart Sound Technology (Intel SST) 声卡侧存在对应的 `LINKTYPE_03` / `IntcBTAu.sys` 音频卸载端点。在未配备该硬件旁路驱动的机型上，系统无法挂载 `_HCIBYPASS` 节点，从而导致 **`BthHFEnum` 与系统标准 HFP 音频驱动 `BthHfAud.sys` 完全不被加载**，缺少 `Hands-Free HF Audio` 录音/播放端点。
- **修复**：
  在 `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_8087&PID_<PID>\<USB_INSTANCE_ID>\Device Parameters` 下写入（`REG_DWORD`）：
  - `HfpOffloadDisable = 1`
  - `A2dpOffloadDisable = 1`
  - `Sco Support Type = 0`
  移除残留的 `_HCIBYPASS` PnP 设备并重启蓝牙适配器后，Windows 成功枚举标准 `BTHENUM\{0000111F-...}`、`BTHHFENUM\BTHHFPAUDIO` (`BthHfAud.sys`) 及对应的 `MMDEVAPI` 音频端点。

### 根因 2：`BTAGService`（蓝牙音频网关服务）卡死在 `Stop Pending`

- 排查期间发现 `BTAGService` 所在的独立 `svchost.exe` 进程死锁在 `Stop Pending` 状态。此时常规 `Restart-Service` 会无限阻塞，且无法完成蓝牙 HFP 设备注册与服务重载。
- 必须在确认该 `ProcessId` 下仅托管 `BTAGService` 单一服务后，强制结束僵尸进程并重新启动 `BTAGService` 与 `PhoneSvc`。

### 根因 3：`BTAGService.dll` 在 47 ms 内本地拒绝 `ConnectAsync()`（零 HCI/RFCOMM 发包）

解决前两层后，手机端仍然只停留在 BLE 连接，HFP 依旧失败。通过 `logman` 联合抓取 `BTHPORT`、`BthHFEnum`、`Microsoft.Windows.Bluetooth.Hfp`、`PhoneService` 与 `YourPhone` 的 ETW/TraceLogging 日志并由 `tracerpt.exe` 解码，抓包证据彻底锁定问题边界：

1. **ETW 抓包证据**：
   - 电脑到手机 (`AA:BB:CC:DD:EE:FF`) 的经典蓝牙射频、链路密钥、ACL 建连（`HCI_Create_Connection` -> `HCI_Connection_Complete` status `0x00`）完全成功。
   - SDP 服务发现成功拿到手机全量服务表，确认手机端 **`0x111F` (`Handsfree Audio Gateway`) 位于 RFCOMM 通道 `0x04`**。
   - 其它功能（例如 `CrossDeviceService` / `InstantHotspot`）可通过 RFCOMM 正常收发载荷。
   - 然而每当 `PhoneExperienceHost.exe` 调用 `PhoneLineTransportDevice::ConnectAsync()`（包含启动自动连接与用户点击“重试”）时：
     - `Microsoft.Windows.Bluetooth.Hfp` 在 **23–47 ms** 内立即发出 `HfpConnectionUpdate`（`IsConnectionAttempt=1`, `IsConnected=0`, `StatusErrorCode=0`）。
     - `YourPhone` 记录 `result = -2147467259 (0x80004005 E_FAIL)`, `resultDetail = ConnectionFailed`。
     - **全过程 `BthHFEnum`（`BthHFEnum.sys`）和 `BTHPORT` 没有任何 HCI/L2CAP/RFCOMM 出站数据包！** 说明连接请求在离开 `BTAGService.dll` 之前就被本地拦截拒绝。

2. **触发诱因（Win11 `26300` 权限接管异常 + 未注册状态）**：
   - `YourPhone` 日志显示 `CallsConsentSyncService.TryHandOverAsync`、`MessagesConsentSyncService.TryHandOverAsync` 与 `FeatureSettingsProvider.TryGetFeatureSettingsAsync` 均在调用 `Windows.Internal.System.ConnectedDevices.PhoneLink.Extensions.TryGetConnectedDevicesPhoneLinkExtensionStatics()` 时抛出 **`0x80040154` (`REGDB_E_CLASSNOTREG`，没有注册类)**。
   - 由于 `HKCU\Software\Microsoft\Windows\CurrentVersion\Mobility` 中 `CallsConsentMigrated_<DEVICE_UUID> = 1`，手机连接将 HFP 授权与注册交给了系统扩展，扩展缺失导致没有人向 `BTAGService` 完成 HFP 注册，WinRT 查询显示 `PhoneLineTransportDevice.IsRegistered() == False`。

3. **`BTAGService.dll` (`10.0.26100.9949`) 反汇编定位**：
   - **`RVA 0x3DEB0..0x3DFFF`**（HFP 连接状态机步进函数）：预设中止转移状态 `ebx = 4`（触发 `0x3E810 -> 0x4153C` 上报 `HfpConnectionUpdate` 连接失败），随后调用 `RVA 0x3F6B0`。
   - **`RVA 0x3F6B0..0x3F8DD`**（连接许可校验）：检查本机 HFP UUID 是否为 `0x111E`（PC 端作为 Hands-Free Unit，`cmp word ptr [rsi+0xD8], 0x111E`）：
     1. 先构造 `Settings` 对象（`RVA 0x48878`，虚表 `RVA 0xDB5E8`）并调用槽位 1（`RVA 0x48940 -> 0x4894C`）；若返回非零则直接跳转 `0x3F838` 返回 `1`（允许建连）。
     2. 否则检查 `[rsi+0x190]`（当前设备已注册的 `HfpAllowedUser` 数量）。若为 `0`，输出 WPP 警告 `#0x38` 并返回 `0`，`0x3DEB0` 直接中止建连，不发任何蓝牙包。
   - **`RVA 0x4894C..0x48A0B`**（`BypassRegistration` 校验）：通过 `0x48504(0x111E)` 解析子键 `L"HandsFree"`，每次校验时动态调用 `RegOpenKeyExW` 和 `RegGetValueW` 查询：
     ```text
     HKLM\SYSTEM\CurrentControlSet\Control\Bluetooth\Audio\Hfp\HandsFree
       BypassRegistration (REG_DWORD)
     ```
     只要该值为非零（设为 `1`），`BTAGService.dll` 立即跳过 `IsRegistered` 校验放行 `ConnectAsync()`（动态读取，无需重启服务）。

---

## 仓库脚本与使用方式

仓库内提供两个独立脚本，均需在 **管理员权限的 Windows PowerShell 5.1 / PowerShell 7** 下运行：

### 1. 一键诊断与修复：`scripts/Fix-PhoneLinkBluetoothHfp.ps1`

```powershell
# 仅检查当前状态（不修改任何注册表或服务）
.\scripts\Fix-PhoneLinkBluetoothHfp.ps1 -CheckOnly

# 执行修复（关闭 Intel SCO Offload、清理 _HCIBYPASS、写入 BypassRegistration=1、解除服务死锁）
.\scripts\Fix-PhoneLinkBluetoothHfp.ps1
```

执行后打开 **手机连接 -> 呼叫 -> 重试**，即可看到：
- `BTHENUM\DEV_<PHONE_MAC>` 状态变为 `IsConnected = True`
- `扬声器 / 麦克风 (... Hands-Free HF Audio)` 音频端点从 Unplugged 变为在线（`IsConnected = True`）
- **呼叫**页恢复拨号键盘与通话历史，**短信**页同步解除经典蓝牙门控限制

> **提示**：若后续 Windows Update 升级 Intel 蓝牙驱动（`ibtusb.sys`）导致 `Sco Support Type` 被重置回 `2`，重新运行一次 `.\scripts\Fix-PhoneLinkBluetoothHfp.ps1` 即可恢复。

### 2. 全栈 ETW 抓包脚本：`scripts/Capture-PhoneLinkBtDiag.ps1`

用于捕获 `BTHPORT`、`BthMini`、`BthHFEnum`、`BTAGService`（含 `Microsoft-Windows-OneCore-Bluetooth-AG` WPP）、`PhoneService` 与 `YourPhone` 的完整交互日志并自动调用 `tracerpt.exe` 解码为 XML：

```powershell
# 默认抓取 25 秒到当前目录的 .\bt-diag-output 下
.\scripts\Capture-PhoneLinkBtDiag.ps1 -DurationSeconds 25 -OutDir .\bt-diag-output
```

---

## 免责与隐私说明

- 本仓库仅包含通用原理记录、脱敏后的逆向结构偏移与自动化诊断/修复脚本，不包含任何个人设备 MAC 地址、账户 ID、序列号、抓包 `.etl` 文件或通信记录。
- 修改驱动及系统服务注册表项前建议了解操作内容，脚本支持 `-WhatIf` 预演与 `-CheckOnly` 只读检查。
