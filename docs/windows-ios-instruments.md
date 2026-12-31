# 在 Windows 上录制 iPhone 性能

`xcross instruments` 通过 USB 使用 iPhone 的开发者服务。本地可以直接采集、符号化和分析。采集器输出 HTML、CSV、Perfetto、Speedscope 和 WPA 可读文件。它不生成 Apple 原生的 `.trace`，也不包含 Xcode 的 GPU 回放器。

## 开始录制

使用已配对、解锁、开启开发者模式的 iOS 17 及以上设备。先按照[真机调试环境](windows-ios-debug.md#1-最小环境和连接)准备 Windows 设备桥和开发者镜像。以下命令在仓库根目录的 PowerShell 中运行，使用设备桥已有的 `pymobiledevice3==11.84.0`。建议使用 Python 3.12。

```powershell
$xc = '.\bin\xcross.cmd'
$cfg = '.\examples\performance.local.json'
Copy-Item .\examples\ios-instruments.json $cfg
# 编辑刚复制的文件，打开目标应用，然后执行以下命令
& $xc instruments record --config $cfg --seconds 15 --schedule --gauges
```

也可复用 `xcross debug` 配置。配置文件内相对路径以该文件所在目录为准。命令行 `--out` 相对于当前工作目录。默认在当前目录的 `xcross-runs` 下新建时间戳目录，已有目录不会被覆盖。

| 条件 | 配置方式 |
| --- | --- |
| 手机已有开发版 | `installed_bundle_id` 必须是签装后的完整 ID，`executable` 对应 CFBundleExecutable，`build_number` 是字符串形式的 CFBundleVersion。不会猜测团队后缀。多台 USB 设备时加 `udid` |
| 仅看进程、调度和设备指标 | 只需上述字段，加 `--counters-only`。默认不启动应用，`--foreground` 请求已有进程回到前台。仅在明确指定 `--launch` 且目标未运行时启动 |
| 还需要调用栈与源码行 | `binary` 指向 arm64 主程序，`dsym` 指向匹配的 dSYM。采样前校验主程序、符号和运行中映像的 UUID。`--symbolizer` 可直接指定 llvm-symbolizer.exe，也可填写 `llvm_bin` 或设置 `XCROSS_LLVM_BIN` |
| 项目和引擎分离 | `source_map` 按最长前缀映射编译机到 Windows 的源码目录。`frameworks` 可提供随包框架，`device_support` 可指向以当前系统构建号命名且包含 Symbols 的 DeviceSupport 目录。未匹配的映像保留未知帧 |

录制不会使用配置中的取包、编译、签名或安装命令。`--seconds` 支持 3 到 60 秒。`--sample-ms` 可取 1、2、5、10，默认 5。建议从 10 到 15 秒开始，频率越高或打开调度后，采集开销越大。若缓冲达到 96 MiB，缩短录制或降低栈采样频率。

## 怎样读结果

直接打开 `report.html`。在任一曲线上拖动选择时间段，切换指标分组，展开线程调度，或按线程查看函数。主程序热点取每条栈中最靠近栈顶的主程序函数。自身采样只计栈顶，包含子调用按模块和函数归并，同一条栈里递归出现多次只计一次。调用树以根到叶的顺序逐层展开。线程状态和 QoS 只代表初始快照。

| Instruments 里的问题 | Windows 可用的数据及限制 |
| --- | --- |
| Time Profiler | 定时采样运行中线程，显示栈、函数、线程和源位置。采样数乘周期是估算权重。与 [CPU Profiler 的硬件周期采样](https://developer.apple.com/videos/play/wwdc2025/308/)有区别 |
| System Trace | `--schedule` 配对开始快照中属于目标 PID 的线程在同一 CPU 的调入、调出，保留 CPU 编号。只对能配对的可运行事件计算就绪到调入的时延。起止不完整、丢包和冲突的区间不推算，超过 25 万段标记截断。新建线程可能不在初始集合内 |
| Activity Monitor、内存和磁盘 | 约 500 ms 一次。单核满载按 100% 计。驻留、物理占用、匿名和压缩内存口径有重叠。读写、缺页和切换按相邻进程计数与设备时间求差，缺基线或计数重置时留空。没有逐文件路径 |
| Network、Energy | `--gauges` 只记录目标 PID 的收发速率、包速率和设备返回的能耗评分。网络按设备上报时间对齐，能耗按接收时间标记。无 HTTP 内容或目标地址。评分不换算为瓦数，不等同于电源轨测量 |
| Core Animation、GPU | 约每秒一次的整机屏幕帧率和 GPU、Tiler、Renderer 利用率。游戏逐帧耗时需要 Metal HUD。不能由整机 FPS 推断某个 App 的卡顿率或 GPU 命令 |
| VM Tracker、Leaks、Allocations | 单独运行下节的命令，避免把堆扫描或分配跟踪的额外开销混进常规录制 |

调度使用 [XNU 的调度事件](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/sched_prim.c)。ARM64 的 [kperf 用户栈](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kperf/callstack.c#L327-L374)末尾带有供修正使用的 LR。采集器丢弃这项，保留当前 PC，其他返回地址回退一条指令。旧版原型录制缺少原始事件，离线导出会提醒重新录制。

- `capture.json` 保留过滤后的数据。`counters.csv` 的 `scope` 区分进程和设备。`schedule.csv` 采用微秒，空的就绪时长表示没有可靠配对。
- `perfetto.json` 是 Chrome Trace Event 格式。CPU 样本是瞬时事件，调度运行段和就绪段有持续时间。`cpu.speedscope.json` 和 `cpu.folded` 用于火焰图。`time-profile.xml` 供微软的 WPA 插件读取。
- `& $xc instruments export .\xcross-runs\<录制目录>\capture.json --out .\xcross-runs\reexport` 可离线重建报告。不会连接手机。
- 只把目标进程的栈与线程、已筛选的计数器和请求的诊断结果写入文件。报告仍可能包含项目符号、文件路径、线程名或类名，请放在本地。不要提交录制文件、设备标识或可识别个人的配置。

## 诊断内存

```powershell
& $xc instruments vm --config $cfg --interval 5
& $xc instruments leaks --config $cfg
# 仅在应用已退出且需要从启动时跟踪堆分配时执行
& $xc instruments allocations --config $cfg --launch --seconds 5
```

`vm` 默认取一份快照。`--interval 5` 在第一份完成后等待 5 秒，再对同一 PID 取完整快照。`vm.json` 保留设备报告的总量、区间并集和重叠量。`vm.csv` 按段名和 VM 标签列出最后一份统计与变化量，单位为字节。重叠地址单列。含重叠的区域不参与驻留、脏页、换出页的小计，无法可靠比较的页增量留空。映射页可能共享物理内存，不能把小计当作物理占用。参看 [Apple 的 VM Tracker 说明](https://developer.apple.com/documentation/xcode/analyzing-the-memory-usage-of-your-metal-app)。

`leaks` 只保留设备返回的疑似泄漏分配数和耗时，不保存内存图或地址。缺失计数会报错。单次计数无法证明持续增长，也无法推导独立缺陷数。[堆扫描可能暂停应用](https://developer.apple.com/videos/play/wwdc2024/10173/)，请避开性能录制和需要实时操作的时段。

`allocations` 由设备提供跟踪环境，必须显式冷启动。若已有运行实例就退出。仅汇总本次观测到的分配、释放和仍存活的类别及大小。存活分配可能仍在正常使用。单次最多 100 万个事件，达到上限会标明截断。工具不会代为结束进程。

## Metal 逐帧日志与抓帧

```powershell
# 已有进程只监听现有 HUD 日志。应用已退出时，--launch 带入本次启动的 HUD 环境变量
& $xc instruments record --config $cfg --metal-hud --launch --seconds 20
& $xc instruments metal list --config $cfg --project ExampleGame
& $xc instruments metal pull --config $cfg --project ExampleGame --name 'frame.gputrace'
# 自定义输出目录，使用目标应用沙盒内的相对路径
& $xc instruments metal list --config $cfg --directory Documents/Captures
# 实验性 UE 启动抓帧，要求应用已退出、包体支持捕获和 r.CaptureMetal
& $xc instruments metal capture --config $cfg --project ExampleGame
```

[Metal Performance HUD](https://developer.apple.com/documentation/xcode/monitoring-your-metal-apps-graphics-performance/) 需要 `MTL_HUD_ENABLED=1` 和 `MTL_HUD_LOG_ENABLED=1`。只读取目标 PID 的标准 HUD 数值记录。没有数据时报告显示缺失，绝不拿整机 FPS 补齐。`hud-frames.csv` 按原始帧号列出呈现间隔和 GPU 时间，单位为毫秒。批次接收时间有延迟，HUD 统计独立于曲线时间选区。超预算帧数和 [Apple 的 Hitches](https://developer.apple.com/documentation/xcode/understanding-hitches-in-your-app) 口径不同。

`metal list/pull` 通过开发应用获准的沙盒访问读取现有 `.gputrace` 文件或目录包。默认用可执行文件名查找常见 UE Saved/Profiling/MetalCapture 目录。可用 `--project` 指定独立项目名，或用 `--directory` 指向 Documents、Library、tmp 下的自定义目录。拒绝链接、同名冲突和目录穿越。传输后复查清单与文件哈希，未通过校验时不会发布最终文件。

`metal capture` 要求设备元数据确认 `MetalCaptureEnabled=true`。此开关本身不能证明 [运行时允许写入 GPU Trace](https://developer.apple.com/documentation/xcode/capturing-a-metal-workload-programmatically)。仅对已退出的 UE 开发版传入 `-ExecCmds="r.CaptureMetal 1"`，等待唯一且稳定的新文件。要抓指定场景，请在应用内触发捕获后用 `list/pull`。Windows 端只负责发起请求和取回文件。[回放与逐 draw 检查](https://developer.apple.com/documentation/xcode/replaying-a-gpu-trace-file)仍需兼容的 Xcode 和 GPU。

## 复用 Windows Performance Analyzer

[微软的 Apple 性能插件](https://github.com/microsoft/Microsoft-Performance-Tools-Apple) 可读取 `time-profile.xml` 的 CPU 采样表。每条样本包含线程、进程、栈顶、完整调用栈和采样权重，缺失的 CPU 编号不推测。WPAExporter 旧版 CSV 可能丢掉非 ASCII 名称，XML 中这类字符以转义形式保留。查看原始名称可用 HTML 或 Speedscope。已有原生 `.trace` 可以另用[官方 1.4.0 插件](https://github.com/microsoft/Microsoft-Performance-Tools-Apple/releases/tag/v1.4.0)打开受支持的表。

```powershell
# 使用 Microsoft-Performance-Tools-Apple.zip 解压得到的目录
$plugins = 'D:\Tools\Apple\MicrosoftPerfToolkitAddins'
$xml = 'D:\Recordings\example\time-profile.xml'
$preset = (Resolve-Path .\examples\ios-cpu.wpaProfile).Path
wpaexporter.exe -nodefault -addsearchdir $plugins -listplugins
wpa.exe -i $xml -nodefault -addsearchdir $plugins -profile $preset

# 可选的命令行验证
$csv = (New-Item -ItemType Directory -Path .\xcross-runs\wpa-export).FullName
wpaexporter.exe -i $xml -nodefault -addsearchdir $plugins -profile $preset -outputfolder $csv
```

如果 `-listplugins` 看不到 `iOS Trace Processor`，先核对 Windows Performance Toolkit 的 SDK 版本。微软 1.4.0 插件引用 Performance SDK 1.3。**仅对自带 SDK 1.2 的旧 WPA**，可在独立目录构建 CPU 采样表。需要 Git、PowerShell 7、.NET SDK 8 或以上、PATH 中的 wpaexporter，以及[官方发布包](https://github.com/microsoft/Microsoft-Performance-Tools-Apple/releases/tag/v1.4.0)中的 ZIP 文件。脚本校验发布包摘要、读取指定 Git 提交、使用旧版层级列接口，不会安装插件或覆盖 Windows 文件。

```powershell
git clone --depth 1 --branch v1.4.0 https://github.com/microsoft/Microsoft-Performance-Tools-Apple.git .\out\apple-src
$plugins = .\tools\xcross-deploy\build-wpa-apple-cpu.ps1 -AppleSource .\out\apple-src -AppleZip "$HOME\Downloads\Microsoft-Performance-Tools-Apple.zip" -OutDir .\out\wpa-cpu
wpaexporter.exe -nodefault -addsearchdir $plugins -listplugins
```

兼容构建只包含 CPU Usage (Sampled) 表，使用普通层级栈列。其他分析表需使用官方兼容版本。常规录制、HTML、Perfetto 和 Speedscope 均不依赖 WPA。

## 验证边界

Windows 和 iOS 26.0.1 真机验证覆盖定时运行栈、设备图形指标、调度与就绪配对、网络计数和能耗评分、两次独立 VM 快照、泄漏计数、Metal 清单和禁用时的拒绝路径。校验包括用 Perfetto 导入，核对 Speedscope schema，以及用本机 WPAExporter 和兼容插件回读每条采样的时间、线程、栈和权重。

堆分配聚合、HUD 帧解析、GPU 跟踪文件与目录包复制有离线验证。尚未用支持这些功能的测试进程完成分配跟踪冷启动、真实 HUD 逐帧录制和新 `.gputrace` 生成。没有验证 dyld 首帧、完整的 Metal System Trace、硬件周期剖析或 Xcode 所有模板。设备服务与版本差异可能导致个别通道不可用。
