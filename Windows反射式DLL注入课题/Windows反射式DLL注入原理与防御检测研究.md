# Windows 下基于反射式 DLL 注入的原理与防御检测研究

## 摘要

反射式 DLL 注入将 DLL 的装载逻辑放入其自身代码，在目标进程内直接处理内存中的 PE 映像，而不依赖常规的文件路径式 DLL 装载。其核心是手动完成节映射、导入解析和基址重定位等步骤。由此，单纯依靠磁盘文件或常规模块加载记录的检测会遗漏部分活动。本研究依据原始 ReflectiveDLLInjection、sRDI、PE-sieve、Volatility 3、微软 PE 文档和 MITRE ATT&CK，梳理装载原理，设计“行为日志 + 内存结构 + 人工复核”的检测方案，并提供一个只读的 Windows 进程内存巡检程序。该程序仅提供可疑线索，不能单独证明发生了反射式注入。

**关键词：** 反射式 DLL 注入；PE；进程注入；内存取证；Sysmon；误报控制

**研究日期：** 2026 年 11 月 4 日。**研究方法：** 阅读项目原始仓库及源码、核对微软与 MITRE 文档、编写只读分析工具、用本机真实 PE 文件和无害内存样本验证。本文没有把预期现象写成真实攻击实验结果。

**配套源码：** [PE 静态解析器](pe_inspect.py)、[非执行映像模型](pe_mapping_model.py)、[进程内存扫描器](memory_region_scanner.py)、[Sysmon 事件关联器](sysmon_correlate.py)、[无害内存样本](lab_fixture.py)。运行方法见 [README](README.md)。

## 0. 研究问题与术语边界

本文回答三个问题：反射式装载相较常规 DLL 加载，究竟改变了哪些 PE 装载步骤？哪些主机证据可能留下、哪些证据不能作为排除依据？如何在不运行未知 DLL 的条件下验证关键结构和检测逻辑？

需要区分三个概念：**常规 DLL 注入**通常是把 DLL 路径交给目标进程中的系统加载器；**反射式 DLL 注入**把 DLL 字节放到目标进程后，由 DLL 自带代码在该进程内完成装载；**反射式代码加载**还可发生在同一进程中。MITRE 分别使用 [T1055.001](https://attack.mitre.org/techniques/T1055/001/) 描述 DLL 进程注入，并使用 [T1620](https://attack.mitre.org/techniques/T1620/) 描述反射式代码加载。实际案例可能同时涉及二者，不应把技术编号当作互斥分类。

## 1. 研究范围与资料

1. [stephenfewer/ReflectiveDLLInjection](https://github.com/stephenfewer/ReflectiveDLLInjection)：原始实现，README 明确描述从内存中的 DLL 找到自身映像、解析依赖、重定位并调用入口函数的过程。适合作为原理资料；其 README 所列支持系统止于 Windows 8，不能据此推断现代 Windows 上的兼容性。
2. [monoxgas/sRDI](https://github.com/monoxgas/sRDI)：将反射式装载器包装为位置无关载荷的后续实现，说明该技术可与多种执行入口组合。本文只比较其设计思想。
3. [hasherezade/pe-sieve](https://github.com/hasherezade/pe-sieve)：面向单进程的内存扫描工具，项目明确列出对反射式 DLL 注入等内存植入的识别；其[选项文档](https://github.com/hasherezade/pe-sieve/wiki/4.-Additional-features-%28options%29)介绍 JSON 报告、线程调用栈和扫描模式。
4. [volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3)：离线内存取证框架，可结合 [Malfind 插件源码](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/malware/malfind.py)、模块和进程视图分析可疑映像。实际插件名称以安装版本的帮助输出为准。
5. [Microsoft PE 格式规范](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)、[Sysmon 事件说明](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)、[MITRE ATT&CK T1055.001](https://attack.mitre.org/techniques/T1055/001/)：分别作为结构、遥测和技术分类的依据。

### 1.1 GitHub 源码核对结果

- 原始项目的 [ReflectiveLoader.c](https://github.com/stephenfewer/ReflectiveDLLInjection/blob/master/dll/src/ReflectiveLoader.c) 是最直接的实现证据。源码从当前位置寻找映像，枚举已加载模块以找到所需系统函数，随后复制头和节、处理导入与重定位，最后进入映像入口。源码中使用一次 RWX 分配是**该实现**的选择，不应推广为所有反射式装载的必要特征。
- [sRDI](https://github.com/monoxgas/sRDI) 把原理扩展到位置无关包装；它说明“承载 DLL 的字节”和“触发执行的入口”可以被不同包装方式组合。因此，检测不能只针对一个工具的函数名或固定字节序列。
- [PE-sieve 的报告格式](https://github.com/hasherezade/pe-sieve/wiki/3.3.-JSON-reports)区分 `implanted_pe`（不与磁盘 PE 文件关联的手工映射 PE）与 `implanted_shc`（PE 外代码区域，可能包括 JIT）。这比仅检索 `MZ` 签名更接近可复核的证据分类；但两项统计仍需结合场景人工判断。
- [PE-sieve 的内存页结构](https://github.com/hasherezade/pe-sieve/blob/master/scanners/mempage_data.h)显式保存 `is_private`、`mapping_type`、`is_listed_module`、`mapped_name` 等字段。这支持本文采用“区域类型、文件来源、模块清单”联合分析，而非单一签名判定。

### 1.2 证据可信度

项目 README 适合确认设计目标，源码适合确认特定版本的实现步骤；微软 PE 规范用于解释字段含义；Sysmon 文档用于确认事件语义；MITRE 用于技术分类。任何仓库示例和旧版 README 中的系统兼容性描述都不能代替在当前实验环境的实测。

## 2. 技术原理

Windows 常规 DLL 装载通常由系统加载器处理映像映射和运行时准备。反射式装载则由进入目标进程的代码自行完成核心步骤。原始项目的前提是 DLL 字节已经位于目标进程的某处，且目标进程中已有执行入口；“反射式”描述的是后续的**内存自装载**，并不等同于某一种固定的远程线程创建方式。[来源：原始项目](https://github.com/stephenfewer/ReflectiveDLLInjection)

从 PE 结构看，概念流程如下：

```text
目标进程中已有原始 DLL 字节和执行入口
    ↓
定位当前 PE 映像，读取 DOS / NT 头及节表
    ↓
准备映像内存，按虚拟地址布局放置各节
    ↓
解析导入表，处理基址重定位及所需初始化
    ↓
设置适当的页面权限，进入映像入口
```

其中，磁盘文件偏移和内存相对虚拟地址不同；映像若不能放在首选基址，绝对地址引用需要按重定位表修正；导入表中的外部函数引用需要得到实际地址。TLS、异常处理、延迟导入、节权限和卸载等行为会影响更完整实现的正确性，不能把一个最小示例等同于系统加载器。[来源：Microsoft PE 格式规范](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

### 2.1 磁盘布局与内存布局

PE 文件以 DOS 头中的 `e_lfanew` 指向 NT 头。COFF 头给出节数和机器类型；可选头给出 `ImageBase`、`AddressOfEntryPoint`、`SizeOfImage`、`SizeOfHeaders` 与数据目录。每个节同时有 `PointerToRawData`（文件偏移）和 `VirtualAddress`（RVA）。因此，同一字节在文件与映像中的位置通常不同。例如某节的文件起点是 `0x400`、RVA 是 `0x1000`，节内偏移 `0x20` 对应文件偏移 `0x420`，在映像中则位于 `映像基址 + 0x1020`。这是手动映射必须处理的核心转换。[来源：PE 规范的节表与 RVA 定义](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

### 2.2 导入和重定位

导入目录给出依赖模块和导入符号。`OriginalFirstThunk` 可描述按名称或序号导入的项目，`FirstThunk` 对应需要填入解析地址的位置。处理导入不能简单地把文件中的 thunk 数值直接当成运行时函数地址。基址重定位目录由块组成，每块包含页 RVA、块大小及若干类型/偏移项；当实际基址与首选基址不同，`delta = 实际基址 − ImageBase`，需要按重定位类型修改目标值。常见 x86 `HIGHLOW` 是 32 位目标，x64 `DIR64` 是 64 位目标；类型 `ABSOLUTE` 是填充。实际加载器还必须处理边界、异常情形与体系结构差异。[来源：PE 规范的导入表和基址重定位](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

### 2.3 装载器完整性问题

PE 的 TLS 目录可以包含初始化模板和回调；异常处理、延迟导入、最终页面权限以及缓存一致性也会影响执行。原始项目源码展示了一个特定年代、特定目标的最小装载器，其处理范围不能被理解为系统加载器的完整替代。特别是“可以解析头和节”并不意味着“任意 DLL 都能正常执行”。本课题的模型代码有意停在字节数组映射和重定位验证，不将未完成的装载模型当成真实可运行 DLL 加载器。[来源：PE 规范](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)、[原始装载器源码](https://github.com/stephenfewer/ReflectiveDLLInjection/blob/master/dll/src/ReflectiveLoader.c)

该技术的防御意义在于：手动映射的代码可能位于**私有可执行内存**，不一定呈现为正常文件映射模块。缺少普通 DLL 的 ImageLoad 事件可以作为辅助线索，但不是独立证据；不同装载变体和监控配置会改变可见性。[来源：MITRE ATT&CK](https://attack.mitre.org/techniques/T1055/001/)、[Sysmon 文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## 3. 防御检测设计

### 3.1 行为层

在授权实验环境中记录进程创建、跨进程访问与远程线程等事件。Sysmon 的 Event ID 8 记录跨进程创建线程，包含源与目标进程及推断的起始模块/函数；若起始地址不属于已知模块，相应字段可能为空。Event ID 10 记录进程访问，Event ID 7 记录映像加载，但 Event ID 7 默认关闭且全量开启可能产生大量日志。检测时以**同一源进程、目标进程、时间窗口**关联这些事件，不应把某一个事件直接判为恶意。[来源：Sysmon 文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

### 3.2 内存层

使用 `VirtualQueryEx` 枚举目标进程的内存区域，优先检查已提交、私有、可执行区域，再寻找 PE 头、线程起始地址与内存区域的关系，并与正常文件映射模块清单核对。`VirtualQueryEx` 返回的区域类型和保护属性是筛选依据，但写时复制等情形会影响类型解释。[来源：Microsoft VirtualQueryEx 文档](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)

附带的 [memory_region_scanner.py](memory_region_scanner.py) 实现了最小只读巡检：输入一个 PID，输出该进程的私有可执行区域、大小、保护属性和区域开头是否可读到 `MZ`/`PE` 签名。它只申请查询和读取权限，不修改目标进程。PE 头可能被移除、位于非可执行区域或分布在不同保护区，因此 `false` 不能排除注入；合法 JIT、运行时、浏览器及安全软件也可能出现私有可执行页，因此发现本身不能定性。

### 3.3 交叉验证

对高优先级线索，使用 PE-sieve 对单进程做二次扫描；需要离线分析时，采集经授权的内存镜像后使用 Volatility 3 的相关插件。复核时记录进程路径、签名、线程信息、区域属性、内存映像结构以及相邻时间的 Sysmon 事件。只有多项证据互相支持时才提升告警等级。[来源：PE-sieve](https://github.com/hasherezade/pe-sieve)、[Volatility 3](https://github.com/volatilityfoundation/volatility3)

### 3.4 可执行的分层判读规则

本课题把输出分为“待核查”而非“恶意/正常”两值：

1. **候选区域：** `MEM_COMMIT`、`MEM_PRIVATE` 且页面可执行。它代表可能存在动态生成或手工映射代码，也包含正常 JIT。
2. **结构增强：** 候选区域附近存在有效 PE 头，或 PE-sieve 报告 `implanted_pe > 0`。如果只有 `MZ`/`PE` 两个签名，仍需校验完整头、节范围与目录结构。
3. **行为增强：** Event ID 8 的目标进程与候选区域所在进程一致，且线程起始模块不能解析；前 60 秒存在同一源和目标的 Event ID 10。该时间窗口只是实验参数，不是通用阈值。两个事件只能说明相关行为，不能证明已写入 DLL 字节。
4. **人工确认：** 排查 JIT、调试器、安全产品、授权热补丁；核验进程签名、启动链、线程与区域地址、映像结构和磁盘映射。证据不完整时保留“不确定”。

这一判读规则从 [Sysmon 事件字段](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)、[PE-sieve 报告分类](https://github.com/hasherezade/pe-sieve/wiki/3.3.-JSON-reports)和 [MITRE 的行为检测建议](https://attack.mitre.org/techniques/T1055/001/)推导而来，是本文的**实验设计**，不是上述项目原封不动提供的产品规则。

### 3.5 防护措施

可在合适的应用上评估 Windows Exploit Protection 的 Arbitrary Code Guard（ACG）。微软说明 ACG 限制动态生成代码被标记为可执行，同时指出 JIT 应用的兼容性影响；因此先用审计模式观察，再针对具体程序决定是否强制启用。对依赖动态代码的浏览器或运行时不能简单全局套用。[来源：微软 Exploit Protection 参考](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)、[审计与事件说明](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection)

## 4. 代码实现与验证

所有附带代码均为 Python 3，使用标准库。它们分别覆盖 PE 静态结构、节映像和重定位的**非执行模型**、进程内存初筛、Sysmon 事件关联与无害验证样本。源码均有入口命令和错误处理。代码只读文件或目标进程；唯一写入可执行内存的 `lab_fixture.py` 只操作自身进程、不执行该内存中的字节。

### 4.1 静态 PE 解析器 `pe_inspect.py`

程序验证 `MZ`、`PE\0\0`、COFF 头和 PE32/PE32+ 可选头；解析节表与数据目录；把 RVA 转成文件偏移；列出导入 DLL 与函数、重定位块/类型和 TLS 字段；输出文件 SHA-256。所有读取都做文件范围检查，异常输入返回错误，不执行被分析文件。`rva_to_file()` 中先判头，再判断某 RVA 是否落在节的原始字节范围内，这体现“文件中的空洞与运行时零填充并非同一回事”。[结构依据：微软 PE 规范](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

```powershell
python pe_inspect.py C:\Windows\System32\kernel32.dll --pretty
```

### 4.2 非执行映像模型 `pe_mapping_model.py`

程序把头和节复制到 `bytearray(SizeOfImage)`，用 `VirtualAddress` 放置节内容；按基址差值修正 x86 `HIGHLOW` 或 x64 `DIR64` 项，并报告前五个修正示例。它不解析运行时导入、不设置内存权限、不处理 TLS 回调、不调用入口，因此是供检查布局和算术的模型，不是完整加载器。对未知重定位类型直接报错，避免静默产生错误结果。`--delta` 默认 `0x100000`，只改变内存中的模拟结果。[算法字段依据：微软 PE 规范](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

```powershell
python pe_mapping_model.py C:\Windows\System32\kernel32.dll --delta 0x100000
```

### 4.3 只读内存扫描器 `memory_region_scanner.py`

扫描器使用 `OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)`、`VirtualQueryEx` 和 `ReadProcessMemory`。它只读取每个私有可执行区域起始页的至多 4096 字节，检查 DOS 头和由 `e_lfanew` 指向的 PE 签名。每条 JSON Lines 包含 PID、基址、区域大小、保护属性及签名结果。它不是 PE-sieve 的替代：只检查区域开头会漏掉分区映像或被清除的头，也不会分析线程或文件映射。[API 依据：微软 VirtualQueryEx 文档](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)

```powershell
python memory_region_scanner.py <你有权检查的进程PID>
```

### 4.4 Sysmon 事件关联器 `sysmon_correlate.py`

输入包含 Event ID 7、8、10 的 Sysmon XML。程序以 Event ID 8 为中心，按源与目标的 ProcessGUID（缺失时退回 PID）匹配前 60 秒内的 Event ID 10，报告目标进程、起始地址、`StartModule` 是否为空及先前进程访问的 `GrantedAccess`。它不把 Event ID 7 缺失当作判断条件；代码读取 ID 7 是为了保留扩展空间，当前输出只依赖 ID 8 和 10。进程 GUID 用于降低 PID 复用造成的错误关联。[事件定义：微软 Sysmon 文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

在实验虚拟机中，先按微软文档安装并配置 Sysmon，确认确实采集 ID 8、10；然后以管理员权限导出自己实验时间窗的 XML：

```powershell
$start = (Get-Date).AddMinutes(-30)
$events = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=8,10; StartTime=$start }
$xml = '<Events>' + (($events | ForEach-Object { $_.ToXml() }) -join '') + '</Events>'
[System.IO.File]::WriteAllText((Join-Path (Get-Location) 'sysmon-export.xml'), $xml)
python sysmon_correlate.py sysmon-export.xml --window-seconds 60
```

### 4.5 已执行的验证与结果

本次验证环境为 Windows NT `10.0.26300.0`，Python `3.14.7`。这些是运行环境版本，不能推断用户虚拟机配置。用本机 `System32\kernel32.dll` 验证 PE32+ 路径：8 个节、104 个导入描述符、8 个重定位块，模型修正 778 项。用 `SysWOW64\kernel32.dll` 验证 PE32 路径：6 个节、102 个导入描述符、115 个重定位块，模型修正 9441 项。这些数值是本机文件的实测值，随 Windows 构建可能变化。两个文件 SHA-256 分别为 `e132eba4166256e2f414b91fe7d5386590bc5ea8626aee5af9c9738383cf2ae1`、`7f04765684de5ecb702afb5c4cfbfde12a4e61a125389ee23166aa66430e62f0`。

内存检测验证：运行 `lab_fixture.py` 后，以其 PID 调用扫描器，结果发现 **2 个私有可执行区域，其中 1 个区域带有样本写入的 `MZ`/`PE` 标记**。该标记是故意构造的简短字节序列，不是完整 PE，也不代表真实注入。它验证了筛选与读取路径，同时说明仅靠签名容易被误导。`sysmon_correlate.py` 通过包含一条 ID 10 与 12 秒后一条 ID 8 的合成 XML，正确输出 `preceding_process_access_count = 1` 且 `start_module_unresolved = true`。合成事件只验证程序逻辑，不能当作真实主机遥测。

## 5. 可复现实验方案

**环境：** 隔离的 Windows 虚拟机、与其位数一致的 Python 3、Sysmon、PE-sieve；仅分析自己创建或明确获授权的进程。记录 Windows 版本、工具版本和配置，以便复现。

1. 选取普通系统进程、Python 进程及浏览器或其他 JIT 进程作为良性样本。运行 `python memory_region_scanner.py <PID>`，保存 JSON Lines 输出，并记录合法私有可执行页带来的误报线索。先运行 `lab_fixture.py`，在它等待输入时扫描打印的 PID，然后按 Enter 释放内存，确认验证链路正确。
2. 在课程许可的隔离环境中，使用已获授权的教学样本产生内存加载行为；记录样本来源、哈希、目标 PID 与发生时间。本文不提供跨进程写入、启动载荷或规避防护的可执行步骤。
3. 对各样本使用同一套巡检与 PE-sieve 设置（例如 `pe-sieve.exe /pid <PID> /json`），关联 Sysmon Event ID 8、10；如启用 Event ID 7，记录过滤规则。PE-sieve 的命令参数以实际安装版本的 `/help` 为准。把各工具输出与人工复核结论一同保存。[来源：PE-sieve 参数文档](https://github.com/hasherezade/pe-sieve/wiki/4.-Additional-features-%28options%29)
4. 报告每类样本的样本数、真正例、假正例、假负例，以及检测耗时。计算 `精确率 = TP / (TP + FP)`、`召回率 = TP / (TP + FN)`。如缺少真实样本或标注，不填写虚构指标。

**预期可观察现象：** 手动映射样本可能出现私有可执行区域和跨进程执行迹象；良性 JIT 也可能命中前者。具体结果必须以本机实验数据为准。

### 5.1 实验记录模板

每个样本保存：样本编号、来源与授权范围、文件 SHA-256、系统和工具版本、实验时间、源/目标进程及 GUID、Sysmon 相关事件、扫描器命中区域、PE-sieve 报告、人工标注、标注依据。标注至少区分“已证实手工映射”“合法动态代码”“证据不足”；只有前两类参与二分类指标计算。实验数据中的进程名、地址与哈希可复核，不能仅用截图代替原始报告。

## 6. 局限与改进

- 仅看 `MZ`/`PE` 签名容易漏检：映像头可能被擦除、加密、位于不可执行页，或者目标采用其他内存载荷形态。
- 仅看私有可执行内存容易误报：JIT 编译和某些防护产品会产生类似区域；应加上进程身份、调用栈、代码签名和事件时间线。
- Sysmon Event ID 8 只能覆盖其可观察到的跨进程线程创建；其他执行方式不会必然触发相同事件。Event ID 7 的缺失也可能来自配置、过滤或采集失败。
- 扫描器采用只读进程访问，可能因权限、受保护进程、位数不匹配或进程快速退出而失败。建议以同位数 Python 运行，并将失败纳入实验记录。
- `pe_mapping_model.py` 只实现字节布局与常见基址重定位的数学过程，不支持完整的 Windows 装载器语义；它的成功输出不能证明相应 DLL 可被反射式运行。
- 本次没有使用真实反射式注入样本，因此没有报告灵敏度、精确率或规避能力。课程实测应按第 5 节补齐，并把环境与原始输出附在提交材料中。

## 7. 结论

反射式 DLL 注入的关键是目标进程内的 PE 自装载，而不是某个固定 API 调用。可靠检测应将跨进程行为、内存区域及 PE 结构、线程归属和模块来源联系起来；任何单项特征都不足以独立判定。本文提供了可运行的静态 PE 解析器、非执行映像/重定位模型、只读内存初筛器、Sysmon 事件关联器以及无害测试样本，并如实区分已验证功能与尚需课程实验的数据。PE-sieve 与 Volatility 3 可承担更深入的确认和取证。

## 参考资料

1. Stephen Fewer, [ReflectiveDLLInjection](https://github.com/stephenfewer/ReflectiveDLLInjection).
2. monoxgas, [sRDI](https://github.com/monoxgas/sRDI).
3. hasherezade, [PE-sieve](https://github.com/hasherezade/pe-sieve)及[选项文档](https://github.com/hasherezade/pe-sieve/wiki/4.-Additional-features-%28options%29).
4. Volatility Foundation, [Volatility 3](https://github.com/volatilityfoundation/volatility3).
5. Microsoft, [PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), [VirtualQueryEx](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex), [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
6. MITRE ATT&CK, [T1055.001 Dynamic-link Library Injection](https://attack.mitre.org/techniques/T1055/001/).
7. MITRE ATT&CK, [T1620 Reflective Code Loading](https://attack.mitre.org/techniques/T1620/).
8. Microsoft, [Exploit protection reference](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)及[Exploit protection 审计与事件](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection).
