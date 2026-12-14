# 课题材料：Windows 反射式 DLL 注入原理与防御检测

## 文件

- `Windows反射式DLL注入原理与防御检测研究.md`：研究报告，包含源码与官方文档引用、已验证结果及后续实验方案。
- `pe_inspect.py`：只读 PE 静态解析器，列出节、导入、重定位和 TLS。
- `pe_mapping_model.py`：纯 Python 的节布局与基址重定位模型；只修改本进程中的 `bytearray`，不执行 DLL。
- `memory_region_scanner.py`：按 PID 只读枚举私有可执行内存。
- `sysmon_correlate.py`：关联导出的 Sysmon Event ID 8 和 10。
- `lab_fixture.py`：在自身进程建立一个无害的可执行内存标记，供扫描器验证；不运行该页中的代码。

## 快速运行

在 Windows PowerShell 中进入本目录，使用 Python 3：

```powershell
python .\pe_inspect.py C:\Windows\System32\kernel32.dll --pretty
python .\pe_mapping_model.py C:\Windows\System32\kernel32.dll
python .\lab_fixture.py
```

记下最后一条命令打印的 PID，另开 PowerShell 执行：

```powershell
python .\memory_region_scanner.py <PID>
```

扫描后回到样本窗口按 Enter 释放内存。Sysmon 导出和关联命令见报告第 4.4 节。代码未实现跨进程写入或执行。
