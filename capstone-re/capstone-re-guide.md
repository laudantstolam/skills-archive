# Capstone RE Skill Guide

## EN (English)

This skill contains 15 core techniques for using Capstone in CTF reverse engineering and bug hunting scenarios.

### Prerequisites

- Python 3
- `pip install capstone unicorn pefile`

### Core Techniques

1. **Bulk XOR Constant Extraction** - Extract XOR keys from massive binary collections
2. **Known-Plaintext Attack** - Recover crypto keys from VM bytecode
3. **Recursive Descent Disassembly** - Handle interleaved code/data
4. **Instruction Sequence Matching** - Detect crypto signatures by mnemonic patterns
5. **Stack String Reconstruction** - Recover obfuscated strings from stack frames
6. **Cross-Reference Resolution** - Build call graphs for vulnerability discovery
7. **Self-Decrypting Layer Brute-Force** - Validate decryption layers using Capstone as oracle
8. **Anti-Debug Detection** - Identify ptrace/RDTSC/INT3 scanning patterns
9. **Direct Syscall Detection** - Find HellsGate/HalosGate style syscalls
10. **SEH-Based Deobfuscation** - Parse Exception Handler tables for real code
11. **YARA Rule Generation** - Create signatures from opcode sequences
12. **Patch Diffing for Vulnerability Discovery** - Fingerprint functions for static analysis
13. **Mixed-Mode Processing** - Combine static analysis with dynamic tracing
14. **VM Handler Extraction** - Deconstruct custom bytecode interpreters
15. **Unicorn + Capstone Emulation** - Script repeatable analysis for hardened binaries

### Use-Case Matrix

| Scenario | Category | Key Capstone Features |
|----------|----------|---------------------|
| Bulk XOR key extraction | CTF | `detail=True`, `operands` parsing |
| Known-plaintext crypto attack | Both | Address base parameter handling |
| Instruction sequence matching | Both | `md.detail=True`, `group(CS_GRP_JUMP)` |
| Stack string reconstruction | CTF/Malware | Backward slicing, `operands` |
| Cross-reference resolution | Both | Manual CALL target calculation |
| Self-decrypting brute-force | CTF | Capstone as oracle |
| Anti-debug detection | Both | Pattern scan via mnemonic |
| Direct syscall detection | Bug hunting | `regs_access()`, detail mode |
| Patch diffing/vuln discovery | Bug hunting | Fingerprint generation |
| Obfuscated arithmetic simplify | CTF | Operand tree extraction |

### Workflow Recommendation

> "Capstone is never the full solution — it's the foundation layer. Build your solving logic on top: pattern matching, constant extraction, backward slicing, xref resolution, symbolic simplification."

---

## 繁體中文 (zh-TW)

本技能包含 15 項核心技術，適用於 Capstone 在 CTF 逆向工程與漏洞挖掘中的應用。

### 前置條件

- Python 3
- `pip install capstone unicorn pefile`

### 核心技術

1. **批量 XOR 常數提取** - 從海量二進位檔提取 XOR 金鑰
2. **已知明文攻擊** - 反推 VM 位元組加密金鑰
3. **遞迴下降反組譯** - 處理交錯代碼與資料
4. **指令序列比對** - 透過 mnemonic 模式偵測加密簽名
5. **堆疊字串重建** - 從堆疊框架重建混淆字串
6. **交叉參照解析** - 為漏洞發現建立呼叫圖
7. **自解密層暴力破解法** - 以 Capstone 作為驗證器
8. **反除錯偵測** - 識別 ptrace/RDTSC/INT3 掃描模式
9. **直接系統呼叫偵測** - 找到 HellsGate/HalosGate 類型系統呼叫
10. **SEH 式去混淆** - 解析例外處理器以找到真實代碼
11. **基於 opcode 抽象化的 YARA 規則生成** - 以指令序列創建簽名
12. **修補檔比對漏洞發現** - 指紋函數以進行靜態分析
13. **混合模式處理** - 結合靜態分析與動態追蹤
14. **VM 號數提取** - 反解自訂字元碼解譯器
15. **Unicorn + Capstone 仿真** - 為硬化二進位做可重複分析

### 使用矩陣摘要

| 應用場景 | 類別 | 關鍵 Capstone 功能 |
|----------|--------|------------------|
| 批量 XOR 金鑰提取 | CTF | `detail=True`, 運算元解析 |
| 已知明文攻擊 | 雙向 | 地址基底處理 |
| 指令序列比對 | 雙向 | `md.detail=True`, `group(CS_GRP_JUMP)` |
| 堆疊字串重建 | CTF/惡意程式 | 反向切片, `operands` |
| 交叉參照解析 | 雙向 | 手動 CALL 目標計算 |
| 自解密暴力破解 | CTF | Capstone 作為 oracle |
| 反除錯偵測 | 雙向 | 透過 mnemonic 模式掃描 |
| 直接系統呼叫偵測 | 漏洞挖掘 | `regs_access()`, detail 模式 |
| 修補檔比對/漏洞發現 | 漏洞挖掘 | 指紋生成 |
| 混淆算術化簡 | CTF | 運算元樹提取 |

### 工作流程建議

> "Capstone 從來不是完整的解決方案 — 它是基礎層。在上層構建你的解題邏輯：模式匹配、常數提取、反向切片、xref 解析、符號化簡。"