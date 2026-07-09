---
name: capstone-re-zh-taiwan
description: 提供 Capstone 反組譯框架在 CTF 逆向工程與二進位分析中的技術。適用於程式化反組譯、模式分析、常數提取、執行流程追蹤、偵測反分析手法、暴力破解自解密層、重建堆疊字串、實作自訂 VM handler、比對修補檔尋找漏洞、以及批次自動化逆向處理大量二進位檔。支援 x86/x64、ARM、ARM64、MIPS 等多種架構。不適用於手動用 Ghidra/IDA 就已足夠的情境 — 本技能專注於自動化與大規模分析。
license: MIT
compatibility: 需具備檔案系統存取能力之 agent（Claude Code 或類似），安裝 Python 3 及 pip 以供 Capstone 使用。Unicorn engine 為選擇性安裝，用於模擬執行相關技術。
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
---

# Capstone 逆向工程 — CTF 與漏洞挖掘

使用 Capstone 反組譯框架進行可程式化的大規模靜態分析。

## 前置安裝

```bash
pip install capstone unicorn pefile
```

## 快速參考 — 15 項核心技術

每項技術包含適用場景、程式碼範例、以及真實 CTF／漏洞挖掘案例。

---

### 1. 批次 XOR 常數提取

**場景：** 700+ 個二進位檔，每個都包含 2 條指令的 XOR 檢查。提取金鑰，數秒內還原旗標。

```python
from capstone import *

md = Cs(CS_ARCH_X86, CS_MODE_64)

with open("binary", "rb") as f:
    f.seek(0x1019)
    xor_bytes = f.read(7)
    f.seek(0x101c)
    cmp_bytes = f.read(3)

xor_val = cmp_val = None
for insn in md.disasm(xor_bytes, 0):
    if insn.mnemonic == "xor":
        xor_val = int(insn.op_str.split(",")[-1].strip(), 16)
for insn in md.disasm(cmp_bytes, 0):
    if insn.mnemonic == "cmp":
        cmp_val = int(insn.op_str.split(",")[-1].strip(), 16)

flag_char = xor_val ^ cmp_val
```

**真實案例：** AddaCTF 2022 ElvishLang — 728 個二進位檔在數秒內全部解完。

---

### 2. 已知明文 XOR 金鑰還原

**場景：** VM bytecode 中的 XOR 加密旗標。已知旗標前綴（如 `BITSCTF{`）。還原金鑰，推測剩餘位元組。

```python
encrypted = [0x1A, 0x2B, ...]
known_prefix = b"BITSCTF{"
partial_key = [encrypted[i] ^ known_prefix[i] for i in range(8)]

# 透過上下文／leetspeak 模式推測剩餘位元組
```

**真實案例：** BITSCTF Diablo — Capstone 反組譯 VM 記憶體 dump，找到 `sscanf("%02x")` 授權解碼邏輯與 `PRINT_FLAG_CHAR` opcode handler。

---

### 3. 遞迴下降反組譯

**場景：** 資料位元組與程式碼交錯。線性掃描會失敗 — 實作遞迴下降。

```python
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
md.skipdata = True

def recursive_disasm(code, base_addr):
    seen = set()
    worklist = [(base_addr, code)]
    results = {}
    while worklist:
        addr, chunk = worklist.pop(0)
        for insn in md.disasm(chunk, addr):
            if insn.address in seen:
                break
            seen.add(insn.address)
            results[insn.address] = insn
            if insn.id == X86_INS_CALL and insn.operands[0].type == CS_OP_IMM:
                target = insn.operands[0].value.imm
                offset = target - base_addr
                if 0 <= offset < len(code) and target not in seen:
                    worklist.append((target, code[offset:]))
            elif insn.id == X86_INS_JMP and insn.operands[0].type == CS_OP_IMM:
                target = insn.operands[0].value.imm
                offset = target - base_addr
                if 0 <= offset < len(code) and target not in seen:
                    worklist.append((target, code[offset:]))
    return results
```

**適用於：** 含有垃圾位元組的混淆二進位檔、資料與程式碼交錯的情況。

---

### 4. 指令助憶碼序列比對

**場景：** 200 個 PE 檔，使用不同加密類型（RC4、XOR、TEA）。透過指令特徵簽章自動偵測類型。

```python
RC4_SIGNATURE = ['call', 'lea', 'mov', 'call', 'test', 'je', 'lea']
XOR_SIGNATURE  = ['lea', 'mov', 'xor', 'inc', 'cmp']
TEA_SIGNATURE  = ['mov', 'mov', 'mov', 'lea', 'shr']

def match_signature(instructions, offset, sig):
    if offset + len(sig) > len(instructions):
        return False
    for i, expected in enumerate(sig):
        if instructions[offset + i].mnemonic != expected:
            return False
    return True
```

**真實案例：** CSCV 2025 Final — 在 200 個 checker 中比對 3 種簽章，提取金鑰＋密文，全部解密。

---

### 5. 堆疊字串重建

**場景：** 二進位檔透過 MOV 立即值逐位元組在堆疊上建構字串（字串混淆）。

```python
def extract_stack_string(instructions, call_addr, max_lookback=50):
    string_bytes = {}
    for offset in range(1, max_lookback):
        if call_addr - offset < 0:
            break
        insn = instructions[call_addr - offset]
        if insn.mnemonic == "mov" and len(insn.operands) == 2:
            op0, op1 = insn.operands
            if op0.type == CS_OP_MEM and op1.type == CS_OP_IMM:
                base = op0.value.mem.base
                disp = op0.value.mem.disp
                val = op1.value.imm
                if 0x20 <= val <= 0x7e:
                    string_bytes.setdefault(base, {})[disp] = chr(val)
    for base, offsets in string_bytes.items():
        sorted_disp = sorted(offsets.items())
        return "".join(byte for _, byte in sorted_disp)
    return None
```

**真實案例：** Conti 勒索軟體 C2 域名／登錄檔金鑰重建。

---

### 6. 交叉參照解析

**場景：** 找出 PE 區段中所有被呼叫的函式。Capstone 無內建 xref — 自行計算。

```python
import pefile, struct

def find_function_xrefs(pe_path):
    pe = pefile.PE(pe_path)
    md = Cs(CS_ARCH_X86, CS_MODE_64) if pe.FILE_HEADER.Machine == 0x8664 else Cs(CS_ARCH_X86, CS_MODE_32)
    xrefs = {}
    for section in pe.sections:
        if section.Characteristics & 0x20000000:
            data = section.get_data()
            base_addr = pe.OPTIONAL_HEADER.ImageBase + section.VirtualAddress
            for insn in md.disasm(data, base_addr):
                if insn.mnemonic == "call" and insn.bytes[0] == 0xe8:
                    rel = struct.unpack("<i", insn.bytes[1:5])[0]
                    target = insn.address + insn.size + rel
                    xrefs.setdefault(target, []).append(insn.address)
    return xrefs
```

**適用於：** 呼叫圖重建、尋找驗證旗標的函式、漏洞比對。

---

### 7. 自解密層暴力破解

**場景：** 256 層二進位檔，每層用 2-byte 金鑰 XOR 解密下一層。以 Capstone 作為 oracle。

```python
def verify_key(layer_bytes, key_candidate, arch, mode):
    md = Cs(arch, mode)
    decrypted = bytes(b ^ key_candidate[i % 2] for i, b in enumerate(layer_bytes))
    call_count = 0
    for insn in md.disasm(decrypted, 0):
        if insn.mnemonic == "call":
            call_count += 1
            if call_count > 2:
                return False
    return call_count == 2
```

**真實案例：** DiceCTF 2026 — 256 層自解密二進位檔（搭配 fork 每秒 3500 個候選金鑰）。

---

### 8. 反除錯／反分析偵測

**場景：** 二進位檔使用 ptrace、RDTSC、INT3 掃描、/proc/self/status 等手法。掃描特徵模式。

```python
def scan_anti_debug(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    findings = []
    for insn in md.disasm(code, 0):
        if insn.mnemonic == "syscall":
            findings.append(("syscall (ptrace?)", insn.address))
        if insn.mnemonic == "rdtsc":
            findings.append(("RDTSC timing check", insn.address))
    return findings
```

**真實案例：** TAMUctf 2026 "kitchen sink" — 定位 12 層反分析手法，用於繞過修補。

---

### 9. 直接系統呼叫偵測（EDR 繞過）

**場景：** 惡意程式使用 `mov r10, rcx → mov eax, SS# → syscall → ret` 繞過 EDR hook。

```python
def find_direct_syscalls(code, base_addr):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    for insn in md.disasm(code, base_addr):
        try:
            _, regs_written = insn.regs_access()
        except CsError:
            continue
        # 偵測 mov eax, N; syscall; ret 模式
```

**真實案例：** Volatility 3 `direct_system_calls` 插件 — 偵測 HellsGate／HalosGate EDR 繞過。

---

### 10. SEH 式去混淆

**場景：** 混淆程式碼使用結構化例外處理（SEH）跳轉流程。解析 unwind info，尋找真實程式碼。

```python
# 解析 .pdata UNWIND_INFO → 提取 exception handler RVA
# 在 handler 位址反組譯
md = Cs(CS_ARCH_X86, CS_MODE_64)
handler_code = binary[handler_offset:handler_offset + size]
for insn in md.disasm(handler_code, handler_base):
    if insn.mnemonic == "jmp":
        target = insn.operands[0].value.imm
        if target != expected_trampoline:
            print(f"真實程式碼位於 0x{target:x}")
```

**真實案例：** flareon 2024 task9 — SEH 式去混淆。

---

### 11. 基於 opcode 抽象化的 YARA 規則生成

**場景：** 同一惡意程式家族的變種使用不同常數。生成比對指令模式（而非數值）的簽章。

```python
def code_to_opcode_sequence(code, arch, mode):
    md = Cs(arch, mode)
    return "|".join(insn.mnemonic for insn in md.disasm(code, 0))

# 跨樣本 LCS → 含萬用字元的 YARA hex pattern
# "mov e??, [eax+?]; xor [eax+?], ??; inc eax; cmp [eax+?], ??"
```

**真實案例：** Elastic Security Linux 惡意程式偵測 — opcode 多樣性評分 + VTGrep。

---

### 12. 修補檔比對尋找漏洞

**場景：** 修補前 vs 修補後二進位檔。找出被修改的函式 ＝ 漏洞修復位置。

```python
def extract_function_fingerprints(code, arch, mode):
    md = Cs(arch, mode)
    fingerprints = {}
    current_addr = 0
    for insn in md.disasm(code, 0):
        if insn.group(CS_GRP_CALL):
            fingerprints[current_addr] = fingerprints.get(current_addr, "") + "call|"
        elif insn.group(CS_GRP_RET):
            current_addr = insn.address + insn.size
        else:
            fingerprints[current_addr] = fingerprints.get(current_addr, "") + insn.mnemonic + "|"
    return fingerprints
```

**工具：** BinDiff、Diaphora、DeepBinDiff — 底層均使用 Capstone 等級的分析。漏洞挖掘者透過 patch diffing 尋找 0-day。

---

### 13. 混淆算術化簡

**場景：** `xor a, b` 被混淆為 `(a ^ ~0) & b | a & (b ^ ~0)`。反組譯 → 提取運算樹 → 化簡。

```python
# 原始混淆 C 碼：((a ^ ~0) & mask | a & ~mask)  ==  a ^ mask
# 化簡後：(DAT_00108364 ^ DAT_001080d8) != 0xcafebabe
# Capstone 提取兩側運算元進行化簡
```

**真實案例：** TAMUctf 2026 — bitwise select 恆等式化簡。

---

### 14. 自訂 VM Handler 提取

**場景：** 二進位檔包含自訂 bytecode VM。提取 dispatch table 與所有 opcode handler。

```python
def find_vm_handlers(code, base_addr):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    for insn in md.disasm(code, base_addr):
        if insn.mnemonic == "jmp" and insn.operands[0].type == CS_OP_MEM:
            mem = insn.operands[0].value.mem
            if mem.index != 0:  # indexed jump → dispatch table
                for i in range(256):
                    ptr = read_qword(dispatch_base + i * 8)
                    handlers[i] = ptr
    return handlers
```

**真實案例：** BITSCTF Diablo — dispatch table 分析揭露隱藏的 `getenv("OPCODE_NAME")` 除錯介面。

---

### 15. Unicorn + Capstone 模擬執行追蹤

**場景：** 混淆檢查邏輯難以手動逆向，模擬執行比逆向更容易。Capstone 追蹤指令，Unicorn 執行。

```python
from unicorn import *
from unicorn.x86_const import *

def emulate_and_trace(code, base_addr):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    def hook_code(uc, address, size, user_data):
        for insn in md.disasm(uc.mem_read(address, size), address):
            print(f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
            if insn.mnemonic == "syscall":
                rax = uc.reg_read(UC_X86_REG_RAX)
                print(f"  → syscall #{rax}")
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(base_addr, 2 * 1024 * 1024)
    mu.mem_write(base_addr, code)
    mu.hook_add(UC_HOOK_CODE, hook_code)
    mu.emu_start(base_addr, base_addr + len(code))
```

**適用於：** 堆疊字串解密、自修改程式碼脫殼、重新實作旗標檢查器、在特定檢查點對輸入進行 fuzzing。

---

## 使用場景矩陣

| 場景 | 類別 | 關鍵 Capstone 功能 | 使用頻率 |
|---|---|---|---|
| 批次 XOR 金鑰提取 | CTF | `disasm()`、運算元解析 | ⭐⭐⭐⭐⭐ |
| 已知明文攻擊 | CTF | 位址基底、位元組存取 | ⭐⭐⭐⭐⭐ |
| 指令序列比對 | 兩者 | `detail`、mnemonic 迭代 | ⭐⭐⭐⭐ |
| 堆疊字串重建 | 惡意程式/CTF | 反向切片、`operands` | ⭐⭐⭐⭐ |
| 交叉參照解析 | 兩者 | 手動 CALL 目標計算 | ⭐⭐⭐⭐ |
| 自解密暴力破解 | CTF | Capstone 作為 oracle | ⭐⭐⭐ |
| 反除惡偵測 | 兩者 | 透過 mnemonic 模式掃描 | ⭐⭐⭐⭐ |
| 直接系統呼叫偵測 | 漏洞挖掘 | `regs_access()`、detail 模式 | ⭐⭐⭐ |
| SEH 去混淆 | CTF | 例外處理器發現 | ⭐⭐⭐ |
| YARA 規則生成 | 漏洞挖掘 | Opcode 抽象化 | ⭐⭐⭐ |
| 修補檔比對/漏洞發現 | 漏洞挖掘(0-day) | 指紋生成 | ⭐⭐⭐⭐⭐ |
| 混淆算術化簡 | CTF | 運算元樹提取 | ⭐⭐ |
| VM handler 提取 | CTF | Dispatch table 分析 | ⭐⭐⭐ |
| Unicorn 模擬 + 追蹤 | 兩者 | 指令層級 hook | ⭐⭐⭐⭐ |

---

## 核心原則

> **Capstone 從來不是完整的解決方案 — 它是基礎層**，將原始位元組轉換為結構化、可查詢的指令物件。在上層建構你的解題邏輯：模式比對、常數提取、反向切片、交叉參照解析、符號化簡。
