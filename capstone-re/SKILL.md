---
name: capstone-re
description: Provides Capstone disassembly framework techniques for CTF reverse engineering and binary analysis. Use when you need to programmatically disassemble, analyze patterns, extract constants, trace execution, detect anti-analysis, brute-force self-decrypting layers, reconstruct stack strings, implement custom VM handlers, diff patches for vulnerability discovery, or automate batch RE across many binaries. Works with x86/x64, ARM, ARM64, MIPS, and more. Do not use when manual RE in Ghidra/IDA is sufficient — this skill is for automation and scale.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with Python 3 and pip for Capstone installation. Unicorn engine optional for emulation-based techniques.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
---

# Capstone Reverse Engineering for CTF & Bug Hunting

Scriptable static analysis at scale using the Capstone disassembly framework.

## Prerequisites

```bash
pip install capstone unicorn pefile
```

## Quick Reference — 15 Core Techniques

Each technique has a scenario, code pattern, and real CTF/bug-hunting use case.

---

### 1. Bulk XOR Constant Extraction

**Scenario:** 700+ binaries, each with a 2-instruction XOR-check. Extract key, recover flag in seconds.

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

**Real:** AddaCTF 2022 ElvishLang — 728 binaries solved in seconds.

---

### 2. Known-Plaintext XOR Key Recovery

**Scenario:** XOR-encrypted flag in VM bytecode. Know flag prefix (`BITSCTF{`). Recover key, infer remaining bytes.

```python
encrypted = [0x1A, 0x2B, ...]
known_prefix = b"BITSCTF{"
partial_key = [encrypted[i] ^ known_prefix[i] for i in range(8)]

# Infer remaining bytes via context / leetspeak patterns
```

**Real:** BITSCTF Diablo — Capstone disassembled VM memory dump to find `sscanf("%02x")` license decoding and `PRINT_FLAG_CHAR` opcode handler.

---

### 3. Recursive Descent Disassembly

**Scenario:** Data bytes interleaved with code. Linear sweep fails — implement recursive descent.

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

**Use when:** Obfuscated binaries with junk bytes, interleaved data/code.

---

### 4. Instruction Mnemonic Sequence Matching

**Scenario:** 200 PE files with different encryption types (RC4, XOR, TEA). Detect which is which by instruction signature.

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

**Real:** CSCV 2025 Final — matched 3 signatures across 200 checkers, extracted keys + ciphertexts, decrypted all flags.

---

### 5. Stack String Reconstruction

**Scenario:** Binary builds strings on stack via MOV immediate byte-by-byte (string obfuscation).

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

**Real:** Conti ransomware C2 domain / registry key reconstruction.

---

### 6. Cross-Reference Resolution

**Scenario:** Find all functions called within a PE section. Capstone lacks xrefs — compute them.

```python
import pefile, struct

def find_function_xrefs(pe_path):
    pe = pefile.PE(pe_path)
    md = Cs(CS_ARCH_X86, CS_MODE_64) if pe.FILE_HEADER.Machine == 0x8664 else Cs(CS_ARCH_X86, CS_MODE_32)
    xrefs = {}
    for section in pe.sections:
        if section.Characteristics & 0x20000000:  # executable
            data = section.get_data()
            base_addr = pe.OPTIONAL_HEADER.ImageBase + section.VirtualAddress
            for insn in md.disasm(data, base_addr):
                if insn.mnemonic == "call" and insn.bytes[0] == 0xe8:
                    rel = struct.unpack("<i", insn.bytes[1:5])[0]
                    target = insn.address + insn.size + rel
                    xrefs.setdefault(target, []).append(insn.address)
    return xrefs
```

**Use for:** Call graph reconstruction, finding which function validates the flag, vulnerability diffing.

---

### 7. Self-Decrypting Layer Brute-Force

**Scenario:** Binary with 256 layers, each XOR-decrypts the next with a 2-byte key. Capstone as oracle.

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

# Brute-force: 65536 candidates per layer
```

**Real:** DiceCTF 2026 — 256-layer self-decrypting binary (3500 candidates/sec with fork).

---

### 8. Anti-Debug / Anti-Analysis Detection

**Scenario:** Binary uses ptrace, RDTSC, INT3 scanning, /proc/self/status checks. Scan for patterns.

```python
ANTI_DEBUG_PATTERNS = {
    "PTRACE_TRACEME": [b"\xb8", None, b"\x00\x00\x00", b"\xcd\x80"],
    "RDTSC":          b"\x0f\x31",
    "RDTSCP":         b"\x0f\x01\xf9",
    "INT3_SCAN":      b"\x39\x1d",
    "TracerPid":      b"TracerPid",
}

def scan_anti_debug(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    findings = []
    for insn in md.disasm(code, 0):
        if insn.mnemonic == "syscall":
            findings.append(("syscall (ptrace?)", insn.address))
        if insn.mnemonic == "rdtsc":
            findings.append(("RDTSC timing", insn.address))
    return findings
```

**Real:** TAMUctf 2026 "kitchen sink" — 12 anti-analysis layers located for bypass patching.

---

### 9. Direct Syscall Detection (EDR Bypass)

**Scenario:** Malware uses `mov r10, rcx → mov eax, SS# → syscall → ret` to bypass hooks.

```python
def find_direct_syscalls(code, base_addr):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    for insn in md.disasm(code, base_addr):
        try:
            _, regs_written = insn.regs_access()
        except CsError:
            continue
        # Detect mov eax, N; syscall; ret pattern
```

**Real:** Volatility 3 `direct_system_calls` plugin — detects HellsGate/HalosGate EDR bypass.

---

### 10. SEH-Based Deobfuscation

**Scenario:** Obfuscated code uses Structured Exception Handling to redirect flow. Parse unwind info, find real code.

```python
# Parse .pdata UNWIND_INFO → extract exception handler RVA
# Disassemble at handler address
md = Cs(CS_ARCH_X86, CS_MODE_64)
handler_code = binary[handler_offset:handler_offset + size]
for insn in md.disasm(handler_code, handler_base):
    if insn.mnemonic == "jmp":
        target = insn.operands[0].value.imm
        if target != expected_trampoline:
            print(f"Real code at 0x{target:x}")
```

**Real:** flareon 2024 task9 — SEH-based deobfuscation.

---

### 11. YARA Rule Generation via Opcode Abstraction

**Scenario:** Malware family variants with different constants. Generate signatures matching the instruction pattern, not the values.

```python
def code_to_opcode_sequence(code, arch, mode):
    md = Cs(arch, mode)
    return "|".join(insn.mnemonic for insn in md.disasm(code, 0))

# LCS across samples → YARA hex pattern with wildcards
# "mov e??, [eax+?]; xor [eax+?], ??; inc eax; cmp [eax+?], ??"
```

**Real:** Elastic Security Linux malware detection — opcode diversity scoring + VTGrep.

---

### 12. Patch Diffing for Vulnerability Discovery

**Scenario:** Pre-patch vs post-patch binary. Find changed functions = vulnerability fix.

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

**Tools:** BinDiff, Diaphora, DeepBinDiff — all use Capstone-level analysis. Bug hunters find 0-days via patch diffing.

---

### 13. Obfuscated Arithmetic Simplification

**Scenario:** `xor a, b` obfuscated to `(a ^ ~0) & b | a & (b ^ ~0)`. Disassemble → extract tree → simplify.

```python
# Original obfuscated C: ((a ^ ~0) & mask | a & ~mask)  ==  a ^ mask
# Means: (DAT_00108364 ^ DAT_001080d8) != 0xcafebabe
# Capstone extracts both operands for simplification
```

**Real:** TAMUctf 2026 — bitwise select identity simplification.

---

### 14. Custom VM Handler Extraction

**Scenario:** Binary has custom bytecode VM. Extract dispatch table and all opcode handlers.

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

**Real:** BITSCTF Diablo — dispatch table analysis revealed hidden `getenv("OPCODE_NAME")` debug interface.

---

### 15. Unicorn + Capstone Emulation Tracing

**Scenario:** Obfuscated check easier to emulate than reverse. Capstone traces, Unicorn executes.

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

**Use for:** Stack string decryption, unpacking self-modifying code, reimplementing flag checkers, fuzzing inputs at specific checkpoints.

---

## Use-Case Matrix

| Scenario | Category | Key Capstone Feature | Frequency |
|---|---|---|---|
| Bulk XOR key extraction | CTF | `disasm()`, operand parsing | ⭐⭐⭐⭐⭐ |
| Known-plaintext attack | CTF | Address base, byte access | ⭐⭐⭐⭐⭐ |
| Instruction sequence matching | Both | `detail`, mnemonic iteration | ⭐⭐⭐⭐ |
| Stack string reconstruction | Malware/CTF | Backward slicing, `operands` | ⭐⭐⭐⭐ |
| Cross-reference resolution | Both | Manual CALL target calc | ⭐⭐⭐⭐ |
| Self-decrypting brute-force | CTF | Capstone as oracle | ⭐⭐⭐ |
| Anti-debug detection | Both | Pattern scan via mnemonic | ⭐⭐⭐⭐ |
| Direct syscall detection | Bug hunting | `regs_access()`, detail mode | ⭐⭐⭐ |
| SEH deobfuscation | CTF | Exception handler discovery | ⭐⭐⭐ |
| YARA rule generation | Bug hunting | Opcode abstraction | ⭐⭐⭐ |
| Patch diffing / vuln discovery | Bug hunting (0-day) | Fingerprint generation | ⭐⭐⭐⭐⭐ |
| Obfuscated arithmetic simplify | CTF | Operand tree extraction | ⭐⭐ |
| VM handler extraction | CTF | Dispatch table analysis | ⭐⭐⭐ |
| Unicorn emulation + tracing | Both | Instruction-level hook | ⭐⭐⭐⭐ |

---

## Key Principle

> **Capstone is never the full solution — it's the foundation layer** that converts raw bytes into structured, queryable instruction objects. Build your solving logic on top: pattern matching, constant extraction, backward slicing, xref resolution, symbolic simplification.
