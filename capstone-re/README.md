# Capstone Reverse Engineering Skill Guide

## Overview

This skill provides **Capstone-powered techniques for CTF reverse engineering and binary analysis**. It covers 15 comprehensive techniques from basic disassembly to advanced pattern analysis, automated solving, and real-world CTF case studies.

**Prerequisites:**
- Python 3
- `pip install capstone unicorn pefile`

## Core Techniques

### 1. Bulk XOR Constant Extraction
- **Purpose:** Extract XOR keys from massive binary collections (700+ files)
- **Key Tech:** Capstone operand parsing for immediate value extraction
- **Use Case:** CTF batch solving, flag recovery across many binaries

### 2. Known-Plaintext Attack
- **Purpose:** Recover crypto keys from VM bytecode with known plaintext
- **Key Tech:** Address base parameter handling
- **Use Case:** CTF VM analysis, license key recovery

### 3. Recursive Descent Disassembly
- **Purpose:** Handle interleaved code/data (obfuscated binaries)
- **Key Tech:** `md.detail = True`, controlled flow tracing
- **Use Case:** Exotic obfuscators, junk insertion protection

### 4. Instruction Sequence Matching
- **Purpose:** Detect crypto signatures by mnemonic patterns
- **Key Tech:** Capstone pattern matching via mnemonics
- **Use Case:** Crypto identification, analyzer fingerprinting

### 5. Stack String Reconstruction
- **Purpose:** Recover obfuscated strings from stack frames
- **Key Tech:** Backward slicing, operand tracking
- **Use Case:** Malware analysis, C2 domain extraction

### 6. Cross-Reference Resolution
- **Purpose:** Build call graphs for vulnerability discovery
- **Key Tech:** Manual CALL target calculation
- **Use Case:** Vulnerability analysis, function relationship mapping

### 7. Self-Decrypting Layer Brute-Force
- **Purpose:** Validate decryption layers using Capstone as oracle
- **Key Tech:** Capstone verification of decryption logic
- **Use Case:** CTF multi-layer solving, self-modifying code

### 8. Anti-Debug Detection
- **Purpose:** Identify ptrace/RDTSC/INT3 scanning patterns
- **Key Tech:** Pattern scan via mnemonic iteration
- **Use Case:** Analysis bypass, anti-analysis identification

### 9. Direct Syscall Detection
- **Purpose:** Find HellsGate/HalosGate style syscalls
- **Key Tech:** `regs_access()`, detail mode analysis
- **Use Case:** EDR bypass detection, syscall hunting

### 10. SEH-Based Deobfuscation
- **Purpose:** Parse Exception Handler tables for real code
- **Key Tech:** Exception handler location, flow reconstruction
- **Use Case:** Flare-On/CanCategory SEH-based obfuscation

### 11. YARA Rule Generation
- **Purpose:** Create signatures from opcode sequences
- **Key Tech:** Opcode abstraction, LCS (Longest Common Subsequence)
- **Use Case:** Malware family detection, signature creation

### 12. Patch Diffing for Vulnerability Discovery
- **Purpose:** Fingerprint functions for static analysis
- **Key Tech:** Function fingerprinting, binary diffing foundation
- **Use Case:** 0-day vulnerability discovery, patch analysis

### 13. Mixed-Mode Processing
- **Purpose:** Combine static analysis with dynamic tracing
- **Key Tech:** Multi-phase analysis approach
- **Use Case:** Complex binary analysis, hardening detection

### 14. VM Handler Extraction
- **Purpose:** Deconstruct custom bytecode interpreters
- **Key Tech:** Dispatch table analysis, opcode mapping
- **Use Case:** Custom VM challenges, game modding

### 15. Unicorn + Capstone Emulation
- **Purpose:** Script repeatable analysis for hardened binaries
- **Key Tech:** Instruction-level hooks, emulation tracing
- **Use Case:** Stack string decryption, unpacking

## Use-Case Matrix

| Scenario | Category | Key Capstone Feature |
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

## Switch/FSM Flattening — Reusable Pattern

When logic is flattened into a jump-table dispatcher with many near-identical
handlers, don't read handlers by hand. Find the one repeated micro-pattern,
script its extraction, reduce to a state graph, then search it.

Recurring Capstone moves for this shape:
- `md.detail = True` — required for integer operand access
- Build an `addr_map = {insn.address: insn}` so a jump target resolves to the
  landing instruction (Capstone gives no xrefs — you index them yourself)
- Match a chain by remembering the previous insn (e.g. `cmp` → `je` → `mov`)
  and reading immediates via `X86_OP_IMM` operands
- Stop each handler scan at the first unconditional `jmp` (end of cmp chain)
- Cache the extracted graph to JSON so solver iteration doesn't re-disassemble

## Workflow Recommendation

> "Capstone is never the full solution — it's the foundation layer. Build your solving logic on top: pattern matching, constant extraction, backward slicing, xref resolution, symbolic simplification."

## Quick Start

1. **Install dependencies:**
   ```bash
   pip install capstone unicorn pefile
   ```

2. **Choose your technique:** Refer to the Use-Case Matrix above
3. **Implement using Capstone:** Start with `md = Cs(CS_ARCH_X86, CS_MODE_64)`
4. **Use detail mode:** `md.detail = True`
5. **Extract operand information:** Access via `insn.operands`

**Remember:** Capstone is a tool — your solving logic and creative thinking are what make CTF challenges solvable!
