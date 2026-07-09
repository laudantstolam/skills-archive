# Capstone RE Cheat Sheet

## Quick Reference

### Basic Setup
```python
from capstone import *

# Initialize disassembler
md = Cs(CS_ARCH, CS_MODE)
md.detail = True  # Essential for operand access
md.skipdata = True  # Skip invalid bytes (obfuscated binaries)
```

### Common Architectures
| Architecture | Mode Constant | Description |
|--------------|---------------|-------------|
| x86 (32-bit) | CS_ARCH_X86, CS_MODE_32 | Legacy Windows/Linux binaries |
| x86 (64-bit) | CS_ARCH_X86, CS_MODE_64 | Modern Windows/Linux/macOS binaries |
| ARM | CS_ARCH_ARM, CS_MODE_ARM | Mobile apps, IoT devices |
| ARM64 | CS_ARCH_ARM64, CS_MODE_ARM64 | iOS 11+, modern Android |
| MIPS | CS_ARCH_MIPS, CS_MODE_MIPS32 | Routers, embedded systems |
| PowerPC | CS_ARCH_PPC, CS_MODE_PPC32 | Legacy systems, some firmware |

## Essential Patterns

### 1. Immediate Value Extraction
```python
# Integer immediate (imm)
if insn.operands[0].type == X86_OP_IMM:
    value = insn.operands[0].value.imm

# Memory displacement
if insn.operands[0].type == X86_OP_MEM:
    disp = insn.operands[0].value.mem.disp
```

### 2. String/Character Extraction
```python
# Extract immediate as character
char_val = chr(insn.operands[1].imm & 0xFF)  # Mask for 8-bit values

# Check printable ASCII
if 0x20 <= cv <= 0x7E:
    printable_char = chr(cv)
```

### 3. Control Flow Analysis
```python
# Detect jumps/calls
if insn.group(CS_GRP_JUMP):
    # Handle all jumps
    pass

if insn.id == X86_INS_CALL:
    # Direct call target
    if insn.operands[0].type == X86_OP_IMM:
        target = insn.operands[0].value.imm

# Conditional branches
if insn.mnemonic in ("je", "jne", "jz", "jnz", "ja", "jb"):
    # Parse condition
    pass
```

### 4. Function Boundary Detection
```python
# Simple heuristic: ret after call suggests function end
if insn.id == X86_INS_RET and prev_id == X86_INS_CALL:
    function_end = insn.address
```

### 5. Instruction Groups
```python
# Useful for pattern detection — groups are DISTINCT, not nested
CS_GRP_JUMP       # Jumps only (JMP, Jcc). NOT calls or rets.
CS_GRP_CALL       # Call instructions
CS_GRP_RET        # Return instructions
CS_GRP_INT        # Interrupt instructions (INTn, SYSCALL)
CS_GRP_IRET       # Interrupt return
CS_GRP_PRIVILEGE  # Privileged instructions
CS_GRP_BRANCH_RELATIVE # Relative jumps

# Check if instruction belongs to group
if insn.group(CS_GRP_CALL):
    # This is a call instruction
```

## Common Operations

### Loading Binary Data
```python
# PE files
import pefile
pe = pefile.PE("binary.exe")
data = pe.get_data()

# Raw binary
with open("shellcode.bin", "rb") as f:
    data = f.read()

# ELF files (via pyelftools or manual parsing)
```

### Converting Between RVA and File Offset
```python
# PE files only
rva = pe.get_rva_from_offset(file_offset)
file_offset = pe.get_offset_from_rva(rva)
```

### Disassembling Code Sections
```python
# PE section disassembly
for section in pe.sections:
    if section.Characteristics & 0x20000000:  # Executable section
        data = section.get_data()
        base_addr = pe.OPTIONAL_HEADER.ImageBase + section.VirtualAddress
        for insn in md.disasm(data, base_addr):
            # Process instruction
```

### Tracking Instruction Effects
```python
# Get registers read/written by instruction
regs_read, regs_written = insn.regs_access()

# Check if instruction modifies specific registers (arch-prefixed constant!)
if insn.modifies_register(X86_REG_EAX):
    # EAX is modified
```

## Anti-Patterns to Avoid

### ❌ String Matching on op_str
```python
# BAD: Fragile to operand syntax changes
if "eax, 0x41" in insn.op_str:
    # Extract immediate
```

```python
# GOOD: Structural matching (stable across operand formats)
if insn.operands[1].type == X86_OP_IMM and insn.operands[1].imm == 0x41:
```

### ❌ Ignoring Detail Mode
```python
# BAD: Cannot access operands as integers
insn.op_str  # "0x41" (string)
```

```python
# GOOD: Access raw integer value
insn.operands[1].imm  # 65 (integer)
```

### ❌ Hardcoding Architecture
```python
# BAD: Assume 64-bit always
md = Cs(CS_ARCH_X86, CS_MODE_64)
```

```python
# GOOD: Detect architecture from file header
if pe.FILE_HEADER.Machine == 0x8664:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
else:
    md = Cs(CS_ARCH_X86, CS_MODE_32)
```

## Debugging Tips

### 1. Verify Disassembly Quality
```python
# Check for too many "db" or undefined instructions
undefined_count = 0
total_count = 0
for insn in md.disasm(code, base):
    total_count += 1
    if insn.mnemonic == "db" or insn.id == 0:  # Invalid instruction
        undefined_count += 1

if undefined_count / total_count > 0.3:
    print("Warning: High invalid instruction rate")
```

### 2. Cross-Validate with Known Patterns
```python
# Check for expected prologue/epilogue patterns
prologue_pattern = ["push rbp", "mov rbp, rsp"]
epilogue_pattern = ["pop rbp", "ret"]

# Simple pattern matching (basic example)
instructions = [insn.mnemonic for insn in md.disasm(code, base)]
```

### 3. Test with Small Samples First
```python
# Test your logic on first 100 bytes before full scan
test_code = code[:100]
for insn in md.disasm(test_code, base):
    # Your analysis logic here
    pass
```

## Real-World CTF Applications

### Example 1: Stack String Extraction (Malware Analysis)
```python
def extract_stack_string(instructions, call_addr):
    """Reconstruct string built via MOV immediate to stack"""
    string_bytes = {}
    for offset in range(1, 50):  # Look back 50 instructions
        if call_addr - offset < 0:
            break
        insn = instructions[call_addr - offset]
        if insn.mnemonic == "mov" and len(insn.operands) == 2:
            op0, op1 = insn.operands
            if op0.type == CS_OP_MEM and op1.type == CS_OP_IMM:
                base = op0.value.mem.base
                disp = op0.value.mem.disp
                val = op1.value.imm
                if 0x20 <= val <= 0x7e:  # Printable ASCII
                    string_bytes.setdefault(base, {})[disp] = chr(val)
    
    # Reconstruct string in order
    for base, offsets in string_bytes.items():
        sorted_disp = sorted(offsets.items())
        return "".join(byte for _, byte in sorted_disp)
    return ""
```

### Example 2: Jump Table Extraction (Switch Statement Analysis)
```python
# CAUTION: how a switch table encodes its targets varies by compiler.
# Confirm the encoding against ONE entry in your disassembler before trusting
# a bulk extract. Two common x64/MSVC forms:
#   (a) entries are absolute RVAs      -> target_va = ImageBase + entry
#   (b) entries are offsets from ImageBase (same math, entry IS the rva)
# Do NOT add table_rva or entry_size*i unless you have verified the dispatch
# code actually computes the target that way — a wrong formula silently yields
# valid-looking but garbage addresses.
def extract_jump_table(pe, table_rva, entry_count):
    """Read a 4-byte-per-entry jump table where entries are RVAs."""
    off = pe.get_offset_from_rva(table_rva)
    jump_table = []
    for i in range(entry_count):
        rva = struct.unpack_from("<I", pe.__data__, off + i * 4)[0]
        jump_table.append(pe.OPTIONAL_HEADER.ImageBase + rva)  # target VA
    return jump_table
```

## Further Resources

- **Capstone Documentation:** https://www.capstone-engine.org/lang_python.html
- **Capstone GitHub:** https://github.com/capstone-engine/capstone
- **CTF Writeups:** Search for "Capstone" in CTF-Time.org writeups
- **Related Tools:** Keystone (assembler), Unicorn (emulator), Rizin/Cutter (GUI disassembler)

---
**Remember:** Capstone gives you structured instruction data. Your creativity in applying that data is what solves CTF challenges!