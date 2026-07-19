import ctypes
def djb2(s):
    h = ctypes.c_uint32(5381)
    for c in s:
        h = ctypes.c_uint32(((h.value << 5) + h.value) + ord(c))
    return h.value

def xor_enc(s, key=0x01):
    out = []
    for c in s:
        out.append(f"0x{ord(c)^key:02x}")
    out.append(f"0x{0x00^key:02x}")
    return "{" + ",".join(out) + "}"

names = [
    'NtCreateFile','NtClose','NtReadFile','NtWriteFile',
    'NtQueryDirectoryFile','NtQueryInformationFile',
    'NtSetInformationFile','RtlInitUnicodeString','NtOpenFile',
    'NtQueryVolumeInformationFile',
]
print("// DJB2 hashes for ntdll export table walk")
for n in names:
    print(f"#define {n.upper()}_HASH 0x{djb2(n):08X}")
print()
print("// XOR-obfuscated strings (key=0x01) for getAPI fallback")
for n in names:
    print(f"#define {n.upper()}_ENC {xor_enc(n)}")
