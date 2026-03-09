def disassemble(filepath, isa):
    print("File selected:", filepath)
    with open(filepath, "rb") as f:
        data = f.read()
    match isa:
        case "x86_64":
          x86_64(data)

REG64 = [
    "rax","rcx","rdx","rbx",
    "rsp","rbp","rsi","rdi",
    "r8","r9","r10","r11",
    "r12","r13","r14","r15"
]

Prefixes = {
    0xF0: "LOCK", 0xF2: "REP", 0xF3: "REPNE",
    0x2E: "CS", 0x36: "SS", 0x3E: "DS", 0x26: "ES", 0x64: "FS", 0x65: "GS",
    0x66: "16 bit Operand Size Override",
    0x67: "32 bit Address Size Override"
}

Opcodes = {
    1: {
        0x90: ("nop", ""),
        0xC3: ("ret", ""),
        0xCB: ("retf", ""),
        0xCC: ("int3", ""),
        0xCE: ("into", ""),
        0xF4: ("hlt", ""),
        0xFC: ("cld", ""),
        0xFD: ("std", ""),
        0xFA: ("cli", ""),
        0xFB: ("sti", ""),
        0x9B: ("wait", ""),
        0x60: ("pusha", ""),
    },
    2: {

    },
    3: {

    }
}

def x86_64(data):
    if isinstance(data, str):
        data = bytes(data, "ascii")
    print("ISA: x86_64")
    if not(data[0] == 0x4d and data[1] == 0x5a):
        print(f"The .exe Signature was not found. Instead of MZ the Signature in the first two bytes were: ", data[0:2])
    el_fanew = int.from_bytes(data[0x3c:0x40], 'little')
    print("PE Header Start / el_fanew:", hex(el_fanew))
    if data[el_fanew:el_fanew+4] != b'PE\x00\x00':
        print(f"Wrong PE Signature. Instead of PE\\x00\\x00 the Signature was: ", data[el_fanew:el_fanew+4])
    coff_offset = el_fanew + 4
    machine = data[coff_offset:coff_offset+2]
    numberofsections = int.from_bytes(data[coff_offset+2:coff_offset+4], 'little')
    timedatestamp = int.from_bytes(data[coff_offset+4:coff_offset+8], 'little')
    sizeofoptionalheader = int.from_bytes(data[coff_offset+16:coff_offset+18], 'little')
    characteristics = int.from_bytes(data[coff_offset+18:coff_offset+20], 'little')
    print("COFF-Header Offset:", coff_offset, "hex:", hex(coff_offset))
    print("machine in COFF-Header:", hex(machine[0]), hex(machine[1]))
    print("NumberOfSections in COFF-Header:", numberofsections, "hex:", hex(numberofsections))
    print("TimeDateStamp in COFF-Header:", timedatestamp, "hex:", hex(timedatestamp))
    print("SizeOfOptionalHeader in COFF-Header (Bytes):", sizeofoptionalheader, "hex:", hex(sizeofoptionalheader))
    print("Characteristics in COFF-Header:", characteristics, "hex:", hex(characteristics))
    optional_offset = coff_offset + 20
    print("Optional Header Offset:", optional_offset, "hex:", hex(optional_offset))
    magic = int.from_bytes(data[optional_offset+0:optional_offset+2], 'little')
    sizeofcode = int.from_bytes(data[optional_offset+4:optional_offset+8], 'little')
    addressofentrypoint = int.from_bytes(data[optional_offset+16:optional_offset+20], 'little')
    baseofcode = int.from_bytes(data[optional_offset+20:optional_offset+24], 'little')
    imagebase = int.from_bytes(data[optional_offset+24:optional_offset+32], 'little')
    print("Magic:", magic, "hex:", hex(magic))
    print("SizeOfCode:", sizeofcode, "hex:", hex(sizeofcode))
    print("AddressOfEntryPoint:", addressofentrypoint, "hex:", hex(addressofentrypoint))
    print("BaseOfCode:", baseofcode, "hex:", hex(baseofcode))
    print("ImageBase:", imagebase, "hex:", hex(imagebase))
    print()
    section_table_offset = el_fanew + 4 + 20 + sizeofoptionalheader
    section_table_size = 40 * numberofsections
    sections = []
    for section in range(numberofsections):
        section_offset = section_table_offset + (section * 40)
        section_name = data[section_offset:section_offset+8]
        section_virtualsize = int.from_bytes(data[section_offset+8:section_offset+12], 'little')
        section_virtualaddress = int.from_bytes(data[section_offset + 12:section_offset + 16], 'little')
        section_sizeofrawdata = int.from_bytes(data[section_offset + 16:section_offset + 20], 'little')
        section_pointertorawdata = int.from_bytes(data[section_offset + 20:section_offset + 24], 'little')
        s = Section(section, section_name, section_virtualsize, section_virtualaddress, section_sizeofrawdata, section_pointertorawdata)
        print(s)
        sections.append(s)
    start = file_offset(addressofentrypoint, sections)
    print("Startpoint for disassembler:", hex(start))
    print()
    decode_instruction(data, start)

class ByteReader:
    def __init__(self, data, startpos = 0):
        self.data = data
        self.pos = startpos
    def get_bytes(self, n):
        data = self.data[self.pos : self.pos + n]
        self.pos += n
        return data
    def peek_bytes(self, n):
        return self.data[self.pos:self.pos + n]
    def uint8(self) -> int:
        try:
            value = self.data[self.pos]
        except IndexError:
                raise IndexError(f"Index Error occured. Index: {self.pos} Max Index: {len(self.data)-1}")
        self.pos += 1
        return value
    def uint16(self) -> int:
        value = int.from_bytes(self.data[self.pos:self.pos + 2], "little")
        self.pos += 2
        return value
    def uint32(self) -> int:
        value = int.from_bytes(self.data[self.pos:self.pos + 4], "little")
        self.pos += 4
        return value
    def uint64(self) -> int:
        value = int.from_bytes(self.data[self.pos:self.pos + 8], "little")
        self.pos += 8
        return value
    def int8(self) -> int:
        value = int.from_bytes(self.data[self.pos:self.pos+1], "little", signed=True)
        self.pos += 1
        return value
    def int16(self) -> int:
        value = int.from_bytes(self.data[self.pos:self.pos + 2], "little", signed=True)
        self.pos += 2
        return value
    def int32(self) -> int:
        value = int.from_bytes(self.data[self.pos:self.pos + 4], "little", signed=True)
        self.pos += 4
        return value
    def int64(self) -> int:
        value = int.from_bytes(self.data[self.pos:self.pos + 8], "little", signed=True)
        self.pos += 8
        return value
    def read_sib(self):
        byte = self.data[self.pos]
        scale = get_bits(byte, 6, 2)
        index = get_bits(byte, 3, 3)
        base = get_bits(byte, 0, 3)
        self.pos += 1
        return scale, index, base
    def read_modrm(self, rex_r = False, rex_b = False):
        byte = self.data[self.pos]
        mod = get_bits(byte, 6, 2)
        reg = get_bits(byte, 3, 3)
        rm = get_bits(byte, 0, 3)
        if rex_r: reg += 8
        if rex_b: rm += 8
        if mod != 0b11 and rm == 0b100:
            sib_byte = True
        else:
            sib_byte = False
        self.pos += 1
        return mod, reg, rm, sib_byte
    def read_rex(self):
        byte = self.data[self.pos]
        w = get_bit(byte, 3)
        r = get_bit(byte, 2)
        x = get_bit(byte, 1)
        b = get_bit(byte, 0)
        return w, r, x, b
    def read_opcode(self):
        opcode = [self.uint8()]
        if opcode[0] == 0x0F:
            opcode.append(self.uint8())
            if opcode[1] == 0x38 or opcode[1] == 0x3A:
                opcode.append(self.uint8())
        return bytes(opcode)
    def read_prefixes(self):
        for x in (0, 1, 2, 3, 4):
            if not(self.uint8() in Prefixes.keys()):
                break
        self.pos -= x + 1
        tmp = self.get_bytes(x)
        return tmp

class Instruction:
    def __init__(self, data, string, length, address):
        self.string = string
        self.data = data
        self.length = length
        self.address = address
    def __str__(self):
        return (
            f"String: {self.string}\n"
            f"Raw Bytes: {bytes(self.data).hex(sep="_")}\n"
            f"Length: {self.length}\n"
            f"Address: {self.address}\n"
        )

class Section:
    def __init__(self, number, name, virtualsize, virtualaddress, sizeofrawdata, pointertorawdata):
        self.number = number
        self.name = name
        self.virtualsize = virtualsize
        self.virtualaddress = virtualaddress
        self.sizeofrawdata = sizeofrawdata
        self.pointertorawdata = pointertorawdata
    def __str__(self):
        print("Section Number:", self.number, "hex:", hex(self.number))
        print("Section Name:", self.name)
        print("Section VirtualSize:", self.virtualsize, "hex:", hex(self.virtualsize))
        print("Section VirtualAddress:", self.virtualaddress, "hex:", hex(self.virtualaddress))
        print("Section SizeOfRawData:", self.sizeofrawdata, "hex:", hex(self.sizeofrawdata))
        print("Section PointerToRawData:", self.pointertorawdata, "hex:", hex(self.pointertorawdata))
        return ""

def get_bits(value, start, length):
    mask = (1 << length) - 1
    return (value >> start) & mask

def get_bit(value, bit_number) -> bool:
    return bool((value >> bit_number) & 1)

def check_rex(byte):
    if get_bits(byte, 4, 4) == 0b0100:
        return True
    return False

def check_prefix(byte):
    if byte in Prefixes.keys():
        return True
    return False

def opcode_length(data):
    if data[0] != 0x0F:
        return 1
    if data[1] == 0x38 or data[1] == 0x3A:
        return 3
    else:
        return 2

def decode_instruction(data, startpos):
    reader = ByteReader(data, startpos)
    while True:
        p = reader.pos
        i = 0
        instr = Instruction(None, None, None, reader.pos)
        instr.data = list(reader.read_prefixes())
        if check_rex(reader.uint8()):
            instr.data += [reader.uint8()]
        else:
            reader.pos -= 1
        tmp = reader.read_opcode()
        instr.data += tmp
        instr.length = len(instr.data)
        if instr.length > 0:
            print(instr)
        if p == reader.pos:
            print(p)
            print(reader.pos)
            break


def file_offset(rva, sections):
    section = find_section_rva(rva ,sections)
    if section is None:
        return None
    return section.pointertorawdata + (rva - section.virtualaddress)

def rva_pos(pos, sections):
    section = find_section_file(pos, sections)
    if section is None:
        return None
    return section.virtualaddress + (pos - section.pointertorawdata)

def find_section_rva(rva, sections) -> Section | None:
    for section in sections:
        if section.virtualaddress <= rva < (max(section.virtualsize, section.sizeofrawdata) + section.virtualaddress):
            return section
    return None

def find_section_file(offset, sections) -> Section | None:
    for section in sections:
        if section.pointertorawdata <= offset < (section.sizeofrawdata + section.pointertorawdata):
            return section
    return None


if __name__ == "__main__":
    disassemble("D:\\Programming\\ASM\\hello.exe", "x86_64")
    #x86_64(b'\x4d\x5a')
    #x86_64("MZ")
    #print(get_bits(0b00001111, 0, 3)) # expected: 7
    #print(check_rex(0x40)) # expected: True
    #print(check_rex(0x4F)) # expected: True
    #print(bytes([] + [0x01,0x00] + [0x10, 0x11] + [0x12]))
    #print(ByteReader(b'\x01\x02\x03\x04').get_bytes(1))
    #print(ByteReader(b'\xF0\xF0\xF0\xF0\xF1',0).read_prefixes())