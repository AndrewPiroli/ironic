#!/usr/bin/env python3
"""Assembler for the subset of the DSP instruction set used by dsp_rom.ds.

usage: assemble.py dsp_rom.ds dsp_rom.bin
"""

import re
import sys
from struct import pack

ROM_WORDS = 0x1000

REGS = {name: num for num, name in enumerate(
    "AR0 AR1 AR2 AR3 IX0 IX1 IX2 IX3 WR0 WR1 WR2 WR3 ST0 ST1 ST2 ST3 "
    "AC0.H AC1.H CR SR PROD.L PROD.M1 PROD.H PROD.M2 AX0.L AX1.L AX0.H AX1.H "
    "AC0.L AC1.L AC0.M AC1.M".split())}

IFX = {"DSCR": 0xffc9, "DSBL": 0xffcb, "DSPA": 0xffcd, "DSMAH": 0xffce, "DSMAL": 0xffcf,
       "DMBH": 0xfffc, "DMBL": 0xfffd, "CMBH": 0xfffe, "CMBL": 0xffff}

# condition codes, for jumps
CONDITIONS = {"jnz": 0x4, "jz": 0x5, "jlnz": 0xc, "jlz": 0xd, "jmp": 0xf}

NO_OPERANDS = {"ret": 0x02df, "set16": 0x8e00, "cmp": 0x8200}


class Assembler:
    def __init__(self, symbols):
        self.symbols = symbols
        self.final = False

    def value(self, text):
        total = 0
        for term in text.split("+"):
            term = term.strip().lstrip("#@")
            if term[:1].isdigit():
                total += int(term, 0)
            elif term in IFX:
                total += IFX[term]
            elif term in self.symbols:
                total += self.symbols[term]
            elif self.final:
                raise ValueError(f"undefined symbol {term}")
        return total

    @staticmethod
    def reg(text):
        return REGS[text.lstrip("@").lstrip("$")]

    def encode(self, mnemonic, ops):
        """Encode an instruction's main opcode, returning its words"""
        reg = self.reg
        if mnemonic in NO_OPERANDS:
            return [NO_OPERANDS[mnemonic]]
        if mnemonic in CONDITIONS:
            return [0x0290 | CONDITIONS[mnemonic], self.value(ops[0])]
        # operand is $ACCn, bit 8 or bit 11 selects it
        acc = {"asr16": (0x9100, 11), "clr": (0x8100, 11), "lsl16": (0xf000, 8),
               "addp": (0x4e00, 8), "movp": (0x6e00, 8)}
        if mnemonic in acc:
            base, shift = acc[mnemonic]
            return [base | int(ops[0][-1]) << shift]
        match mnemonic:
            case "add":
                return [0x4c00 | int(ops[0][-1]) << 8]
            case "call":
                return [0x02bf, self.value(ops[0])]
            case "lri":
                return [0x0080 | reg(ops[0]), self.value(ops[1])]
            case "lr":
                return [0x00c0 | reg(ops[0]), self.value(ops[1])]
            case "sr":
                return [0x00e0 | reg(ops[1]), self.value(ops[0])]
            case "si":
                return [0x1600 | self.value(ops[0]) & 0xff, self.value(ops[1])]
            case "lris":
                return [0x0800 | (reg(ops[0]) - 0x18) << 8 | self.value(ops[1]) & 0xff]
            case "addis":
                return [0x0400 | (reg(ops[0]) - 0x1e) << 8 | self.value(ops[1]) & 0xff]
            case "lrs":
                return [0x2000 | (reg(ops[0]) - 0x18) << 8 | self.value(ops[1]) & 0xff]
            case "srs":
                return [0x2c00 | (reg(ops[1]) - 0x1c) << 8 | self.value(ops[0]) & 0xff]
            case "andi" | "andcf":
                base = 0x0240 if mnemonic == "andi" else 0x02c0
                return [base | (reg(ops[0]) - 0x1e) << 8, self.value(ops[1])]
            case "orr" | "xorr":
                base = 0x3800 if mnemonic == "orr" else 0x3000
                return [base | (reg(ops[0]) - 0x1e) << 8 | (reg(ops[1]) - 0x1a) << 9]
            case "mrr":
                return [0x1c00 | reg(ops[0]) << 5 | reg(ops[1])]
            case "lrrd" | "lrri":
                base = 0x1880 if mnemonic == "lrrd" else 0x1900
                return [base | reg(ops[0]) | reg(ops[1]) << 5]
            case "srr" | "srrd" | "srri":
                base = {"srr": 0x1a00, "srrd": 0x1a80, "srri": 0x1b00}[mnemonic]
                return [base | reg(ops[1]) | reg(ops[0]) << 5]
            case "iar":
                return [0x0008 | reg(ops[0])]
            case "dar":
                return [0x0004 | reg(ops[0])]
            case "addarn":
                return [0x0010 | reg(ops[0]) | (reg(ops[1]) - 4) << 2]
            case "jmpr":
                return [0x170f | reg(ops[0]) << 5]
            case "bloopi":
                return [0x1100 | self.value(ops[0]), self.value(ops[1])]
            case "mul":
                return [0x9000 | (reg(ops[0]) - 0x18 & 1) << 11]
            case "mulx":
                return [0xa000 | (ops[0].endswith("H")) << 12 | (ops[1].endswith("H")) << 11]
        raise ValueError(f"unknown instruction {mnemonic}")

    def encode_ext(self, mnemonic, ops):
        """Encode the extension part of an instruction, into the low byte"""
        match mnemonic:
            case "ir":
                return 0x08 | self.reg(ops[0])
            case "s":
                return 0x20 | (self.reg(ops[1]) - 0x1c) << 3 | self.reg(ops[0])
        raise ValueError(f"unknown extension {mnemonic}")

    def run(self, lines):
        rom = [0] * ROM_WORDS
        pc = 0
        for number, line in enumerate(lines, 1):
            line = line.split(";")[0].strip()
            if not line:
                continue
            try:
                if m := re.fullmatch(r"(\w+):\s*equ\s+(\S+)", line, re.I):
                    self.symbols[m[1]] = self.value(m[2])
                elif m := re.fullmatch(r"(\w+):", line):
                    self.symbols[m[1]] = pc
                elif m := re.fullmatch(r"ORG\s+(\S+)", line, re.I):
                    pc = self.value(m[1])
                elif m := re.fullmatch(r"WARNPC\s+(\S+)", line, re.I):
                    if pc > self.value(m[1]):
                        raise ValueError(f"code overruns {m[1]}")
                else:
                    main, _, ext = line.partition(":")
                    name, args = (main.split(None, 1) + [""])[:2]
                    name, _, ext_name = name.lower().partition("'")
                    words = self.encode(name, [a.strip() for a in args.split(",") if a.strip()])
                    if ext_name:
                        words[0] |= self.encode_ext(ext_name, [a.strip() for a in ext.split(",")])
                    rom[pc:pc + len(words)] = words
                    pc += len(words)
            except (ValueError, KeyError) as e:
                sys.exit(f"line {number}: {line}: {e}")
        return rom


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1]) as f:
        lines = f.readlines()

    symbols = {}
    Assembler(symbols).run(lines)  # first pass collects labels
    assembler = Assembler(symbols)
    assembler.final = True
    rom = assembler.run(lines)

    with open(sys.argv[2], "wb") as f:
        f.write(pack(f">{ROM_WORDS}H", *rom))


if __name__ == "__main__":
    main()
