// SPDX-License-Identifier: BlueOak-1.0.0
// Disassemble a raw pi32v2 blob from 0 and dump every instruction as
// address|bytes|text, for byte-exact comparison against llvm-objdump.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;

public class DumpAsm extends GhidraScript {
    public void run() throws Exception {
        MemoryBlock blk = currentProgram.getMemory().getBlocks()[0];
        Address a = blk.getStart();
        // Walk forward, disassembling at each undefined address so the whole
        // blob is covered even where the analyzer declined to guess.
        while (a.compareTo(blk.getEnd()) <= 0) {
            Instruction ins = getInstructionAt(a);
            if (ins == null) {
                disassemble(a);
                ins = getInstructionAt(a);
            }
            if (ins == null) { a = a.add(2); continue; }
            StringBuilder b = new StringBuilder();
            for (byte x : ins.getBytes()) b.append(String.format("%02x ", x));
            println(String.format("GHIDRA|%s|%s|%s",
                ins.getAddress().toString(), b.toString().trim(), ins.toString()));
            a = a.add(ins.getLength());
        }
    }
}
