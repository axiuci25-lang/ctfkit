// DumpDecomp.java — CTFkit 2.1.0-beta3 Ghidra headless 后处理脚本（兼容 Ghidra 10/11 Java 8+）
// 由 rev_ghidra_headless.py 通过 analyzeHeadless -postScript DumpDecomp.java 调用。
// 输出到环境变量 CTFKIT_GHIDRA_OUT 指定目录：
//   decompiled.c   — 前 500 个函数的反编译 C 伪代码（失败函数保留占位注释）
//   functions.txt  — 入口地址<TAB>函数名 清单
//   summary.json   — {"program": "...", "functions": N, "decompiled": M}
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

import java.io.File;
import java.io.PrintWriter;

public class DumpDecomp extends GhidraScript {
    @Override
    public void run() throws Exception {
        String outDir = System.getenv("CTFKIT_GHIDRA_OUT");
        if (outDir == null || outDir.trim().isEmpty()) {
            outDir = System.getProperty("java.io.tmpdir");
        }
        File dir = new File(outDir);
        dir.mkdirs();

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);

        PrintWriter pw = new PrintWriter(new File(dir, "decompiled.c"), "UTF-8");
        PrintWriter fw = new PrintWriter(new File(dir, "functions.txt"), "UTF-8");
        int maxFuncs = 500;
        String maxEnv = System.getenv("CTFKIT_GHIDRA_MAX_FUNCS");
        if (maxEnv != null && !maxEnv.trim().isEmpty()) {
            try {
                maxFuncs = Math.max(1, Integer.parseInt(maxEnv.trim()));
            } catch (NumberFormatException ignored) {
                maxFuncs = 500;
            }
        }

        int count = 0;
        int ok = 0;
        FunctionIterator funcs = currentProgram.getFunctionManager().getFunctions(true);
        while (funcs.hasNext() && count < maxFuncs) {
            Function f = funcs.next();
            fw.println(f.getEntryPoint() + "\t" + f.getName());
            pw.println("/* " + f.getEntryPoint() + " " + f.getName() + " */");
            count++;
            DecompileResults res = ifc.decompileFunction(f, 30, monitor);
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                pw.println(res.getDecompiledFunction().getC());
                ok++;
            } else {
                pw.println("/* decompile failed */");
            }
            pw.println();
        }
        pw.close();
        fw.close();
        ifc.dispose();

        String safeName = currentProgram.getName().replace("\\", "\\\\").replace("\"", "\\\"");
        PrintWriter sw = new PrintWriter(new File(dir, "summary.json"), "UTF-8");
        sw.println("{\"program\":\"" + safeName + "\",\"functions\":" + count + ",\"decompiled\":" + ok + "}");
        sw.close();
        println("CTFkit DumpDecomp done: functions=" + count + " decompiled=" + ok);
    }
}
