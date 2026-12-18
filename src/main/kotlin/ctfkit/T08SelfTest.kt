package ctfkit

import ctfkit.runner.LabManager
import ctfkit.runner.RunnerClient
import ctfkit.runner.RunnerServer
import ctfkit.runner.RunsStore
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.system.exitProcess

/** T08 自测（headless）：runs 落盘/列表/清理、不落盘开关、pythonPath 运行时指定、本地靶场一键起停。 */
fun main() {
    var pass = 0
    var fail = 0
    fun check(name: String, cond: Boolean, detail: String = "") {
        if (cond) {
            pass++; println("PASS  $name")
        } else {
            fail++; println("FAIL  $name  $detail")
        }
    }

    val scripts = File("scripts")
    val runs = File("build/t08-test-runs")
    runs.deleteRecursively()
    val server = RunnerServer(scripts, runs, null)
    server.start()
    try {
        // 1) 普通模式：落盘 meta.json + stdout.txt + stderr.txt
        val r1 = RunnerClient.run(server.port, server.token, "flag_hunt", listOf("--help"), 30)
        check("run-ok", r1.error == null && r1.exitCode == 0, "${r1.error}/${r1.exitCode}")
        check("run-dir-nonempty", r1.runDir.isNotEmpty() && File(r1.runDir).isDirectory, r1.runDir)
        val df = File(r1.runDir)
        check("run-meta-exists", File(df, "meta.json").isFile)
        check(
            "run-stdout-file",
            File(df, "stdout.txt").isFile && File(df, "stdout.txt").readText(Charsets.UTF_8).contains("usage", true)
        )
        check("run-stderr-file", File(df, "stderr.txt").isFile)

        val recs = RunsStore.list(runs)
        check("runs-list-1", recs.size == 1 && recs[0].toolId == "flag_hunt" && recs[0].exitCode == 0, recs.toString())
        check("runs-list-stdout", recs[0].stdout().contains("usage", true), recs[0].stdout().take(60))
        check("runs-list-args", recs[0].args == listOf("--help"), recs[0].args.toString())

        Thread.sleep(30)
        val r1b = RunnerClient.run(server.port, server.token, "flag_hunt", listOf("--help"), 30)
        check("run-second-ok", r1b.error == null && r1b.exitCode == 0)
        val recs2 = RunsStore.list(runs)
        check("runs-list-2-sorted-desc", recs2.size == 2 && recs2[0].startedAt >= recs2[1].startedAt, recs2.map { it.runId }.toString())

        // 2) 清理
        val cleared = RunsStore.clear(runs)
        check("runs-clear-count-2", cleared == 2, "$cleared")
        check("runs-clear-empty", RunsStore.list(runs).isEmpty())

        // 3) 不落盘开关
        server.noPersist = true
        val r2 = RunnerClient.run(server.port, server.token, "flag_hunt", listOf("--help"), 30)
        check("nopersist-run-ok", r2.error == null && r2.exitCode == 0 && r2.stdout.contains("usage", true), "${r2.error} ${r2.exitCode}")
        check("nopersist-rundir-empty", r2.runDir.isEmpty(), r2.runDir)
        check("nopersist-no-runs-written", RunsStore.list(runs).isEmpty() && (runs.listFiles()?.size ?: 0) == 0, "files=" + (runs.listFiles()?.size ?: 0))
        server.noPersist = false

        // 4) pythonPath 运行时指定：不存在的路径会回退自动探测，仍能跑
        server.pythonPath = "C:/definitely/not/python.exe"
        val r3 = RunnerClient.run(server.port, server.token, "flag_hunt", listOf("--help"), 30)
        check("pythonpath-bogus-falls-back", r3.error == null && r3.exitCode == 0, "${r3.error} ${r3.exitCode}")
        server.pythonPath = null
    } finally {
        server.stop()
    }

    // 5) 本地靶场一键起停
    val freePort = ServerSocket(0).use { it.localPort }
    val lab = LabManager(scripts, File("build/t08-test-lab"), { null })
    val s1 = lab.start(freePort)
    check("lab-start", s1.running && s1.port == freePort, "${s1}")
    check("lab-port-open", canConnect(freePort))
    check("lab-state-running", lab.state().running && lab.state().port == freePort)
    val s2 = lab.stop()
    check("lab-stop", !s2.running && !lab.state().running, "${s2}")
    Thread.sleep(400)
    check("lab-port-closed-after-stop", !canConnect(freePort))

    println("\n$pass passed, $fail failed / ${pass + fail} total")
    if (fail > 0) exitProcess(1)
}

private fun canConnect(port: Int): Boolean {
    return try {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", port), 800)
            true
        }
    } catch (_: Exception) {
        false
    }
}