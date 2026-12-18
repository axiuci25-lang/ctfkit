package ctfkit.runner

import java.io.File

/**
 * 独立启动 runner（不走 GUI），供调试 / 冒烟测试：
 *   gradle runnerCli --args="--scripts scripts --runs runs"
 * 或在 IDE 里直接跑 main；启动后会打印 RUNNER_PORT / RUNNER_TOKEN 两行。
 */
fun main(args: Array<String>) {
    var scripts = File("scripts")
    var runs = File("runs")
    var python: String? = System.getenv("CTFKIT_PYTHON")
    var i = 0
    while (i < args.size) {
        when (args[i]) {
            "--scripts" -> {
                if (i + 1 < args.size) {
                    scripts = File(args[i + 1]); i++
                }
            }
            "--runs" -> {
                if (i + 1 < args.size) {
                    runs = File(args[i + 1]); i++
                }
            }
            "--python" -> {
                if (i + 1 < args.size) {
                    python = args[i + 1]; i++
                }
            }
        }
        i++
    }
    val s = RunnerServer(scripts, runs, python)
    s.start()
    println("RUNNER_PORT=${s.port}")
    println("RUNNER_TOKEN=${s.token}")
    System.out.flush()
    Thread.sleep(Long.MAX_VALUE)
}