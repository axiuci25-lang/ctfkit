package ctfkit

import ctfkit.runner.RunnerClient
import ctfkit.runner.RunnerServer
import java.io.File
import kotlin.system.exitProcess

/** T07 接线自测（headless）：manifest 加载 + 表单→CLI 翻译 + RunnerClient 走一遍 /api/health 与 /api/run。 */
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
    val manifestFile = File(scripts, "manifest.json")
    if (!manifestFile.isFile) {
        println("FAIL  找不到 scripts/manifest.json（请在 ctfkit 目录下运行）")
        exitProcess(1)
    }

    val m = try {
        ManifestLoader.load(manifestFile)
    } catch (e: Exception) {
        check("manifest-load", false, "${e.javaClass.simpleName}: ${e.message}")
        exitProcess(1)
    }
    check("manifest-load", true)
    check("manifest-app", m.appName == "CTFkit" && m.author == "axiuci" && m.appVersion == "1.12.0", "${m.appName}/${m.author}/${m.appVersion}")
    check("manifest-count-331", m.tools.size == 331, "${m.tools.size}")
    // 第 45 轮（v1.11.0）：新手学院唯一数据源 scripts/academy/academy.json 可加载（6 方向 / 新篇 10 关）
    val ac = AcademyLoader.load(resolveAcademyFile(scripts))
    check(
        "academy-source-6dirs-10arena",
        ac != null && ac.directions.size == 6 && ac.direction("reverse")?.steps?.size == 6 && ac.direction("misc")?.steps?.size == 6 &&
            ac.direction("crypto")?.status == "planned" && ac.direction("pwn")?.steps?.isEmpty() == true &&
            ac.arenaOf("reverse").size == 5 && ac.arenaOf("misc").size == 5,
        "dirs=${ac?.directions?.size} arena=${ac?.arena?.size}",
    )
    // 第 46 轮（v1.12.0）：学院六步打卡持久化（academy_progress.json 读写/坏文件容错）
    val pf = File.createTempFile("ctfkit-academy-progress-", ".json")
    runCatching {
        val sample = setOf("reverse:1", "reverse:2", "misc:5")
        AcademyProgress.save(pf, sample)
        val loaded = AcademyProgress.load(pf)
        val badFile = File.createTempFile("ctfkit-academy-progress-bad-", ".json")
        badFile.writeText("{not-json")
        val badLoaded = AcademyProgress.load(badFile)
        badFile.delete()
        val missingLoaded = AcademyProgress.load(File(pf.parentFile, "no-such-academy-progress.json"))
        check("academy-progress-roundtrip", loaded == sample && badLoaded.isEmpty() && missingLoaded.isEmpty(), "$loaded / $badLoaded / $missingLoaded")
    }.also { pf.delete() }
    // 方向落地会让 ready/planned 变动（T10 后 82/15），这里只钉住不变量，不写死数字：
    check(
        "manifest-ready-planned-partition",
        m.readyCount + m.plannedCount == m.tools.size && m.tools.all { it.status == "ready" || it.status == "planned" },
        "ready=${m.readyCount} planned=${m.plannedCount}"
    )
    check("manifest-ready-at-least-82", m.readyCount >= 82, "${m.readyCount}")
    check("manifest-web-48-reverse-49", m.toolsOf("web").size == 48 && m.toolsOf("reverse").size == 49, "${m.toolsOf("web").size}/${m.toolsOf("reverse").size}")
    check(
        "manifest-crypto-ready-20",
        m.toolsOf("crypto").size == 20 && m.toolsOf("crypto").all { it.status == "ready" },
        m.toolsOf("crypto").map { "${it.id}:${it.status}" }.toString()
    )
    check(
        "manifest-new-directions-counts",
        m.toolsOf("misc").size == 20 && m.toolsOf("ai_security").size == 20 && m.toolsOf("pwn").size == 20 && m.toolsOf("automation").size == 50 &&
            listOf("traffic", "forensics", "kernel").all { m.toolsOf(it).size == 20 } && m.toolsOf("blockchain").size == 16 && m.toolsOf("cloud").size == 12,
        (listOf("misc", "pwn", "ai_security", "automation", "traffic", "forensics", "kernel", "blockchain", "mobile", "cloud")).joinToString { "${it}=${m.toolsOf(it).size}" }
    )
    check("manifest-directions-13", m.directions.size == 13, "${m.directions.size}")
    // 第 21/22 轮：blockchain 首批 8 → 扩到 16 并重排 4 子类×4，子类成块
    val bcSubs = listOf("100_bc_encode", "101_bc_key", "102_bc_tx", "103_bc_state")
    val bcTs = m.toolsOf("blockchain")
    check("manifest-blockchain-subgroups-4x4",
        bcTs.size == 16 && bcTs.all { it.id.startsWith("bc_") } && bcSubs.all { g -> bcTs.count { it.group == g } == 4 } &&
            bcTs.chunked(4).map { ch -> ch.map { it.group }.toSet().single() }.toList() == bcSubs,
        bcTs.joinToString { "${it.id}:${it.group}" })
    // 第 22/23 轮：mobile 首批 8（2 子类）→ 扩到 16 重排 4 子类×4；第 23 轮新方向 cloud 首批 8（2 子类×4），id 前缀 mob_ / cloud_，子类成块
    val mobSubs = listOf("110_mobile_apk", "111_mobile_dex", "112_mobile_native", "113_mobile_forensics")
    val mobTs = m.toolsOf("mobile")
    check("manifest-mobile-subgroups-4x4",
        mobTs.size == 16 && mobTs.all { it.id.startsWith("mob_") } && mobSubs.all { g -> mobTs.count { it.group == g } == 4 } &&
            mobTs.chunked(4).map { ch -> ch.map { it.group }.toSet().single() }.toList() == mobSubs,
        mobTs.joinToString { "${it.id}:${it.group}" })
    val cloudSubs = listOf("120_cloud_recon", "121_cloud_workload", "122_cloud_govern")
    val cloudTs = m.toolsOf("cloud")
    check("manifest-cloud-subgroups-3x4",
        cloudTs.size == 12 && cloudTs.all { it.id.startsWith("cloud_") } && cloudSubs.all { g -> cloudTs.count { it.group == g } == 4 } &&
            cloudTs.chunked(4).map { ch -> ch.map { it.group }.toSet().single() }.toList() == cloudSubs,
        cloudTs.joinToString { "${it.id}:${it.group}" })
    // 第 17 轮切 4 子类×4；第 20 轮扩到 20 → 每子类 5 个；同方向子类连续（客户端左列小标题只出现一次）；方向块不重复
    val expectedSubs = mapOf(
        "traffic" to listOf("30_traffic_pcap", "30_traffic_http", "30_traffic_proto", "30_traffic_detect"),
        "forensics" to listOf("31_forensics_files", "31_forensics_system", "31_forensics_docs", "31_forensics_logs"),
        "kernel" to listOf("32_kernel_basic", "32_kernel_plan", "32_kernel_sym", "32_kernel_rop"),
    )
    val subsOk = expectedSubs.all { (c, groups) ->
        val ts = m.toolsOf(c)
        ts.map { it.group }.toSet() == groups.toSet() && groups.all { g -> ts.count { it.group == g } == 5 } &&
            ts.chunked(5).map { chunk -> chunk.map { it.group }.toSet().single() }.toList() == groups
    }
    check("manifest-newdir-subgroups-4x5", subsOk,
        expectedSubs.keys.joinToString { c -> "$c=" + m.toolsOf(c).chunked(5).joinToString("/") { ch -> ch.first().group } })
    val catsSeq = m.tools.map { it.category }
    val catBlocks = catsSeq.fold(mutableListOf<String>()) { acc, c -> if (acc.isEmpty() || acc.last() != c) acc.add(c); acc }
    check("manifest-category-contiguous", catBlocks.size == catBlocks.toSet().size && catBlocks.toSet() == m.directions.map { it.id }.toSet(),
        catBlocks.joinToString())
    // 第 18 轮：web / reverse 老方向也切 4 区块子类（web 4×12；reverse 13/12/12/12），并按区块顺序成块连续
    val oldSubs = mapOf(
        "web" to linkedMapOf("40_web_sqli" to 12, "41_web_inject" to 12, "42_web_recon" to 12, "43_web_tools" to 12),
        "reverse" to linkedMapOf("50_rev_ident" to 13, "51_rev_static" to 12, "52_rev_unpack" to 12, "53_rev_tools" to 12),
    )
    val oldOk = oldSubs.all { (c, spec) ->
        val ts = m.toolsOf(c)
        val blocks = ts.fold(mutableListOf<String>()) { acc, t -> if (acc.isEmpty() || acc.last() != t.group) acc.add(t.group); acc }
        ts.map { it.group }.toSet() == spec.keys && spec.all { (g, n) -> ts.count { it.group == g } == n } && blocks == spec.keys.toList()
    }
    check("manifest-olddir-subgroups-web-reverse", oldOk,
        oldSubs.keys.joinToString { c -> "$c=" + m.toolsOf(c).groupBy { it.group }.mapValues { it.value.size }.entries.joinToString { "${it.key}:${it.value}" } })
    // 第 20 轮：crypto / misc / pwn / ai_security 各 16 个并各切 4 子类×4，子类按固定顺序成块
    val old4Subs = linkedMapOf(
        "crypto" to listOf("60_crypto_encode", "61_crypto_asym", "62_crypto_sym", "63_crypto_hash"),
        "misc" to listOf("70_misc_file", "71_misc_stego", "72_misc_media", "73_misc_text"),
        "pwn" to listOf("80_pwn_triage", "81_pwn_stack", "82_pwn_advanced", "83_pwn_fmt_shellcode"),
        "ai_security" to listOf("90_ai_prompt", "91_ai_leak", "92_ai_rag_agent", "93_ai_supply"),
    )
    val old4Ok = old4Subs.all { (c, groups) ->
        val ts = m.toolsOf(c)
        val blocks = ts.fold(mutableListOf<String>()) { acc, t -> if (acc.isEmpty() || acc.last() != t.group) acc.add(t.group); acc }
        ts.size == 20 && groups.all { g -> ts.count { it.group == g } == 5 } && blocks == groups
    }
    check("manifest-four-olddir-subgroups-4x4", old4Ok,
        old4Subs.keys.joinToString { c -> "$c=" + m.toolsOf(c).groupBy { it.group }.mapValues { it.value.size }.entries.joinToString { "${it.key}:${it.value}" } })
    // 第 19 轮：select 参数不变量 —— 下拉菜单要能列出选项：options 非空、value 不重复、label 非空（否则会渲染出空项/重复项）
    val selectArgs = m.tools.flatMap { t -> t.args.filter { it.type == "select" }.map { a -> t.id to a } }
    val badSelects = selectArgs.filter { (_, a) ->
        a.options.isEmpty() || a.options.any { it.label.isBlank() } || a.options.map { it.value }.toSet().size != a.options.size
    }
    check("manifest-select-options-nonempty-unique", selectArgs.isNotEmpty() && badSelects.isEmpty(),
        "selectArgs=${selectArgs.size} bad=" + badSelects.joinToString { "${it.first}:${it.second.key}" })
    // 第 9/10/11 轮：automation 20 个；子类自动分类（manifest.group 细分 5 类；第 11 轮 triage 并入 pipeline）
    check(
        "manifest-automation-subgroups",
        m.toolsOf("automation").map { it.group }.toSet() == setOf(
            "14_automation_pipeline", "14_automation_files", "14_automation_lab", "14_automation_rpa",
            "14_automation_report", "14_automation_watch", "14_automation_study", "14_automation_ops",
        ),
        m.toolsOf("automation").map { "${it.id}:${it.group}" }.toString()
    )
    // 第 25 轮：定时巡检子类 7 个
    check(
        "manifest-automation-watch-14",
        m.toolsOf("automation").filter { it.group == "14_automation_watch" }.map { it.id } ==
            listOf("auto_watch_url", "auto_watch_config", "auto_watch_due", "auto_watch_run", "auto_watch_loop", "auto_watch_report", "auto_lab_patrol", "auto_watch_alert", "auto_watch_diff", "auto_watch_notify", "auto_watch_compare", "auto_watch_snapshot", "auto_watch_trend", "auto_watch_task"),
        m.toolsOf("automation").filter { it.group == "14_automation_watch" }.joinToString { it.id }
    )
    // T11/T12/T13/T24 落地 + 第 10 轮：misc / pwn / ai_security 各 10 个、automation 20 个，全部 ready
    check(
        "manifest-misc-pwn-ai-auto-all-ready",
        listOf("misc", "pwn", "ai_security").all { c -> m.toolsOf(c).size == 20 && m.toolsOf(c).all { it.status == "ready" } } &&
            m.toolsOf("automation").size == 50 && m.toolsOf("automation").all { it.status == "ready" } &&
            listOf("traffic", "forensics", "kernel").all { c -> m.toolsOf(c).size == 20 && m.toolsOf(c).all { it.status == "ready" } },
        (listOf("misc", "pwn", "ai_security", "automation", "traffic", "forensics", "kernel")).joinToString { c -> "$c=${m.toolsOf(c).count { it.status == "ready" }}/${m.toolsOf(c).size}" }
    )
    check(
        "manifest-id-unique",
        m.tools.map { it.id }.toSet().size == m.tools.size
    )
    check(
        "manifest-all-args-have-type",
        m.tools.all { t -> t.args.all { it.type in setOf("text", "textarea", "select", "check", "number", "file", "filelist") } }
    )
    check(
        "manifest-select-has-options",
        m.tools.flatMap { it.args }.filter { it.type == "select" }.all { it.options.isNotEmpty() }
    )

    val fh = m.tools.firstOrNull { it.id == "flag_hunt" }
    check("tool-flag_hunt-exists", fh != null)
    if (fh != null) {
        val values = mapOf("url" to "http://127.0.0.1:8899/vuln/get?id=1", "max-cols" to "10", "timeout" to "10")
        val selects = mapOf("quote" to 0, "comment" to 4) // quote="'"，comment=""（空）
        val args = buildCliArgs(fh, values, emptyMap(), selects)
        check(
            "cli-args-order-and-values",
            args == listOf("--url", "http://127.0.0.1:8899/vuln/get?id=1", "--quote", "'", "--comment", "", "--max-cols", "10", "--timeout", "10"),
            args.toString()
        )
        val preview = buildCommandPreview(fh.entry, args)
        check("preview-starts-python", preview.startsWith("python scripts/web/11_ctf/flag_hunt.py "), preview)

        val ms = m.tools.first { it.id == "magic_sniff" }
        check("cli-check-flag", buildCliArgs(ms, emptyMap(), mapOf("explain" to true), emptyMap()) == listOf("--explain"))
        check("cli-check-off", buildCliArgs(ms, emptyMap(), mapOf("explain" to false), emptyMap()).isEmpty())
        // 第 8 轮补的位置参数：reverse 脚本的文件路径要排在 argv 最前（如 magic_sniff.py 样本.bin --explain）
        val posArgs = buildCliArgs(ms, mapOf("file" to "sample.bin"), mapOf("explain" to true), emptyMap())
        check("cli-positional-first", posArgs == listOf("sample.bin", "--explain"), posArgs.toString())
        check("cli-positional-is-file-type", ms.args.firstOrNull { it.positional }?.type == "file" && ms.args.firstOrNull { it.positional }?.flag == "")
        val ss = m.tools.first { it.id == "strings_scan" }
        check("cli-short-flag", buildCliArgs(ss, mapOf("-n" to "8"), emptyMap(), emptyMap()) == listOf("-n", "8"))
        check("cli-default-select-skipped", buildCliArgs(fh, values, emptyMap(), mapOf("quote" to -1)).none { it == "--quote" })
    }
    check("licenses-nonempty", m.licenses().isNotEmpty() && m.licenses().all { it.second.isNotBlank() && it.third.isNotBlank() })

    // --- RunnerClient ↔ RunnerServer 端到端 ---
    val server = RunnerServer(scripts, File("build/t07-test-runs"), null)
    server.start()
    try {
        val h = RunnerClient.health(server.port, server.token)
        check("client-health", h.ok && h.tools == 331, "ok=${h.ok} tools=${h.tools} err=${h.error}")
        val bad = RunnerClient.health(server.port, "wrong-token")
        check("client-health-bad-token", !bad.ok && bad.error != null, "${bad.error}")

        val r = RunnerClient.run(server.port, server.token, "flag_hunt", listOf("--help"), 30)
        check("client-run-ok", r.error == null && r.exitCode == 0 && !r.timedOut, "err=${r.error} exit=${r.exitCode}")
        check("client-run-stdout-usage", r.stdout.contains("usage", ignoreCase = true), r.stdout.take(100))
        check("client-run-dir-created", r.runDir.isNotEmpty() && File(r.runDir).isDirectory, r.runDir)

        // 计划项 → 400：动态取第一个 planned 的 id（方向逐个落地后不用改这里）
        val plannedId = m.tools.firstOrNull { it.status == "planned" }?.id
        if (plannedId != null) {
            val r2 = RunnerClient.run(server.port, server.token, plannedId, emptyList(), 15)
            check("client-run-planned-error", r2.error != null && r2.error!!.contains("not ready"), "id=$plannedId ${r2.error}")
        } else {
            check("client-run-planned-error", true, "no planned tools left")
        }

        // T10：crypto 工具已 ready，通过 RunnerClient 真跑一个（--help → usage）
        val r3 = RunnerClient.run(server.port, server.token, "crypto_hash_id", listOf("--help"), 30)
        check("client-run-crypto-ready", r3.error == null && r3.exitCode == 0 && r3.stdout.contains("usage", ignoreCase = true), "err=${r3.error} exit=${r3.exitCode}")

        // T13：ai_security 工具已 ready，通过 RunnerClient 真跑一个（list → 含 LLM01）
        val r4 = RunnerClient.run(server.port, server.token, "ai_llm_top10_checklist", listOf("--action", "list"), 30)
        check("client-run-ai-ready", r4.error == null && r4.exitCode == 0 && r4.stdout.contains("LLM01"), "err=${r4.error} exit=${r4.exitCode} out=${r4.stdout.take(60)}")
    } finally {
        server.stop()
    }

    println("\n$pass passed, $fail failed / ${pass + fail} total")
    if (fail > 0) exitProcess(1)
}