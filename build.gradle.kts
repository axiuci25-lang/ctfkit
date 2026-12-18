plugins {
    kotlin("jvm") version "2.4.21"
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.21"
    id("org.jetbrains.compose") version "1.12.2"
}

// 仓库统一在 settings.gradle.kts 的 dependencyResolutionManagement 里声明（Aliyun 镜像优先）；
// 这里不要再写 repositories {}，否则会覆盖 settings 里的镜像设置。

dependencies {
    implementation(compose.desktop.currentOs)
    implementation("top.yukonga.miuix.kmp:miuix-ui-desktop:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-preference-desktop:0.9.4")
}

kotlin {
    // 必须是 21：Miuix 0.9.4 的 class 文件版本为 65（Java 21），JDK 17 跑起来会 UnsupportedClassVersionError
    jvmToolchain(21)
}

compose.desktop {
    application {
        mainClass = "ctfkit.MainKt"
    }
}

// T06：runner sidecar 无头自测（gradle selfTest）；T06 调试用 gradle runnerCli
tasks.register<JavaExec>("selfTest") {
    group = "verification"
    description = "runner sidecar 自测（不起 GUI）"
    mainClass.set("ctfkit.runner.RunnerSelfTestKt")
    classpath = sourceSets["main"].runtimeClasspath
    workingDir = projectDir
}

tasks.register<JavaExec>("runnerCli") {
    group = "application"
    description = "单独启动本地 runner（打印 RUNNER_PORT / RUNNER_TOKEN）"
    mainClass.set("ctfkit.runner.RunnerCliKt")
    classpath = sourceSets["main"].runtimeClasspath
    workingDir = projectDir
}

// T07：manifest 加载 + 表单→CLI + RunnerClient 端到端（无头）
tasks.register<JavaExec>("t07Test") {
    group = "verification"
    description = "T07 接线自测（manifest 加载 / CLI 翻译 / RunnerClient ↔ RunnerServer）"
    mainClass.set("ctfkit.T07SelfTestKt")
    classpath = sourceSets["main"].runtimeClasspath
    workingDir = projectDir
}

// T08：runs 落盘/列表/清理 + 不落盘开关 + pythonPath + 本地靶场起停（无头）
tasks.register<JavaExec>("t08Test") {
    group = "verification"
    description = "T08 自测（历史记录 / 清理 / 不落盘 / pythonPath / 靶场起停）"
    mainClass.set("ctfkit.T08SelfTestKt")
    classpath = sourceSets["main"].runtimeClasspath
    workingDir = projectDir
}