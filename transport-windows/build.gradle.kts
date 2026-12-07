import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.security.MessageDigest
import java.util.HexFormat

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.android.lint)
}

val javaVersion = JavaVersion.toVersion(libs.versions.java.get())

java {
    sourceCompatibility = javaVersion
    targetCompatibility = javaVersion
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.fromTarget(libs.versions.java.get()))
    }
}

dependencies {
    api(project(":transport-core"))
    implementation(libs.jna)
    implementation(libs.kotlinx.coroutines.core)
    testImplementation(kotlin("test"))
    testImplementation(libs.junit)
}

val generatedNativeResources = layout.buildDirectory.dir("generated/native-resources")
val nativeBuildDir = layout.buildDirectory.dir("native-x64")
sourceSets.main { resources.srcDir(generatedNativeResources) }

val buildWindowsNative = tasks.register<Exec>("buildWindowsNative") {
    onlyIf { System.getProperty("os.name").startsWith("Windows", ignoreCase = true) }
    inputs.files(fileTree("src/main/cpp"))
    outputs.file(generatedNativeResources.map { it.file("win32-x86-64/notelink_windows.dll") })
    commandLine(
        "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
        file("src/main/cpp/build-native.ps1").absolutePath,
        "-ProjectDirectory", projectDir.absolutePath,
        "-OutputDirectory", generatedNativeResources.get().asFile.absolutePath,
        "-BuildDirectory", nativeBuildDir.get().asFile.absolutePath
    )
}

tasks.named("processResources") { dependsOn(buildWindowsNative) }

tasks.withType<Test>().configureEach {
  val tempDir = layout.buildDirectory.dir("test-tmp/$name")
  doFirst {
    val directory = tempDir.get().asFile
    check(directory.isDirectory || directory.mkdirs())
    systemProperty("java.io.tmpdir", directory.absolutePath)
    System.getenv("PT_WFD_LEGACY_FIXTURE")?.let { systemProperty("peertransport.wfd.legacy.fixture", it) }
    System.getenv("PT_WFD_ABI_FIXTURE")?.let { systemProperty("peertransport.wfd.abi.fixture", it) }
    environment("LOCALAPPDATA", directory.absolutePath)
  }
}

tasks.register<Test>("m2O1") {
  description = "Runs the Windows C ABI and legacy JNA fixture gate."
  group = "verification"
  testClassesDirs = sourceSets.test.get().output.classesDirs
  classpath = sourceSets.test.get().runtimeClasspath
  filter.includeTestsMatching("com.betterhv.transport.windows.WfdWireTest")
  systemProperty("peertransport.wfd.fixtures.required", "true")
  outputs.upToDateWhen { false }
  doFirst {
    val fixtures = listOf("PT_WFD_LEGACY_FIXTURE", "PT_WFD_ABI_FIXTURE").map { key ->
      val fixture = System.getenv(key)?.let { file(it) }
      check(fixture != null && fixture.isFile) { "M2-O1 requires a DLL at $key" }
      val sha = MessageDigest.getInstance("SHA-256").digest(fixture.readBytes())
      logger.lifecycle("$key ${fixture.canonicalPath} SHA-256 ${HexFormat.of().formatHex(sha)}")
      fixture.canonicalFile
    }
    check(fixtures.distinct().size == fixtures.size) { "M2-O1 requires distinct legacy and C ABI DLLs" }
  }
}
