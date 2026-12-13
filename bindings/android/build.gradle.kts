import com.android.build.api.variant.HostTestBuilder
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinJvmCompile

plugins {
    id("com.android.library") version "9.3.2"
    id("com.android.application") version "9.3.2" apply false
}

android {
    namespace = "com.betterhv.peer.android"
    compileSdk = 37
    defaultConfig {
        minSdk = 29
        consumerProguardFiles("consumer-rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    testImplementation("junit:junit:4.13.2")
}

abstract class BuildRustJni : Exec() {
    @get:OutputDirectory
    abstract val libraries: DirectoryProperty
}

val androidAbis = providers.gradleProperty("peer.android.abis").orElse("arm64-v8a,x86_64")
val rustJni = tasks.register<BuildRustJni>("buildRustJni") {
    workingDir(rootDir.resolve("../.."))
    val abis = androidAbis.get().split(",").map(String::trim).distinct()
    require(abis.all { it == "arm64-v8a" || it == "x86_64" }) {
        "peer.android.abis must contain arm64-v8a, x86_64, or both"
    }
    libraries.set(layout.buildDirectory.dir("rustJniLibs/${abis.joinToString("-")}"))
    // Cargo tracks incremental changes across the entire Rust workspace.
    outputs.upToDateWhen { false }
    val targets = abis.flatMap { listOf("-t", it) }
    commandLine(listOf("cargo", "ndk", "--platform", "29") + targets +
        listOf("-o", libraries.get().asFile.absolutePath,
            "build", "--offline", "--locked", "--release", "-p", "peer-platform-android"))
}

androidComponents.beforeVariants(androidComponents.selector().withBuildType("release")) { variant ->
    variant.hostTests[HostTestBuilder.UNIT_TEST_TYPE]?.enable = true
}

androidComponents.onVariants { variant ->
    if (!providers.gradleProperty("peer.android.skipNative").isPresent) {
        variant.sources.jniLibs?.addGeneratedSourceDirectory(rustJni, BuildRustJni::libraries)
    }
}

// Compile and load the real JVM bridge with a desktop test adapter and shared library.
val hostRustOutput = layout.buildDirectory.dir("hostJniRust")
val hostJni = tasks.register<Exec>("buildHostJni") {
    workingDir(rootDir.resolve("../.."))
    commandLine("cargo", "build", "--offline", "--locked", "-p", "peer-platform-android",
        "--target-dir", hostRustOutput.get().asFile.absolutePath)
}
val bridgeClasses = providers.provider {
    tasks.named<KotlinJvmCompile>("compileDebugKotlin").get().destinationDirectory.get()
}
val hostSmokeKotlin = providers.provider {
    tasks.named<KotlinJvmCompile>("compileDebugUnitTestKotlin").get().destinationDirectory.get()
}
val hostSmokeClasspath = files(bridgeClasses, hostSmokeKotlin, providers.provider {
    configurations.getByName("debugCompileClasspath")
})
val compileHostJniSmoke = tasks.register<JavaCompile>("compileHostJniSmoke") {
    dependsOn("compileDebugKotlin", "compileDebugUnitTestKotlin")
    source(fileTree("tests/host-jni") { include("*.java") })
    classpath = hostSmokeClasspath
    destinationDirectory.set(layout.buildDirectory.dir("classes/hostJniSmoke"))
    options.release.set(17)
}
tasks.register<JavaExec>("hostJniSmoke") {
    group = "verification"
    description = "Runs a desktop JVM smoke test against the real Rust JNI library."
    dependsOn(hostJni)
    classpath = files(compileHostJniSmoke.flatMap { it.destinationDirectory }, hostSmokeClasspath)
    mainClass.set("com.betterhv.peer.android.HostJniSmoke")
    jvmArgs("-Xcheck:jni", "-Djava.library.path=${hostRustOutput.get().asFile.resolve("debug")}")
}
