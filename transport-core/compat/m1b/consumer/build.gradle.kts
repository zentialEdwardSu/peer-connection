import org.gradle.jvm.tasks.Jar
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.android.lint)
}

val coreJar = project(":transport-core").tasks.named<Jar>("jar")
val javaVersion = JavaVersion.toVersion(libs.versions.java.get())
java {
    sourceCompatibility = javaVersion
    targetCompatibility = javaVersion
}
kotlin {
    compilerOptions { jvmTarget.set(JvmTarget.fromTarget(libs.versions.java.get())) }
}

dependencies {
    testImplementation(files(coreJar.flatMap { it.archiveFile }).builtBy(coreJar))
    testImplementation(libs.kotlinx.coroutines.core)
    testImplementation(libs.junit)
}
