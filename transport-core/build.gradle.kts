import org.jetbrains.kotlin.gradle.dsl.JvmTarget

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
    compilerOptions { jvmTarget.set(JvmTarget.fromTarget(libs.versions.java.get())) }
}

lint {
    // Android consumers require API 29; TrulyRandom only applies to Android 4.3 and older.
    disable += "TrulyRandom"
}

dependencies {
    api(libs.kotlinx.coroutines.core)
    testImplementation(kotlin("test"))
    testImplementation(libs.junit)
}

tasks.withType<Test>().configureEach {
  val tempDir = layout.buildDirectory.dir("test-tmp/$name")
  doFirst {
    val directory = tempDir.get().asFile
    check(directory.isDirectory || directory.mkdirs())
    systemProperty("java.io.tmpdir", directory.absolutePath)
  }
}
