import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application") version "9.3.2"
}

android {
    namespace = "io.peerconnection.bluetoothsmoke"
    compileSdk = 37
    defaultConfig {
        applicationId = "io.peerconnection.bluetoothsmoke"
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
        ndk.abiFilters.addAll(listOf("arm64-v8a", "x86_64"))
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    signingConfigs.getByName("debug") {
        storeFile = file(providers.environmentVariable("PEER_DEMO_DEBUG_KEYSTORE")
            .orElse(providers.systemProperty("user.home").map { "$it/.android/debug.keystore" }).get())
    }
}

kotlin.compilerOptions.jvmTarget.set(JvmTarget.JVM_17)

val sdkAar = providers.gradleProperty("peer.demo.aar")
    .orElse(rootProject.file("../../bindings/android/build/outputs/aar/peer-android-release.aar").absolutePath)

dependencies {
    implementation(files(sdkAar))
    runtimeOnly("no.nordicsemi.android:ble:2.11.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
}
