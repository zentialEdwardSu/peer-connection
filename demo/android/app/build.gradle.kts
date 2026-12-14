import com.android.build.api.variant.HostTestBuilder
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application") version "9.3.2"
}

android {
    namespace = "com.betterhv.peer.transferdemo"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.betterhv.peer.transferdemo"
        minSdk = 29
        targetSdk = 36
        versionCode = 2
        versionName = "0.2.0"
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

    buildTypes.getByName("release") {
        isMinifyEnabled = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
    }
}

androidComponents.beforeVariants(androidComponents.selector().withBuildType("release")) {
    it.hostTests[HostTestBuilder.UNIT_TEST_TYPE]?.enable = true
}

kotlin.compilerOptions.jvmTarget.set(JvmTarget.JVM_17)

val sdkAar = providers.gradleProperty("peer.demo.aar")
    .orElse(rootProject.file("../../bindings/android/build/outputs/aar/peer-android-release.aar").absolutePath)

dependencies {
    implementation(files(sdkAar))
    runtimeOnly("no.nordicsemi.android:ble:2.11.0") // A local AAR has no dependency metadata.
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    implementation("com.google.code.gson:gson:2.11.0") {
        exclude(group = "com.google.errorprone", module = "error_prone_annotations")
    }
    testImplementation("junit:junit:4.13.2")
}

tasks.withType<Test>().configureEach {
    val protocol = rootProject.file("../protocol")
    inputs.dir(protocol)
    systemProperty("peer.demo.protocol", protocol.absolutePath)
}
