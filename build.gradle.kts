import com.android.build.api.dsl.LibraryExtension
import com.android.build.api.dsl.Lint
import dev.detekt.gradle.extensions.DetektExtension

plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.lint) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.detekt) apply false
}

fun Lint.configureSharedLint(includeReleaseBuilds: Boolean = true) {
    abortOnError = true
    warningsAsErrors = true
    checkDependencies = true
    if (includeReleaseBuilds) {
        checkReleaseBuilds = true
    }
    checkTestSources = true
    // Dependency upgrades are handled explicitly; an available update must not fail CI.
    disable += "GradleDependency"
    disable += "AndroidGradlePluginVersion"
}

val detektPluginId = libs.plugins.detekt.get().pluginId
val detektKtlintWrapper = libs.detekt.rules.ktlint.wrapper

subprojects {
    group = "com.betterhv.peertransport"
    version = "0.1.0"
    layout.buildDirectory.set(rootProject.layout.buildDirectory.dir(name))

    pluginManager.withPlugin("org.jetbrains.kotlin.jvm") {
        pluginManager.apply(detektPluginId)
    }
    pluginManager.withPlugin("com.android.library") {
        pluginManager.apply(detektPluginId)
        extensions.configure<LibraryExtension> {
            lint { configureSharedLint() }
        }
    }
    pluginManager.withPlugin("com.android.lint") {
        extensions.configure<Lint> {
            configureSharedLint(includeReleaseBuilds = false)
        }
    }
    pluginManager.withPlugin("dev.detekt") {
        dependencies.add("detektPlugins", detektKtlintWrapper)
        extensions.configure<DetektExtension> {
            config.setFrom(rootProject.file("config/detekt/detekt.yml"))
            buildUponDefaultConfig = false
            allRules = false
            parallel = true
            ignoreFailures = false
        }
    }
}
