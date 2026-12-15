plugins {
    id("com.android.application")
    id("com.chaquo.python")
}

// The Python backend (../../app) and web UI (../../static) are the single
// source of truth; they are copied into the build, never duplicated in git.
val atspRoot = rootProject.projectDir.parentFile
val pyGen = layout.buildDirectory.dir("generated/atsp-python")

val syncPython by tasks.registering(Sync::class) {
    from(atspRoot.resolve("app")) {
        into("app")
        exclude("**/__pycache__/**", "**/*.pyc")
    }
    from("src/main/pyshim")
    into(pyGen)
}

val syncStatic by tasks.registering(Sync::class) {
    from(atspRoot.resolve("static"))
    into("src/main/assets/static")
}

tasks.named("preBuild") { dependsOn(syncPython, syncStatic) }
tasks.matching { it.name.startsWith("merge") && it.name.endsWith("PythonSources") }
    .configureEach { dependsOn(syncPython) }

android {
    namespace = "com.atsp.app"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.atsp.app"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "3.1"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Signed with the debug key so it can be sideloaded; not for Play.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

chaquopy {
    defaultConfig {
        version = "3.13"
        pip {
            install("cryptography")
            install("qrcode")
            install("pypng")
            install("reportlab")
        }
    }
    sourceSets {
        getByName("main") {
            srcDir(pyGen)
        }
    }
}
