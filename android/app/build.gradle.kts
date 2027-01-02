plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val releaseStoreFilePath = System.getenv("CODIGO2FA_STORE_FILE").orEmpty()
val releaseStorePassword = System.getenv("CODIGO2FA_STORE_PASSWORD").orEmpty()
val releaseKeyAlias = System.getenv("CODIGO2FA_KEY_ALIAS").orEmpty()
val releaseKeyPassword = System.getenv("CODIGO2FA_KEY_PASSWORD").orEmpty()
val hasReleaseKey = releaseStoreFilePath.isNotBlank() &&
    file(releaseStoreFilePath).exists() &&
    releaseStorePassword.isNotBlank() &&
    releaseKeyAlias.isNotBlank() &&
    releaseKeyPassword.isNotBlank()

android {
    namespace = "app.codigo2fa"
    compileSdk = 35

    defaultConfig {
        applicationId = "app.codigo2fa"
        minSdk = 26
        targetSdk = 35
        versionCode = 2
        versionName = "1.0.1"
    }

    signingConfigs {
        if (hasReleaseKey) {
            create("release") {
                storeFile = file(releaseStoreFilePath)
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (hasReleaseKey) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

gradle.taskGraph.whenReady {
    val wantsRelease = allTasks.any { task ->
        task.name.contains("Release", ignoreCase = true) &&
            (task.name.startsWith("assemble") || task.name.startsWith("bundle") || task.name.startsWith("package"))
    }
    if (wantsRelease && !hasReleaseKey) {
        throw GradleException(
            "La compilación release requiere CODIGO2FA_STORE_FILE, CODIGO2FA_STORE_PASSWORD, " +
                "CODIGO2FA_KEY_ALIAS y CODIGO2FA_KEY_PASSWORD. No se firma con una clave temporal ni con la de depuración."
        )
    }
}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("androidx.core:core-ktx:1.15.0")
}
