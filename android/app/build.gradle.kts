plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val storeFilePath = System.getenv("CODIGO2FA_STORE_FILE").orEmpty()
val hasReleaseKey = storeFilePath.isNotBlank() && file(storeFilePath).exists()

android {
    namespace = "app.codigo2fa"
    compileSdk = 35

    defaultConfig {
        applicationId = "app.codigo2fa"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"
    }

    signingConfigs {
        if (hasReleaseKey) {
            create("release") {
                storeFile = file(storeFilePath)
                storePassword = System.getenv("CODIGO2FA_STORE_PASSWORD")
                keyAlias = System.getenv("CODIGO2FA_KEY_ALIAS") ?: "codigo2fa"
                keyPassword = System.getenv("CODIGO2FA_KEY_PASSWORD")
                    ?: System.getenv("CODIGO2FA_STORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (hasReleaseKey) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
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

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("androidx.core:core-ktx:1.15.0")
}
