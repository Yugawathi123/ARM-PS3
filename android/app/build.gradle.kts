import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// Release signing (Bug 2 fix, Phase 6). The keystore and its passwords live OUTSIDE git:
// android/keystore.properties (gitignored) with storeFile, storePassword, keyAlias, keyPassword.
// Create it once with scripts/make_release_key.sh. Without it only the debug build is available.
val keystoreProps = Properties().apply {
    val f = rootProject.file("keystore.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

android {
    namespace = "yuga.app"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        // A real, unique application id and name instead of the template's com.example.myapplication / "My Application".
        // Phone security scanners (ColorOS, Play Protect) treat template ids + debug signatures as "risky app" signs.
        applicationId = "in.yuga.threatassistant"
        minSdk = 24
        targetSdk = 37
        versionCode = 2
        versionName = "2.0.0"
        ndk { abiFilters += listOf("arm64-v8a") }

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        if (keystoreProps.getProperty("storeFile") != null) {
            create("release") {
                storeFile = rootProject.file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            optimization {
                enable = true
                packageScope = setOf("androidx.**", "kotlin.**", "kotlinx.**")
            }
            signingConfig = signingConfigs.findByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
    }
    androidResources {
        noCompress += listOf("pte", "bloom")        // the .pte files are copied to app storage once and memory-mapped
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.9.2")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.2")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("org.pytorch:executorch-android:1.4.0")        // char-CNN .pte models + Llama (LlmModule)
    implementation("net.zetetic:sqlcipher-android:4.20.0@aar")     // encrypted History database
    implementation("androidx.sqlite:sqlite:2.6.2")

    testImplementation(libs.junit)
    testImplementation("org.json:json:20240303")                   // real org.json on the JVM (Android's is a stub)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
// The parity tests read Python goldens from ../android-assets; declare them so Gradle re-runs the tests
// whenever scripts/copy_assets_to_android.sh updates them (otherwise the test task looks up-to-date).
tasks.withType<Test>().configureEach {
    inputs.dir(rootProject.file("android-assets")).withPropertyName("pythonGoldens")
}
