import java.security.MessageDigest

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

val enableFirestack = providers.gradleProperty("privacychecker.enableFirestack")
    .map { it.toBoolean() }
    .getOrElse(false)

val expectedFirestackSha256 = "6423d1de8a793e191d8120a4377da57dd934c5dd04da645730ba7eee77568481"

android {
    namespace = "com.privacychecker.core.tunnel"
    compileSdk = 36

    defaultConfig {
        minSdk = 29
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("boolean", "FIRESTACK_ENABLED", enableFirestack.toString())
    }

    buildFeatures {
        buildConfig = true
    }

    sourceSets {
        getByName("main") {
            kotlin.srcDir(if (enableFirestack) "src/firestackEnabled/kotlin" else "src/firestackDisabled/kotlin")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

val firestackVerify by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
}

dependencies {
    implementation(project(":core:model"))
    implementation(project(":core:database"))
    implementation(libs.androidx.core.ktx)
    implementation(libs.kotlinx.coroutines.android)

    if (enableFirestack) {
        val dep = "com.celzero:firestack:${libs.versions.firestack.get()}@aar"
        implementation(dep)
        firestackVerify(dep)
    }

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.kotlinx.coroutines.test)
}

if (enableFirestack) {
    val verifyFirestackAarChecksum = tasks.register("verifyFirestackAarChecksum") {
        val filesProvider = firestackVerify.incoming.artifactView {}.files
        inputs.files(filesProvider)
        doLast {
            val aarFile = filesProvider.files.firstOrNull { it.name.endsWith(".aar") }
                ?: throw GradleException("Firestack AAR artifact not resolved.")
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(aarFile.readBytes())
                .joinToString("") { "%02x".format(it) }
            if (!digest.equals(expectedFirestackSha256, ignoreCase = true)) {
                throw GradleException(
                    "Firestack AAR SHA-256 mismatch! Expected $expectedFirestackSha256, got $digest for ${aarFile.absolutePath}"
                )
            }
            logger.lifecycle("Verified Firestack AAR SHA-256: $digest (${aarFile.name})")
        }
    }
    tasks.named("preBuild").configure {
        dependsOn(verifyFirestackAarChecksum)
    }
}
