import com.vanniktech.maven.publish.KotlinMultiplatform
import com.vanniktech.maven.publish.SourcesJar
import org.jetbrains.kotlin.gradle.ExperimentalWasmDsl
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.targets.js.testing.KotlinJsTest
import org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeTest

plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.androidKotlinMultiplatformLibrary)
    alias(libs.plugins.serialization)
    alias(libs.plugins.vanniktech.mavenPublish)
    // Releases go to Nostr + Blossom: publishToNostr. Its relays come from gradle.properties (magpie.*).
    id("com.vitorpamplona.magpie.publish")
}

kotlin {
    compilerOptions {
        freeCompilerArgs.add("-Xexpect-actual-classes")
    }

    // JVM 21, like Quartz: Kotlin will not inline Quartz's functions (built for 21) into older bytecode.
    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_21)
            // Built on JDK 25 for users on JDK 21: compile against JDK 21's API too (javac's
            // --release), so a call to an API from a newer JDK fails here, not on their JVM.
            freeCompilerArgs.add("-Xjdk-release=21")
        }
    }

    android {
        namespace = "com.vitorpamplona.marmot"
        compileSdk =
            libs.versions.android.compileSdk
                .get()
                .toInt()
        minSdk =
            libs.versions.android.minSdk
                .get()
                .toInt()

        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_21)
        }

        // Host tests run the Android code against a stub android.jar: let calls like
        // android.util.Log (Quartz's Log on Android) return defaults instead of throwing,
        // as Amethyst's commons does.
        withHostTest {
            isReturnDefaultValues = true
        }
    }

    // The same native and web targets as Quartz and mls-kmp.
    iosArm64()
    iosSimulatorArm64()
    macosArm64()
    linuxX64()

    js {
        browser()
        nodejs { testTask { useMocha { timeout = "10m" } } }
    }

    @OptIn(ExperimentalWasmDsl::class)
    wasmJs {
        browser()
        nodejs()
    }

    applyDefaultHierarchyTemplate()

    // Test vectors live in src/commonTest/resources. JVM tests read them from the classpath;
    // native and Node.js test binaries have none, so they resolve paths against this variable
    // (browser tests fetch them from Karma, karma.config.d/resources.js).
    val resourcesRoot = project.file("src/commonTest/resources").absolutePath

    // `-PbackupVectorsOut=<file>` has OursBackupVectorWriter write marmot-kmp's backups for MDK to read
    // (marmot/tools/mdk-vector-gen/backup/gen.sh).
    val backupVectorsOut = providers.gradleProperty("backupVectorsOut").orNull

    tasks.withType<Test>().configureEach {
        maxHeapSize = "4g"
        environment("TEST_RESOURCES_ROOT", resourcesRoot)
        backupVectorsOut?.let { systemProperty("marmot.backupVectorsOut", it) }
    }

    tasks.withType<KotlinNativeTest>().configureEach {
        environment("TEST_RESOURCES_ROOT", resourcesRoot)
        // Propagates the variable into the iOS simulator.
        environment("SIMCTL_CHILD_TEST_RESOURCES_ROOT", resourcesRoot)
    }

    tasks.withType<KotlinJsTest>().configureEach {
        environment("TEST_RESOURCES_ROOT", resourcesRoot)
    }

    sourceSets {
        commonMain.dependencies {
            // Events, tags, signers and the relay client. api: Marmot's API takes and returns them.
            api(libs.quartz)
            // The RFC 9420 engine. api: MlsGroupManager and the stores expose its types.
            api(libs.mls.kmp)
            // SHA, HKDF, ChaCha20-Poly1305 and secure random.
            api(libs.crypto)

            api(libs.kotlinx.coroutines.core)
            implementation(libs.kotlinx.serialization.json)

            // @Immutable and @Stable
            implementation(libs.androidx.compose.runtime.annotation)
        }

        commonTest.dependencies {
            implementation(libs.kotlin.test)
            implementation(libs.kotlinx.coroutines.test)
        }

        // JVM/Android-only tests (java.io, JUnit, the in-process relay).
        val jvmAndroidTest =
            create("jvmAndroidTest") {
                dependsOn(commonTest.get())
                dependencies {
                    // The in-process test relay stores events in quartz's SQLite store.
                    implementation(libs.androidx.sqlite.bundled)
                }
            }

        jvmTest {
            dependsOn(jvmAndroidTest)
            dependencies {
                // Quartz leaves the secp256k1 JNI variant to the app; tests are the app here.
                implementation(libs.secp256k1.kmp.jni.jvm)
                implementation(libs.androidx.sqlite.bundled.jvm)
            }
        }

        getByName("androidHostTest") {
            dependsOn(jvmAndroidTest)
            dependencies {
                implementation(libs.secp256k1.kmp.jni.jvm)
                implementation(libs.androidx.sqlite.bundled.jvm)
            }
        }
    }
}

// JVM-only APIs must not reach the source sets Apple and Linux compile.
apply(from = rootProject.file("gradle/kmp-purity.gradle.kts"))

mavenPublishing {
    // sources publishing is always enabled by the Kotlin Multiplatform plugin
    configure(
        KotlinMultiplatform(
            sourcesJar = SourcesJar.Sources(),
        ),
    )

    // groupId, artifactId, and version are configured via gradle.properties
    // (GROUP, POM_ARTIFACT_ID, VERSION_NAME) so CI can override VERSION_NAME
    // via ORG_GRADLE_PROJECT_VERSION_NAME without conflicting with a hardcoded value.
    publishToMavenCentral(automaticRelease = true)

    // CI provides the key (ORG_GRADLE_PROJECT_signingInMemoryKey); without one,
    // publishToMavenLocal still works for testing a local build in a consumer.
    if (providers.gradleProperty("signingInMemoryKey").isPresent) {
        signAllPublications()
    }

    pom {
        name = "Marmot: MLS group messaging over Nostr for Kotlin Multiplatform"
        description = "Marmot protocol (MIP-00..05) on Quartz and mls-kmp for JVM, Android, iOS, macOS, Linux, JavaScript & Wasm"
        inceptionYear = "2026"
        url = "https://github.com/vitorpamplona/marmot-kmp/"
        licenses {
            license {
                name = "MIT License"
                url = "https://github.com/vitorpamplona/marmot-kmp/blob/main/LICENSE"
            }
        }
        developers {
            developer {
                id = "vitorpamplona"
                name = "Vitor Pamplona"
                url = "http://vitorpamplona.com"
                email = "vitor@vitorpamplona.com"
            }
        }
        scm {
            url = "https://github.com/vitorpamplona/marmot-kmp/"
            connection = "https://github.com/vitorpamplona/marmot-kmp.git"
        }
    }
}
