import java.time.Duration
import org.gradle.process.ExecOperations

buildscript {
    dependencies {
        constraints {
            // Build-classpath security constraints (the plugins{} block below
            // resolves into this project's buildscript classpath, so these
            // live HERE, not in the root build file). Policy: a fix exists ->
            // bump, never suppress. None of these artifacts ship in the APK.
            // If this repo ever goes multi-module, duplicate this block in
            // every module that applies these plugins (or hoist to a
            // convention plugin) — it is module-local.

            // CycloneDX plugin (SBOM) pulls jackson-databind 2.20.1, carrying
            // GHSA-j3rv-43j4-c7qm + GHSA-rmj7-2vxq-3g9f (high) and the residual
            // GHSA-5jmj-h7xm-6q6v (medium, <2.21.5). 2.21.5 clears all three.
            // This constraint reaches it because CycloneDX is applied in this
            // project's plugins{} block. Drop once the plugin ships a patched
            // jackson itself (still 3.3.0 as of 2026-07-16).
            // 2.21.7 (2026-10-17): jackson-core <= 2.21.6 carries GHSA-p6pp-m3f8-5c89 and
            // GHSA-7hhh-6rmp-j9qf (high); pin core explicitly so databind can't resolve an older one.
            classpath("com.fasterxml.jackson.core:jackson-databind:2.21.7")
            classpath("com.fasterxml.jackson.core:jackson-core:2.21.7")

            // CycloneDX (via maven-core) pulls guava 33.6.0-jre (GHSA-xxph-c9ww-hj94, fixed in
            // 33.7.2). The root build file pins the same version for the plugin classpath.
            classpath(libs.guava) { version { require(libs.versions.guava.get()) } }

            // NOTE: the bcprov-jdk18on 1.77 critical (GHSA-574f-3g2m-x479) is
            // NOT fixable here — it is a transitive of the Android Gradle
            // Plugin, resolved on the pluginManagement classpath that a
            // per-project buildscript constraint cannot reach (verified: the
            // constraint was a no-op). It clears with an AGP bump (8.7.3 ->
            // a release shipping BC >= 1.80.2), which also requires a Gradle
            // wrapper bump — tracked as a separate toolchain-upgrade PR.
            // It is build-classpath only and never ships in the APK/AAB.
        }
    }
}

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.hilt)
    alias(libs.plugins.ksp)
    alias(libs.plugins.detekt)
    alias(libs.plugins.cyclonedx.bom)
}

android {
    namespace = "com.androdr"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.androdr"
        minSdk = 26
        targetSdk = 36

        // Version code is the commit count on origin/main, NOT on the
        // current HEAD. Building a feature branch used to produce a larger
        // versionCode than the release AAB (because feature branches have
        // extra commits), which surfaced as "wrong version in About" vs
        // the Play Store install. Pinning to origin/main keeps debug and
        // release versions consistent.
        //
        // Floor at 439 for Play Store acceptance — earlier uploads consumed
        // the 1..438 range. Once the commit count naturally overtakes 439
        // the floor becomes dead weight.
        val mainBuildNumber = providers.exec {
            isIgnoreExitValue = true
            commandLine("git", "rev-list", "--count", "origin/main")
        }.standardOutput.asText.get().trim().toIntOrNull()
            ?: providers.exec {
                commandLine("git", "rev-list", "--count", "HEAD")
            }.standardOutput.asText.get().trim().toIntOrNull() ?: 1
        versionCode = maxOf(mainBuildNumber, 439)
        // The version people see. Set by hand: raise it when a build is meant for Play.
        // The build number above tells builds of one version apart (About shows both, and
        // reports print "0.9.1 (build N)"). release.yml reads this line to name the GitHub
        // release, and VersionNameShapeTest pins its shape.
        versionName = "1.0.0"

        // Release note: use the HEAD commit's subject line — that's what was just
        // built. Earlier revisions used `git log --grep=^feat(` which walked HEAD
        // backward through all reachable history and returned the most recent
        // `feat:` commit *anywhere*. On a fix/chore release that produced a
        // subject from an unrelated feature months ago. See #150.
        val headSubjectRaw = runCatching {
            providers.exec {
                isIgnoreExitValue = true
                commandLine("git", "log", "-1", "--pretty=%s", "HEAD")
            }.standardOutput.asText.get().trim().takeIf { it.isNotBlank() }
        }.getOrNull() ?: "See CHANGELOG for details"

        // Strip the conventional-commit prefix and any trailing squash-merge PR
        // number so the About screen reads naturally. Quotes escaped for the
        // buildConfigField literal.
        val conventionalPrefix = Regex(
            """^(feat|fix|chore|docs|refactor|test|ci|build|perf|style)(\([^)]*\))?:\s*"""
        )
        // Squash-merge commits can carry multiple trailing issue/PR references
        // (e.g. "feat: X (#151) (#152)") — strip them all; release notes shown
        // in Settings shouldn't include issue numbers.
        val trailingPrNumber = Regex("""(\s*\(#\d+\))+\s*$""")
        val releaseNote = headSubjectRaw
            .replace(conventionalPrefix, "")
            .replace(trailingPrNumber, "")
            .replace("\"", "\\\"")

        buildConfigField("String", "RELEASE_NOTE", "\"$releaseNote\"")

        // Rollback floor baked into the build: the signed release version current in the
        // pinned rules submodule, so a fresh install cannot be rolled back below it.
        val releaseIndexFile = rootProject.file("third-party/android-sigma-rules/release.json")
        check(releaseIndexFile.isFile) {
            "third-party/android-sigma-rules/release.json is missing: run `git submodule update --init` " +
                "(the pinned submodule must contain a signed release index)"
        }
        val minReleaseVersion = Regex(""""version"\s*:\s*(\d+)""")
            .find(releaseIndexFile.readText())?.groupValues?.get(1)?.toLongOrNull()
        check(minReleaseVersion != null && minReleaseVersion > 0) {
            "Cannot read a positive integer \"version\" from ${releaseIndexFile.path}"
        }
        buildConfigField("long", "MIN_RELEASE_VERSION", "${minReleaseVersion}L")

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        vectorDrawables {
            useSupportLibrary = true
        }
    }

    signingConfigs {
        create("release") {
            storeFile = file(providers.gradleProperty("RELEASE_KEYSTORE_PATH")
                .getOrElse("${rootProject.projectDir}/release-keystore.jks"))
            storePassword = providers.gradleProperty("RELEASE_STORE_PASSWORD").getOrElse("")
            keyAlias = providers.gradleProperty("RELEASE_KEY_ALIAS").getOrElse("androdr")
            keyPassword = providers.gradleProperty("RELEASE_KEY_PASSWORD").getOrElse("")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            ndk { debugSymbolLevel = "FULL" }
        }
        debug {
            isMinifyEnabled = false
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    testOptions {
        unitTests {
            isReturnDefaultValues = true  // prevents android.util.Log stubs from throwing in JUnit tests
            isIncludeAndroidResources = true  // Robolectric (JVM Room harness)
        }
    }

    sourceSets {
        getByName("androidTest") {
            assets.srcDirs("schemas")
        }
        // Unit tests: AGP merges only the tested variant's assets for Robolectric, so the
        // "test" assets alone are NOT visible to MigrationTestHelper. The schemas are also
        // put on the test classpath as resources; RoomTestDb serves them to the helper.
        getByName("test") {
            assets.srcDirs("schemas")
            resources.srcDirs("schemas")
        }
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        // GradleDependency / AndroidGradlePluginVersion: dependency version pinning is intentional;
        // we track upgrade decisions explicitly rather than via lint noise.
        // ObsoleteSdkInt: the mipmap-anydpi-v26 folder is the Android Studio scaffold default;
        // renaming it would require manifest + AAPT reference updates with no functional benefit
        // since the adaptive icon is only drawn on API 26+ devices anyway.
        disable += setOf("GradleDependency", "AndroidGradlePluginVersion", "ObsoleteSdkInt")
    }
}

// SBOM for release evidence (#252). release.yml invokes :app:cyclonedxBom
// (aggregate), which CONSUMES cyclonedxDirectBom's output (verified in the
// task graph and plugin bytecode) — so the includeConfigs restriction below
// is effective for the shipped bom.json even though only the aggregate task
// is invoked. Aggregate emits JSON only.
tasks.cyclonedxBom {
    jsonOutput.set(layout.buildDirectory.file("reports/cyclonedx/bom.json"))
    xmlOutput.unsetConvention()
}
tasks.cyclonedxDirectBom {
    includeConfigs.set(listOf("releaseRuntimeClasspath"))
}

// KSP source sets for Room schema export (optional but recommended)
ksp {
    arg("room.schemaLocation", "$projectDir/schemas")
    arg("room.incremental", "true")
    arg("room.expandProjection", "true")
}

detekt {
    config.setFrom("$rootDir/config/detekt.yml")
    buildUponDefaultConfig = true
}

// Robolectric runs fully offline: the SDK 35 android-all jar is resolved (and
// checksum-verified) by Gradle, then copied into a directory Robolectric reads.
val robolectricAndroidAll by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
}
/** Bound on one unit-test task run; see the Test configuration below. */
val UNIT_TEST_TIMEOUT_SECONDS = 30L * 60L
val robolectricDepsDir = layout.buildDirectory.dir("robolectric-deps")
val copyRobolectricDeps by tasks.registering(Copy::class) {
    from(robolectricAndroidAll)
    into(robolectricDepsDir)
}
tasks.withType<Test>().configureEach {
    dependsOn(copyRobolectricDeps)
    // A hung unit test must fail the build, not hang it: a test that left a running import's 250 ms
    // progress sampler alive made runTest's final run-until-idle spin, and the gate ran for days (#490).
    // A full testDebugUnitTest run takes a few minutes; -PunitTestTimeoutSeconds=N overrides the bound.
    timeout.set(
        Duration.ofSeconds(
            providers.gradleProperty("unitTestTimeoutSeconds").orNull?.toLong() ?: UNIT_TEST_TIMEOUT_SECONDS
        )
    )
    systemProperty("robolectric.offline", "true")
    // VocabularyGateTest reads these files from the repo; declare them so an edit re-runs the gate
    // instead of Gradle reporting the test task up to date.
    inputs.files(rootProject.fileTree("docs") { include("*.md") }).withPropertyName("vocabularyGateDocs")
    inputs.files(fileTree("src/main/res") { include("values*/**/*.xml") }).withPropertyName("vocabularyGateValues")
    inputs.files(fileTree("src/main/java") { include("**/*.kt") }).withPropertyName("vocabularyGateKotlin")
    // ReleasePinGateSourceTest reads this script; an edit to the release pin gate must re-run it.
    inputs.file("build.gradle.kts").withPropertyName("releasePinGateScript")
    systemProperty("robolectric.dependency.dir", robolectricDepsDir.get().asFile.absolutePath)
    // *LowHeap* tests prove a bound on memory, so they run only under lowHeapTest's 256 MB heap.
    if (name != "lowHeapTest") {
        filter { excludeTestsMatching("*LowHeap*") }
        // The whole suite shares one JVM. On Gradle's default 512 MB heap, what earlier classes
        // leave behind put TimelineUncappedTest's 100,000-event import at the limit: it ran out
        // of memory in full runs (locally and in CI) while passing on its own. Memory bounds are
        // proven by lowHeapTest, not by this heap.
        maxHeapSize = "1g"
    }
}

// Release builds bake the rollback floor (MIN_RELEASE_VERSION) from the pinned rules submodule's
// signed release.json. A pin on an unmerged rules branch could bake a floor from a release that
// never reaches rules main (abandoned, or re-signed after a rebase); every install of that APK
// would then refuse main's real releases as rollbacks. So a LOCAL release build checks what
// release.yml checks in CI: the pin is on rules main. No bypass; debug builds are not gated.
abstract class VerifyRulesPinOnMain : DefaultTask() {
    @get:Internal
    abstract val submoduleDir: DirectoryProperty

    @get:javax.inject.Inject
    abstract val execOps: ExecOperations

    @TaskAction
    fun verify() {
        val dir = submoduleDir.get().asFile
        fun git(vararg args: String) = execOps.exec {
            commandLine("git", "-C", dir.path, *args)
            isIgnoreExitValue = true
        }.exitValue
        check(git("fetch", "--no-tags", "origin", "+refs/heads/main:refs/remotes/origin/main") == 0) {
            "verifyRulesPinOnMain: could not fetch rules main into ${dir.path}; a release build needs " +
                "the network to prove the submodule pin is on rules main"
        }
        if (git("merge-base", "--is-ancestor", "HEAD", "origin/main") != 0) {
            throw GradleException(
                "verifyRulesPinOnMain: the rules submodule (${dir.path}) is pinned at a commit that is not " +
                    "on rules main. Release builds bake the rollback floor from the pinned signed release, so " +
                    "they may only be built from a pin on main. Safe ordering (CLAUDE.md): merge the rules " +
                    "PR, re-point the submodule at the resulting main commit, then build the release. " +
                    "Debug builds are not gated.",
            )
        }
    }
}

val verifyRulesPinOnMain by tasks.registering(VerifyRulesPinOnMain::class) {
    description = "Fails unless the rules submodule pin is on rules main (release builds only)."
    group = "verification"
    submoduleDir.set(rootProject.layout.projectDirectory.dir("third-party/android-sigma-rules"))
    outputs.upToDateWhen { false }
}
tasks.matching { it.name == "assembleRelease" || it.name == "bundleRelease" }.configureEach {
    dependsOn(verifyRulesPinOnMain)
}

// Telemetry store spec §9 "Low heap": a 200,000-line intrusion-log import fits in 256 MB. Reuses the
// debug unit-test classes and classpath (Robolectric included), with only *LowHeap* tests selected.
val lowHeapTest by tasks.registering(Test::class) {
    description = "Runs the *LowHeap* unit tests with a 256 MB heap."
    group = "verification"
    val unitTest = tasks.named<Test>("testDebugUnitTest")
    // The copied file collections carry their producing tasks (compilation, resources) as inputs.
    dependsOn(copyRobolectricDeps)
    testClassesDirs = unitTest.get().testClassesDirs
    classpath = unitTest.get().classpath
    maxHeapSize = "256m"
    // One JVM per class: each *LowHeap* gate proves its own bound, never inheriting another's heap.
    forkEvery = 1
    filter { includeTestsMatching("*LowHeap*") }
}

dependencies {
    // Telemetry store
    implementation(libs.androidx.paging.runtime)
    implementation(libs.androidx.paging.compose)
    implementation(libs.androidx.collection)

    // AndroidX Core
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)

    // Compose BOM — manages all Compose library versions
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)

    // Navigation
    implementation(libs.androidx.navigation.compose)

    // Hilt
    implementation(libs.hilt.android)
    ksp(libs.hilt.compiler)
    implementation(libs.androidx.hilt.navigation.compose)

    // Room
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)

    // Coroutines
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.coroutines.android)

    // kotlinx.serialization
    implementation(libs.kotlinx.serialization.json)

    // YAML parsing (SIGMA rule engine)
    implementation(libs.snakeyaml.engine)

    // Ed25519 verify for signed intel releases (SshSig). Pinned strictly: Robolectric brings
    // bcprov-jdk18on 1.78.1 onto the test classpath, and this pin also wins there.
    // Policy: a fix exists -> bump, never suppress. Gate: BouncyCastleTestClasspathTest.
    implementation(libs.bouncycastle.bcprov) {
        version { strictly(libs.versions.bouncycastle.get()) }
        because("GHSA-574f-3g2m-x479, GHSA-9pwp-9qqc-pr26 (critical), GHSA-qp49-qgx5-5m26 (high): fixed in 1.85")
    }

    // Debug tooling
    debugImplementation(libs.androidx.compose.ui.tooling)
    debugImplementation(libs.androidx.compose.ui.test.manifest)

    // DataStore
    implementation(libs.androidx.datastore.preferences)

    // WorkManager
    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.androidx.hilt.work)
    ksp(libs.androidx.hilt.compiler)

    // Unit tests
    testImplementation(libs.junit)
    testImplementation(libs.mockk)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.org.json) // provides org.json.JSONObject for JVM unit tests
    testImplementation(libs.json.schema.validator)
    testImplementation(libs.robolectric)
    testImplementation(libs.androidx.test.core)
    testImplementation(platform(libs.androidx.compose.bom))
    testImplementation(libs.androidx.compose.ui.test.junit4)
    testImplementation(libs.androidx.room.testing)
    robolectricAndroidAll(libs.robolectric.android.all)
    constraints {
        // Robolectric 4.14.1 brings bcprov-jdk18on 1.78.1. The `implementation` pin above already
        // wins on every resolved test classpath, but the dependency graph CI submits still records
        // the declared 1.78.1 unless testImplementation carries its own constraint, and then
        // dependency-review fails. Keep both. Gate: BouncyCastleTestClasspathTest + dependency-review.
        testImplementation(libs.bouncycastle.bcprov) {
            version { strictly(libs.versions.bouncycastle.get()) }
            because("GHSA-574f-3g2m-x479, GHSA-9pwp-9qqc-pr26 (critical), GHSA-qp49-qgx5-5m26 (high): fixed in 1.85")
        }
        // Robolectric 4.14.1 brings guava 33.3.1-jre (test classpath only; the APK ships only
        // listenablefuture:1.0). Gate: GuavaTestClasspathTest.
        testImplementation(libs.guava) {
            version { strictly(libs.versions.guava.get()) }
            because("GHSA-xxph-c9ww-hj94 (high): fixed in 33.7.2")
        }
    }

    // Instrumented tests
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.room.testing)
}
