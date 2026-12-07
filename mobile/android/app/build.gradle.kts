// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

plugins {
    id("com.android.application")
}

// The web app's page and its SDK bundle, which `make app` builds.
val webappPublic = rootProject.file("../../internal/webapp/public")
val appVersionName = providers.gradleProperty("versionName").getOrElse("dev")
// Google Play's upload key. The environment keeps the key file and its passwords out of git and argv.
val uploadKey = providers.environmentVariable("ANDROID_KEYSTORE_PATH").orNull

val generatedWebapp = layout.buildDirectory.dir("generated/webapp")

val syncPage = tasks.register<Sync>("syncPage") {
    doFirst {
        check(webappPublic.resolve("sdk/index.js").isFile) { "the page's SDK bundle is missing: run make app first" }
    }
    from(webappPublic) {
        exclude("sdk/agentmesh-relay.mjs")
        filesMatching("index.html") { filter { it.replace("__AGENTMESH_VERSION__", appVersionName) } }
        into("assets/page")
    }
    from(webappPublic.resolve("../security-headers.txt")) {
        into("assets")
    }
    from(webappPublic.resolve("icon-192.png")) {
        rename { "ic_launcher.png" }
        into("res/mipmap-xxxhdpi")
    }
    into(generatedWebapp)
}

android {
    namespace = "dev.agentmesh.connect"
    compileSdk = 37

    defaultConfig {
        applicationId = "dev.agentmesh.connect"
        minSdk = 29
        targetSdk = 37
        versionCode = providers.gradleProperty("versionCode").getOrElse("1").toInt()
        versionName = appVersionName
    }

    if (uploadKey != null) {
        signingConfigs.create("upload") {
            storeFile = file(uploadKey)
            storePassword = providers.environmentVariable("ANDROID_KEYSTORE_PASSWORD").get()
            keyAlias = providers.environmentVariable("ANDROID_KEY_ALIAS").get()
            keyPassword = providers.environmentVariable("ANDROID_KEY_PASSWORD").get()
        }
    }

    // A debug build installs beside a release build, so testing it never touches the release's identity.
    buildTypes.getByName("debug") {
        applicationIdSuffix = ".debug"
    }
    // Without the upload key a release is signed with the debug key: it installs, and Google Play refuses it.
    buildTypes.getByName("release") {
        signingConfig = signingConfigs.findByName("upload") ?: signingConfigs.getByName("debug")
    }

    sourceSets.getByName("main") {
        assets.directories.add(generatedWebapp.get().dir("assets").asFile.path)
        res.directories.add(generatedWebapp.get().dir("res").asFile.path)
    }
}

tasks.named("preBuild") { dependsOn(syncPage) }
// The tests read the copied headers file, the manifest and the backup rules, so a change to one reruns them.
tasks.withType<Test>().configureEach {
    inputs.files(syncPage, "src/main/AndroidManifest.xml", "src/main/res/xml")
    systemProperty("generatedWebapp", generatedWebapp.get().asFile.path)
}

dependencies {
    implementation("androidx.webkit:webkit:1.18.0")
    testImplementation("junit:junit:4.13.2")
}
