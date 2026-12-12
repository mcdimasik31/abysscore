plugins { id("com.android.library") }

val upstream = rootProject.file("../third_party/amneziawg-android/tunnel")
val nativeOutput = layout.buildDirectory.dir("generated/jniLibs")
val buildBridge by tasks.registering(Exec::class) {
    inputs.dir(upstream.resolve("tools/libwg-go"))
    inputs.file(rootProject.file("../scripts/build-android-bridge.sh"))
    inputs.file(rootProject.file("../scripts/prepare-go.sh"))
    inputs.file(rootProject.file("../scripts/collect-vpn-licenses.py"))
    outputs.dir(nativeOutput)
    outputs.file(rootProject.file("app/build/generated/vpnNotices/THIRD_PARTY_NOTICES.txt"))
    commandLine("bash", rootProject.file("../scripts/build-android-bridge.sh"), nativeOutput.get().asFile)
}
android {
    namespace = "org.amnezia.awg.tunnel"
    compileSdk = 35
    defaultConfig { minSdk = 26 }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets.getByName("main") {
        java.srcDir(upstream.resolve("src/main/java"))
        manifest.srcFile(upstream.resolve("src/main/AndroidManifest.xml"))
        jniLibs.srcDir(nativeOutput)
    }
}
tasks.named("preBuild").configure { dependsOn(buildBridge) }
dependencies {
    implementation("androidx.annotation:annotation:1.9.1")
    implementation("androidx.collection:collection:1.4.0")
    compileOnly("com.google.code.findbugs:jsr305:3.0.2")
}
