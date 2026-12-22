plugins {
    kotlin("jvm") version "2.2.20"
}

tasks.register<Exec>("cargoBuild") {
    workingDir = rootDir.parentFile
    commandLine("cargo", "build", "--locked")
}

tasks.register<Exec>("bindings") {
    dependsOn("cargoBuild")
    workingDir = rootDir.parentFile
    commandLine(
        "cargo", "run", "--locked", "--bin", "uniffi-bindgen", "--",
        "generate", "--library", "target/debug/libvault_e2ee.so",
        "--language", "kotlin", "--out-dir", "${projectDir}/build/generated/uniffi"
    )
}

val keyPackageFixture = layout.buildDirectory.file("generated/key_package_fixture.json")

tasks.register<Exec>("keyPackageFixture") {
    workingDir = rootDir.parentFile
    outputs.file(keyPackageFixture)
    outputs.upToDateWhen { false }
    commandLine(
        "cargo", "run", "--locked", "--example", "key_package_fixture", "--",
        keyPackageFixture.get().asFile.absolutePath
    )
}

kotlin {
    sourceSets["test"].kotlin.srcDir("${projectDir}/build/generated/uniffi")
}

dependencies {
    testImplementation("net.java.dev.jna:jna:5.17.0")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.10.2")
    testImplementation(kotlin("test"))
}

tasks.test {
    dependsOn("bindings", "keyPackageFixture")
    useJUnitPlatform()
    systemProperty("jna.library.path", "${rootDir.parentFile}/target/debug")
    systemProperty("vault.e2ee.vectors", "${rootDir.parentFile}/test-vectors/crypto-basics.json")
    systemProperty("vault.e2ee.secret.tree.vectors", "${rootDir.parentFile}/test-vectors/secret-tree.json")
    systemProperty("vault.e2ee.message.protection.vectors", "${rootDir.parentFile}/test-vectors/message-protection.json")
    systemProperty("vault.e2ee.key.package.fixture", keyPackageFixture.get().asFile.absolutePath)
    maxParallelForks = 1
}
