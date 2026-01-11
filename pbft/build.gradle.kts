import com.google.protobuf.gradle.*

plugins {
    java
    application
    id("com.google.protobuf") version "0.9.4"
}

// Run SmallBank benchmark driver (ClientManager) with -Psb.* parameters
tasks.register<JavaExec>("runSmallBank") {
    group = "Application"
    description = "Runs the SmallBank benchmark (ClientManager)"
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("org.example.client.ClientManager")
    // Disable interactive prompts for automated benchmarking
    systemProperty("pbft.interactive", "false")
    // Enable benchmark mode in client and servers (client reads this directly; servers should be launched with same property)
    systemProperty("pbft.isBenchmarkEnabled", "true")

    // Propagate sb.* parameters if provided via -P
    val sbKeys = listOf(
        "sb.threads",
        "sb.warmupSeconds",
        "sb.durationSeconds",
        "sb.cooldownSeconds",
        "sb.seed",
        "sb.targetOpsPerSec",
        "sb.mix",
        "sb.maxAmount"
    )
    sbKeys.forEach { k ->
        val v = project.findProperty(k)?.toString()
        if (!v.isNullOrBlank()) {
            systemProperty(k, v)
        }
    }
}

group = "org.example"
version = "1.0-SNAPSHOT"

repositories {
    mavenCentral()
}

configurations {
    val compileProtoPath by getting {
        exclude(group = "io.grpc", module = "grpc-protobuf")
        exclude(group = "com.google.api.grpc", module = "proto-google-common-protos")
    }
}

// Set Java version to 21
java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

// Define the main class to run the server
application {
    mainClass.set("org.example.server.Main")
}

// gRPC and Protobuf versions
val grpcVersion = "1.60.1"
val protobufVersion = "3.24.0"

val enableInteractive = project.findProperty("interactive")?.toString()?.toBoolean() ?: true
val enableBenchmark = project.findProperty("isBenchmarkEnabled")?.toString()?.toBoolean()
    ?: project.findProperty("pbft.isBenchmarkEnabled")?.toString()?.toBoolean()
    ?: false

dependencies {
    // gRPC dependencies
    implementation("io.grpc:grpc-netty-shaded:$grpcVersion")
    implementation("io.grpc:grpc-protobuf:$grpcVersion") {
        exclude(group = "com.google.api.grpc", module = "proto-google-common-protos")
    }
    implementation("io.grpc:grpc-stub:$grpcVersion")

    // Annotation API for generated gRPC code (required for Java 9+)
    implementation("javax.annotation:javax.annotation-api:1.3.2")

    // Logging
    implementation("org.slf4j:slf4j-api:2.0.13")
    implementation("org.slf4j:slf4j-simple:2.0.13")

    // Testing
    testImplementation(platform("org.junit:junit-bom:5.10.0"))
    testImplementation("org.junit.jupiter:junit-jupiter")

    // Protoc include for well-known types (Empty, Timestamp, etc.)
    protobuf("com.google.protobuf:protobuf-java:$protobufVersion")
}

// Protobuf / gRPC codegen
protobuf {
    protoc {
        artifact = "com.google.protobuf:protoc:$protobufVersion"
    }
    plugins {
        create("grpc") {
            artifact = "io.grpc:protoc-gen-grpc-java:$grpcVersion"
        }
    }
    generateProtoTasks {
        all().forEach {
            it.plugins {
                create("grpc") {}
            }
        }
    }
    sourceSets {
        main {
            proto {
                exclude("**/build/**")
            }
        }
    }
}


// Add the generated source directories to the Java source set
sourceSets {
    main {
        java {
            srcDir("build/generated/source/proto/main/grpc")
            srcDir("build/generated/source/proto/main/java")
        }
    }
}

tasks.withType<Test> {
    useJUnitPlatform()
}

// Custom tasks to run each server node individually (Corrected Range 0..6)
(1..7).forEach { nodeId ->
    tasks.register<JavaExec>("runServer$nodeId") {
        group = "Application"
        description = "Runs the server for node $nodeId"
        classpath = sourceSets.main.get().runtimeClasspath
        mainClass.set("org.example.server.Main")
        args = listOf(nodeId.toString())
        if (enableBenchmark) {
            systemProperty("pbft.isBenchmarkEnabled", "true")
        }
    }
}

tasks.register<JavaExec>("runClient") {
    group = "Application"
    description = "Runs the ClientManager to execute test cases."
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("org.example.client.ClientManager")

    // The test file can be passed using the argument -PtestFile
    val testFile = project.findProperty("testFile") ?: "test.csv"
    args = listOf(testFile.toString())

    // CRITICAL: Connect stdin to enable interactive mode
    standardInput = System.`in`
    standardOutput = System.out

    // Set system property for interactive mode
    if (enableInteractive) {
        systemProperty("pbft.interactive", "true")
    } else {
        systemProperty("pbft.interactive", "false")
    }
}
