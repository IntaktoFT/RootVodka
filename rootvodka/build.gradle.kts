plugins {
    id("com.android.library")
    `maven-publish`
}

android {
    namespace = "com.rootvodka"
    compileSdk = 35

    defaultConfig {
        minSdk = 21
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }

    publishing {
        singleVariant("release") { withSourcesJar() }
    }
}

// JitPack builds this from a git tag: implementation("com.github.IntaktoFT:RootVodka:<tag>").
publishing {
    publications {
        register<MavenPublication>("release") {
            groupId = "com.github.IntaktoFT"
            artifactId = "RootVodka"
            version = providers.gradleProperty("version").getOrElse("0.1.0")
            afterEvaluate { from(components["release"]) }
        }
    }
}
