# Android loads these by the names in the manifest; R8 must not rename or remove them.
-keep class com.rootvodka.ZygoteChecks { *; }
-keep class com.rootvodka.ZygoteChecks$Host { *; }
