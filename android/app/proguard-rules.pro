# Keep UniFFI generated bindings and JNA native bridge
-keep class uniffi.kaisen_ffi.** { *; }
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-dontwarn com.sun.jna.**
-dontwarn java.awt.**

# Keep kotlinx.serialization data models
-keepattributes *Annotation*, InnerClasses
-keep class dev.hewig.kaisen.data.** { *; }
