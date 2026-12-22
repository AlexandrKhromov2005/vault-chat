# Retrofit, OkHttp and kotlinx.serialization ship their own consumer rules.

# WebRTC and jni_zero resolve Java entry points from native code by their original names.
-keep class org.webrtc.** { *; }
-keep class org.jni_zero.** { *; }
-dontwarn org.jni_zero.JniZeroJni

# UniFFI and JNA resolve native entry points and structures by name.
-keep class uniffi.vault_e2ee.** { *; }
-keep class com.sun.jna.** { *; }

# JNA's optional desktop AWT bridge (com.sun.jna.Native and Native$AWT)
# references these java.awt classes. Android has no java.awt and neither
# the app nor the generated UniFFI bindings use AWT, so this desktop path is
# never selected. Do not suppress any other missing-class warnings.
-dontwarn java.awt.Component
-dontwarn java.awt.GraphicsEnvironment
-dontwarn java.awt.HeadlessException
-dontwarn java.awt.Window
