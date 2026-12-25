# Preserve UniFFI / JNA bindings and Kotlinx serialization
-keep class uniffi.** { *; }
-keep class com.sun.jna.** { *; }
-keep class com.yubico.yubikit.** { *; }
-keep class org.eclipse.jgit.** { *; }
-keep class org.apache.sshd.** { *; }
-dontwarn org.apache.sshd.**
-dontwarn org.ietf.jgss.**
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
