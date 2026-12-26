# Preserve UniFFI / JNA bindings and Kotlinx serialization
-keep class uniffi.** { *; }
-keep class com.sun.jna.** { *; }
-keep class com.yubico.yubikit.** { *; }
-keep class org.eclipse.jgit.** { *; }
-keep class org.apache.sshd.** { *; }
-dontwarn org.apache.sshd.**
-dontwarn org.eclipse.jgit.**
-dontwarn org.ietf.jgss.**
-dontwarn javax.management.**
-dontwarn java.lang.management.**
-dontwarn javax.security.auth.**
-dontwarn org.bouncycastle.**
-dontwarn net.i2p.**
-dontwarn com.jcraft.**
-dontwarn org.slf4j.**
-dontwarn edu.umd.cs.findbugs.annotations.**
-dontwarn java.awt.**
-dontwarn javax.swing.**
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# CameraX QR scanner
-keep class androidx.camera.camera2.Camera2Config$DefaultProvider { *; }
-keep interface androidx.camera.core.CameraXConfig$Provider { *; }
-keep class androidx.camera.core.impl.MetadataHolderService { *; }
-keep class androidx.camera.view.PreviewView { *; }
