# Keep JGit and Apache MINA SSHD service providers
-keep class org.eclipse.jgit.** { *; }
-keep class org.apache.sshd.** { *; }
-dontwarn org.apache.sshd.**
-dontwarn org.ietf.jgss.**
