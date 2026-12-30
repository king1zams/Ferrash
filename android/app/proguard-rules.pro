# Aturan ProGuard / R8 untuk Ferrash Android
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# Pertahankan nama kelas coroutine dan ViewModel yang diinstansiasi secara reflektif
-keep class * extends androidx.lifecycle.ViewModel {
    public <init>(...);
}
-keep class * extends androidx.lifecycle.AndroidViewModel {
    public <init>(...);
}

# Pertahankan enum protokol yang digunakan pada serialisasi
-keepclassmembers enum com.ferrash.app.domain.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
