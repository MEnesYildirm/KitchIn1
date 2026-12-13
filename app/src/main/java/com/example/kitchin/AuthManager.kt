package com.example.kitchin

import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseAuthInvalidCredentialsException
import com.google.firebase.auth.FirebaseAuthInvalidUserException
import com.google.firebase.auth.FirebaseAuthUserCollisionException
import com.google.firebase.auth.FirebaseAuthWeakPasswordException
import com.google.firebase.firestore.FirebaseFirestore

class AuthManager {
    private val auth = FirebaseAuth.getInstance()
    private val db = FirebaseFirestore.getInstance()

    private fun kullaniciProfiliniHazirla(
        uid: String,
        email: String,
        ad: String,
        onResult: (Boolean, String?) -> Unit
    ) {
        val userRef = db.collection("Users").document(uid)

        userRef.get()
            .addOnSuccessListener { snapshot ->
                // Var olan profilin ev bağlantısını ve diğer bilgilerini koru.
                if (snapshot.exists()) {
                    onResult(true, null)
                    return@addOnSuccessListener
                }

                val yeniProfil = mapOf(
                    "userId" to uid,
                    "ad" to ad,
                    "email" to email,
                    "evId" to ""
                )

                userRef.set(yeniProfil)
                    .addOnSuccessListener { onResult(true, null) }
                    .addOnFailureListener { error ->
                        onResult(false, "Users kaydı oluşturulamadı: ${error.localizedMessage}")
                    }
            }
            .addOnFailureListener { error ->
                onResult(false, "Kullanıcı profili kontrol edilemedi: ${error.localizedMessage}")
            }
    }

    // Şu an giriş yapmış kullanıcının ID'sini döndürür (yoksa null)
    fun aktifKullaniciId(): String? = auth.currentUser?.uid

    // Kullanıcı giriş yapmış mı kontrolü
    fun girisYapilmisMi(): Boolean = auth.currentUser != null

    // Yeni kullanıcı kaydı + Firestore Users koleksiyonuna kayıt
    fun kayitOl(
        ad: String,
        email: String,
        sifre: String,
        onResult: (Boolean, String?) -> Unit
    ) {
        val temizAd = ad.trim()
        val temizEmail = email.trim()

        if (temizAd.isEmpty()) {
            onResult(false, "Lütfen adınızı girin.")
            return
        }
        if (temizEmail.isEmpty() || sifre.length < 6) {
            onResult(false, "Geçerli bir e-posta ve en az 6 karakterli şifre girin.")
            return
        }

        auth.createUserWithEmailAndPassword(temizEmail, sifre)
            .addOnCompleteListener { task ->
                if (task.isSuccessful) {
                    val uid = auth.currentUser?.uid
                    if (uid == null) {
                        onResult(false, "Kullanıcı ID alınamadı.")
                        return@addOnCompleteListener
                    }

                    kullaniciProfiliniHazirla(
                        uid = uid,
                        email = temizEmail,
                        ad = temizAd
                    ) { success, message ->
                        if (success) {
                            onResult(true, uid)
                        } else {
                            onResult(
                                false,
                                "Hesap oluşturuldu ancak kullanıcı profili tamamlanamadı: $message. Aynı e-posta ile tekrar kayıt olmak yerine giriş yapmayı deneyebilirsin."
                            )
                        }
                    }
                } else {
                    val message = when (task.exception) {
                        is FirebaseAuthUserCollisionException ->
                            "Bu e-posta adresi zaten kayıtlı. Giriş yapabilir veya başka bir e-posta deneyebilirsin."
                        is FirebaseAuthWeakPasswordException ->
                            "Şifren en az 6 karakter olmalı."
                        is FirebaseAuthInvalidCredentialsException ->
                            "E-posta adresini kontrol edip tekrar dene."
                        else -> task.exception?.localizedMessage ?: "Kayıt sırasında bir sorun oluştu. Tekrar deneyebilirsin."
                    }
                    onResult(false, message)
                }
            }
    }

    // Mevcut kullanıcı girişi
    fun girisYap(
        email: String,
        sifre: String,
        onResult: (Boolean, String?) -> Unit
    ) {
        val temizEmail = email.trim()
        if (temizEmail.isEmpty() || sifre.isEmpty()) {
            onResult(false, "E-posta ve şifre boş bırakılamaz.")
            return
        }

        auth.signInWithEmailAndPassword(temizEmail, sifre)
            .addOnCompleteListener { task ->
                if (task.isSuccessful) {
                    val firebaseUser = auth.currentUser
                    if (firebaseUser == null) {
                        onResult(false, "Kullanıcı bilgisi alınamadı.")
                        return@addOnCompleteListener
                    }

                    val kullaniciEmail = firebaseUser.email ?: temizEmail
                    val kullaniciAdi = firebaseUser.displayName
                        ?: kullaniciEmail.substringBefore("@")

                    kullaniciProfiliniHazirla(
                        uid = firebaseUser.uid,
                        email = kullaniciEmail,
                        ad = kullaniciAdi
                    ) { success, message ->
                        if (success) {
                            onResult(true, firebaseUser.uid)
                        } else {
                            onResult(false, message)
                        }
                    }
                } else {
                    val message = when (task.exception) {
                        is FirebaseAuthInvalidCredentialsException,
                        is FirebaseAuthInvalidUserException ->
                            "E-posta veya şifre hatalı. Bilgilerini kontrol edip tekrar dene."
                        else -> task.exception?.localizedMessage ?: "Giriş sırasında bir sorun oluştu. Tekrar deneyebilirsin."
                    }
                    onResult(false, message)
                }
            }
    }

    // Aktif kullanıcının Firestore'daki bilgilerini (ad, evId vb.) getirir
    fun kullaniciBilgisiniGetir(onResult: (User?) -> Unit) {
        val uid = auth.currentUser?.uid
        if (uid == null) {
            onResult(null)
            return
        }

        db.collection("Users").document(uid)
            .get()
            .addOnSuccessListener { snapshot ->
                onResult(snapshot.toObject(User::class.java))
            }
            .addOnFailureListener {
                onResult(null)
            }
    }

    // Çıkış yap
    fun cikisYap() {
        auth.signOut()
    }
}
