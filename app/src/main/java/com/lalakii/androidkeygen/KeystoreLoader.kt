package com.lalakii.androidkeygen

import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.InputStream
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Security
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.spec.PKCS8EncodedKeySpec

/**
 * 统一的证书库读取器:同时支持 PKCS12(.p12/.pfx/新版 .jks)和传统 JKS。
 * Android 没有内置 JKS 支持,所以这里手工解析 JKS,再装进内存中的 PKCS12 KeyStore,
 * 其余代码无需区分格式。
 */
object KeystoreLoader {

    private const val JKS_MAGIC = 0xFEEDFEED.toInt()
    private const val JCEKS_MAGIC = 0xCECECECE.toInt()

    private fun ensureProvider() {
        val current = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME)
        if (current == null || current.javaClass != BouncyCastleProvider::class.java) {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }

    /**
     * @param keyPassword 仅 JKS 且 decryptKeys=true 时使用,null 表示与证书库密码相同
     * @param decryptKeys false 时只读取证书(查看证书、列别名),不解密私钥
     * @throws Exception 失败时抛出,message 为可直接展示的原因
     */
    fun load(
        input: InputStream,
        storePassword: String,
        keyPassword: String? = null,
        decryptKeys: Boolean = false
    ): KeyStore {
        ensureProvider()
        val bytes = input.readBytes()
        if (bytes.size >= 4) {
            val magic = ((bytes[0].toInt() and 0xFF) shl 24) or
                ((bytes[1].toInt() and 0xFF) shl 16) or
                ((bytes[2].toInt() and 0xFF) shl 8) or
                (bytes[3].toInt() and 0xFF)
            if (magic == JCEKS_MAGIC) {
                throw IllegalArgumentException("暂不支持 JCEKS 格式,请先转换为 PKCS12")
            }
            if (magic == JKS_MAGIC) {
                return loadJks(bytes, storePassword, keyPassword ?: storePassword, decryptKeys)
            }
        }
        val keyStore = KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME)
        keyStore.load(ByteArrayInputStream(bytes), storePassword.toCharArray())
        return keyStore
    }

    private fun utf16be(s: String): ByteArray {
        val out = ByteArray(s.length * 2)
        for (i in s.indices) {
            out[i * 2] = (s[i].code shr 8).toByte()
            out[i * 2 + 1] = s[i].code.toByte()
        }
        return out
    }

    private fun loadJks(
        bytes: ByteArray,
        storePassword: String,
        keyPassword: String,
        decryptKeys: Boolean
    ): KeyStore {
        if (bytes.size < 32) throw IllegalArgumentException("JKS 文件已损坏")

        // 完整性校验:SHA1(密码 + "Mighty Aphrodite" + 正文)
        val md = MessageDigest.getInstance("SHA-1")
        md.update(utf16be(storePassword))
        md.update("Mighty Aphrodite".toByteArray(Charsets.UTF_8))
        md.update(bytes, 0, bytes.size - 20)
        val expected = md.digest()
        val actual = bytes.copyOfRange(bytes.size - 20, bytes.size)
        if (!MessageDigest.isEqual(expected, actual)) {
            throw IllegalArgumentException("证书密码错误,或文件已损坏")
        }

        val din = DataInputStream(ByteArrayInputStream(bytes, 0, bytes.size - 20))
        din.readInt() // magic
        val version = din.readInt()
        if (version != 1 && version != 2) throw IllegalArgumentException("不支持的 JKS 版本: $version")
        val count = din.readInt()

        val cf = CertificateFactory.getInstance("X.509")
        val result = KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME)
        result.load(null, null)

        repeat(count) {
            val tag = din.readInt()
            val alias = din.readUTF()
            din.readLong() // 创建时间
            when (tag) {
                1 -> {
                    val encrypted = ByteArray(din.readInt())
                    din.readFully(encrypted)
                    val chainLen = din.readInt()
                    val chain = ArrayList<Certificate>()
                    repeat(chainLen) { chain.add(readCert(din, version, cf)) }
                    if (chain.isEmpty()) return@repeat
                    if (decryptKeys) {
                        val key = decryptKey(encrypted, keyPassword)
                        result.setKeyEntry(alias, key, keyPassword.toCharArray(), chain.toTypedArray())
                    } else {
                        result.setCertificateEntry(alias, chain[0])
                    }
                }

                2 -> result.setCertificateEntry(alias, readCert(din, version, cf))
                else -> throw IllegalArgumentException("JKS 文件中有未知条目类型: $tag")
            }
        }
        return result
    }

    private fun readCert(din: DataInputStream, version: Int, cf: CertificateFactory): Certificate {
        if (version == 2) din.readUTF() // 证书类型,如 "X.509"
        val data = ByteArray(din.readInt())
        din.readFully(data)
        return cf.generateCertificate(ByteArrayInputStream(data))
    }

    /** 还原 Sun JKS 私钥保护算法(SHA1 流密码),返回 PKCS#8 私钥 */
    private fun decryptKey(encoded: ByteArray, password: String): PrivateKey {
        val data = EncryptedPrivateKeyInfo.getInstance(encoded).encryptedData
        if (data.size <= 40) throw IllegalArgumentException("JKS 私钥数据已损坏")
        val encLen = data.size - 40
        val salt = data.copyOfRange(0, 20)
        val cipher = data.copyOfRange(20, 20 + encLen)
        val check = data.copyOfRange(20 + encLen, data.size)

        val pwd = utf16be(password)
        val md = MessageDigest.getInstance("SHA-1")
        val plain = ByteArray(encLen)
        var digest = salt
        var pos = 0
        while (pos < encLen) {
            md.update(pwd)
            md.update(digest)
            digest = md.digest()
            val n = minOf(20, encLen - pos)
            for (j in 0 until n) {
                plain[pos + j] = (cipher[pos + j].toInt() xor digest[j].toInt()).toByte()
            }
            pos += n
        }
        md.update(pwd)
        md.update(plain)
        if (!MessageDigest.isEqual(md.digest(), check)) {
            throw IllegalArgumentException("密钥密码错误")
        }

        val spec = PKCS8EncodedKeySpec(plain)
        for (algo in listOf("RSA", "EC", "DSA")) {
            try {
                return KeyFactory.getInstance(algo, BouncyCastleProvider.PROVIDER_NAME).generatePrivate(spec)
            } catch (_: Exception) {
            }
        }
        throw IllegalArgumentException("无法识别 JKS 中的私钥类型")
    }
}
