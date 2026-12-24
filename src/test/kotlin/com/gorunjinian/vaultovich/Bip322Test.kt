package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.utils.Either
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.util.Base64

class Bip322Test {

    private val chain = Block.LivenetGenesisBlock.hash
    private val key = PrivateKey(ByteVector32("0101010101010101010101010101010101010101010101010101010101010101"))
    private val message = "Hello World"
    private val p2wpkh = Bitcoin.computeP2WpkhAddress(key.publicKey(), chain)
    private val p2tr = Bitcoin.computeBIP86Address(key.xOnlyPublicKey(), chain)

    /** The output of the virtual `to_spend` transaction for [address], and the `to_sign` transaction that spends it. */
    private fun toSign(address: String): Pair<TxOut, Transaction> {
        val script = ByteVector(Script.write((Bitcoin.addressToPublicKeyScript(chain, address) as Either.Right).value))
        val toSpend = Bip322.toSpend(script, message)
        return toSpend.txOut[0] to Bip322.toSign(toSpend)
    }

    private fun verify(address: String, vararg witness: ByteVector) =
        Bip322.verifySimple(address, message, Bip322.encodeSimpleSignature(ScriptWitness(witness.toList())), chain)

    @Test
    fun acceptsTheSimpleVectorsOfTheBip() {
        // The P2WPKH and P2TR ones of bips/bip-0322/basic-test-vectors.json and generated-test-vectors.json.
        val vectors = listOf(
            Triple("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l", "", "smpAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI="),
            Triple("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l", "", "smpAkgwRQIhAPkJ1Q4oYS0htvyuSFHLxRQpFAY56b70UvE7Dxazen0ZAiAtZfFz1S6T6I23MWI2lK/pcNTWncuyL8UL+oMdydVgzAEhAsfxIAMZZEKUPYWI4BruhAQjzFT8FSFSajuFwrDL1Yhy"),
            Triple("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l", "Hello World", "smpAkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI="),
            Triple("bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l", "Hello World", "smpAkgwRQIhAOzyynlqt93lOKJr+wmmxIens//zPzl9tqIOua93wO6MAiBi5n5EyAcPScOjf1lAqIUIQtr3zKNeavYabHyR8eGhowEhAsfxIAMZZEKUPYWI4BruhAQjzFT8FSFSajuFwrDL1Yhy"),
            Triple("bc1pss0zhytly75awhm6x2hhvd5lnzv3vssgrf9axfheq8ldyzn88ges79fler", "No prefix fallback", "AUCJYOwOjxYAvatTAGYaVlNXBVyFuc4MwNQkOuK2tl8xhfKDONd0NjfYyNSYcRqeCp8hsAnCEPHAVEkO9h6vbQ/R"),
            Triple("bc1qqthe0hz8klx90e7stf6shclhsvqd5ly96pn53v", "2V6TUTMSH4VQ3Z7WZWKYD7DFNH", "smpAkgwRQIhALC6hdfxNy1n45d7UXSskRBdfZW0Al259E1kDMpipdYkAiAJPfZqb+WurZuf1apU5xeE6Igui9dvt5tihQLDvxlY1AEhAqbnruyo677ktQjio7XOchO3w51Dh9AbRVngha5jtNfT"),
            Triple("bc1pcquvhrqv0q68t4m0hfq6tpn006qrskyc7yrqnp2uyrf2emg3wynsdjyk38", "PURVOQ544B6HUATVBJZN5EZJUU", "smpAUB6B2Rbupzua8LTQIF06516wzl+cwKy1be8RgoiW0riyXdKwe6GTz/5Hnb37m67pJwIKCh+D5jDueG6KpvYpmu8"),
        )
        for ((address, message, signature) in vectors) assertTrue(signature, Bip322.verifySimple(address, message, signature, chain))
    }

    @Test
    fun nothingMayFollowTheWitness() {
        // BIP-322: a simple signature is "a witness stack, consensus encoded as a vector of vectors of bytes, and base64-encoded".
        for (address in listOf(p2wpkh, p2tr)) {
            val signature = Bip322.signSimple(address, message, key, chain)
            assertTrue(Bip322.verifySimple(address, message, signature, chain))
            val witness = Base64.getDecoder().decode(signature.removePrefix(Bip322.SIMPLE_PREFIX))
            for (extra in listOf("00", "010203", "ff".repeat(100))) {
                val longer = Base64.getEncoder().encodeToString(witness + ByteVector(extra).toByteArray())
                for (prefix in listOf("", Bip322.SIMPLE_PREFIX)) {
                    assertFalse("$address, $extra", Bip322.verifySimple(address, message, prefix + longer, chain))
                }
            }
        }
    }

    @Test
    fun ecdsaSignaturesMustBeStrictDerWithLowS() {
        // BIP-322: "valid ECDSA signatures must be strictly DER-encoded and have a low-S value".
        val (_, toSign) = toSign(p2wpkh)
        val hash = toSign.hashForSigning(0, Script.pay2pkh(key.publicKey()), SigHash.SIGHASH_ALL, Satoshi(0), SigVersion.SIGVERSION_WITNESS_V0)
        val signature = Crypto.sign(hash, key)
        val r = BigInteger(1, signature.take(32).toByteArray()).toByteArray()
        val s = BigInteger(1, signature.drop(32).toByteArray())
        val order = BigInteger("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
        fun der(r: ByteArray, s: ByteArray) =
            byteArrayOf(0x30, (4 + r.size + s.size).toByte(), 2, r.size.toByte()) + r + byteArrayOf(2, s.size.toByte()) + s
        fun verify(der: ByteArray) = verify(p2wpkh, ByteVector(der + SigHash.SIGHASH_ALL.toByte()), key.publicKey().value)

        assertTrue(verify(der(r, s.toByteArray())))
        assertFalse("high S", verify(der(r, order.subtract(s).toByteArray())))
        assertFalse("padded R", verify(der(byteArrayOf(0) + r, s.toByteArray())))
        assertFalse("padded S", verify(der(r, byteArrayOf(0) + s.toByteArray())))
        assertFalse("bytes after S", verify(der(r, s.toByteArray()) + ByteArray(5)))
    }

    @Test
    fun onlySighashAllIsAllowedOrDefaultForTaproot() {
        // BIP-322: "All signatures MUST use the SIGHASH_ALL flag, unless the output type supports SIGHASH_DEFAULT". Each
        // signature here is valid for the type it states.
        val types = listOf(0x01, 0x02, 0x03, 0x81, 0x82, 0x83)
        val (_, wpkhTx) = toSign(p2wpkh)
        val ecdsa = (types + listOf(0x00, 0x04)).filter { type ->
            val hash = wpkhTx.hashForSigning(0, Script.pay2pkh(key.publicKey()), type, Satoshi(0), SigVersion.SIGVERSION_WITNESS_V0)
            verify(p2wpkh, Crypto.compact2der(Crypto.sign(hash, key)).concat(type.toByte()), key.publicKey().value)
        }
        assertEquals(listOf(SigHash.SIGHASH_ALL), ecdsa)

        val (output, trTx) = toSign(p2tr)
        fun schnorr(type: Int): ByteVector = Crypto.signSchnorr(trTx.hashForSigningTaprootKeyPath(0, listOf(output), type), key, Crypto.TaprootTweak.NoScriptTweak)
        assertEquals(listOf(SigHash.SIGHASH_ALL), types.filter { verify(p2tr, schnorr(it).concat(it.toByte())) })
        assertTrue(verify(p2tr, schnorr(SigHash.SIGHASH_DEFAULT)))
        assertFalse("explicit SIGHASH_DEFAULT", verify(p2tr, schnorr(SigHash.SIGHASH_DEFAULT).concat(0.toByte())))
    }
}
