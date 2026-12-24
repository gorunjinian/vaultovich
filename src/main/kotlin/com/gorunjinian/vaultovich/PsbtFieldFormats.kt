package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.silentpayments.Bip374Fields
import com.gorunjinian.vaultovich.silentpayments.DleqProof

/**
 * The formats of the registered fields that the reader keeps in `unknown` (BIP-371, BIP-373, BIP-375 and BIP-376). BIP-174: "If
 * any key or value does not match the specified format for that type, the PSBT must be considered invalid". Types that aren't
 * listed here are passed through as they are. The reader checks separately that types without key data have none.
 */
internal object PsbtFieldFormats {
    private const val PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS: Byte = 0x1a
    private const val PSBT_IN_MUSIG2_PUB_NONCE: Byte = 0x1b
    private const val PSBT_IN_MUSIG2_PARTIAL_SIG: Byte = 0x1c
    private const val PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS: Byte = 0x08

    /** BIP-341: a control block is a leaf version, an internal key and a merkle path of at most 128 hashes. */
    private const val MAX_MERKLE_PATH_LENGTH = 128

    /** A field's name, and whether the given key data and value match its format. */
    class Format(val name: String, val matches: (ByteVector, ByteVector) -> Boolean)

    val global: Map<Byte, Format> = mapOf(
        Bip374Fields.PSBT_GLOBAL_SP_ECDH_SHARE to Format("PSBT_GLOBAL_SP_ECDH_SHARE") { key, value -> isPublicKey(key) && isPublicKey(value) },
        Bip374Fields.PSBT_GLOBAL_SP_DLEQ to Format("PSBT_GLOBAL_SP_DLEQ") { key, value -> isPublicKey(key) && value.size() == DleqProof.PROOF_LENGTH },
    )

    val input: Map<Byte, Format> = mapOf(
        Bip371Fields.PSBT_IN_TAP_SCRIPT_SIG to Format("PSBT_IN_TAP_SCRIPT_SIG") { key, value -> key.size() == 64 && value.size() in 64..65 },
        Bip371Fields.PSBT_IN_TAP_LEAF_SCRIPT to Format("PSBT_IN_TAP_LEAF_SCRIPT") { key, value -> isControlBlock(key) && !value.isEmpty() },
        Bip371Fields.PSBT_IN_TAP_MERKLE_ROOT to Format("PSBT_IN_TAP_MERKLE_ROOT") { _, value -> value.size() == 32 },
        PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS to Format("PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS") { key, value -> isPublicKey(key) && arePublicKeys(value) },
        PSBT_IN_MUSIG2_PUB_NONCE to Format("PSBT_IN_MUSIG2_PUB_NONCE") { key, value -> isMusig2Signer(key) && value.size() == 66 },
        PSBT_IN_MUSIG2_PARTIAL_SIG to Format("PSBT_IN_MUSIG2_PARTIAL_SIG") { key, value -> isMusig2Signer(key) && value.size() == 32 },
        Bip374Fields.PSBT_IN_SP_ECDH_SHARE to Format("PSBT_IN_SP_ECDH_SHARE") { key, value -> isPublicKey(key) && isPublicKey(value) },
        Bip374Fields.PSBT_IN_SP_DLEQ to Format("PSBT_IN_SP_DLEQ") { key, value -> isPublicKey(key) && value.size() == DleqProof.PROOF_LENGTH },
        Bip374Fields.PSBT_IN_SP_SPEND_BIP32_DERIVATION to Format("PSBT_IN_SP_SPEND_BIP32_DERIVATION") { key, value -> isPublicKey(key) && isDerivationPath(value) },
        Bip374Fields.PSBT_IN_SP_TWEAK to Format("PSBT_IN_SP_TWEAK") { _, value -> value.size() == 32 },
    )

    val output: Map<Byte, Format> = mapOf(
        PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS to Format("PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS") { key, value -> isPublicKey(key) && arePublicKeys(value) },
        Bip374Fields.PSBT_OUT_SP_V0_INFO to Format("PSBT_OUT_SP_V0_INFO") { _, value -> value.size() == 66 && arePublicKeys(value) },
        Bip374Fields.PSBT_OUT_SP_V0_LABEL to Format("PSBT_OUT_SP_V0_LABEL") { _, value -> value.size() == 4 },
    )

    /** What is wrong with the first of [entries] that doesn't match its format in [formats], or null. */
    fun firstViolation(entries: List<DataEntry>, formats: Map<Byte, Format>): String? = entries.firstNotNullOfOrNull { entry ->
        formats[entry.key[0]]?.takeIf { !it.matches(entry.key.drop(1), entry.value) }?.let { "${it.name} has an invalid key or value" }
    }

    /** A master key fingerprint and child indexes, of 4 bytes each. */
    fun isDerivationPath(value: ByteVector): Boolean = value.size() >= 4 && value.size() % 4 == 0

    /** A compressed key that is a point on the curve. */
    private fun isPublicKey(data: ByteVector): Boolean = data.toByteArray().let { Crypto.isPubKeyCompressed(it) && Crypto.isPubKeyValid(it) }

    private fun arePublicKeys(data: ByteVector): Boolean = data.size() % 33 == 0 && (0 until data.size() / 33).all { isPublicKey(data.slice(33 * it, 33 * (it + 1))) }

    /** BIP-373: a participant's key, the aggregate key, and the leaf hash for a script path. */
    private fun isMusig2Signer(key: ByteVector): Boolean = (key.size() == 66 || key.size() == 98) && arePublicKeys(key.take(66))

    private fun isControlBlock(data: ByteVector): Boolean =
        data.size() >= 33 && (data.size() - 33) % 32 == 0 && (data.size() - 33) / 32 <= MAX_MERKLE_PATH_LENGTH
}
