package com.gorunjinian.vaultovich.silentpayments

import com.gorunjinian.vaultovich.ByteVector
import com.gorunjinian.vaultovich.ByteVector32
import com.gorunjinian.vaultovich.DataEntry
import com.gorunjinian.vaultovich.Global
import com.gorunjinian.vaultovich.Input
import com.gorunjinian.vaultovich.Output
import com.gorunjinian.vaultovich.Psbt
import com.gorunjinian.vaultovich.PublicKey
import com.gorunjinian.vaultovich.byteVector32
import com.gorunjinian.vaultovich.crypto.Pack

/**
 * BIP-374/BIP-375/BIP-376 PSBT field plumbing for silent payments.
 *
 * Field codes are the ones registered in the BIP-174 type registry: BIP-375 defines 0x07/0x08,
 * 0x1d/0x1e and the output fields 0x09/0x0a for sending, BIP-376 defines the input fields 0x1f/0x20
 * for spending what was received. Wire formats match drongo so we are interoperable with Sparrow.
 * Both BIPs: every one of these fields "requires exclusion" in PSBT v0 and is only allowed in v2.
 *
 * The per-output and per-input fields are authored by the watching wallet (Sparrow or
 * equivalent); we consume them, derive/sign, and round-trip them untouched. The **global** ECDH
 * share and DLEQ proof are the one exception: BIP-375 requires the *signer* to author them so the
 * watching wallet can verify the derived output scripts, so the consuming signer writes
 * them via the entry builders below. All of these ride the PSBT `unknown` store: the
 * [Psbt][com.gorunjinian.vaultovich.Psbt] reader routes any key whose type byte is
 * not in its known set into `unknown`, and the writer re-emits `unknown` verbatim in read order,
 * so no new serialization path is needed.
 */
object Bip374Fields {
    // ---- Global fields (authored by us, the signer, per BIP-375) ----

    /**
     * `PSBT_GLOBAL_SP_ECDH_SHARE`: keyed by `ser_P(B_scan)`, value = 33 bytes — `ser_P(a·B_scan)`
     * where `a` is the sum of the (parity-adjusted) eligible input private keys. Note this is the
     * raw curve point: no `input_hash` factor (the verifier applies it) and no hashing.
     */
    const val PSBT_GLOBAL_SP_ECDH_SHARE: Byte = 0x07

    /** `PSBT_GLOBAL_SP_DLEQ`: keyed by `ser_P(B_scan)`, value = 64 bytes — a BIP-374 DLEQ proof. */
    const val PSBT_GLOBAL_SP_DLEQ: Byte = 0x08

    // ---- Per-input fields (BIP-375): one signer's share for the inputs it holds keys for ----

    /** `PSBT_IN_SP_ECDH_SHARE`: keyed by `ser_P(B_scan)`, value = 33 bytes — `ser_P(a_i·B_scan)` for this input's key. */
    const val PSBT_IN_SP_ECDH_SHARE: Byte = 0x1d

    /** `PSBT_IN_SP_DLEQ`: keyed by `ser_P(B_scan)`, value = 64 bytes — BIP-374 proof over this input's public key. */
    const val PSBT_IN_SP_DLEQ: Byte = 0x1e

    // ---- Per-output fields (consumed by Story A: sending to an SP recipient) ----

    /** `PSBT_OUT_SP_V0_INFO`: 66 bytes — `ser_P(B_scan) (33)` ‖ `ser_P(B_spend) (33)`. */
    const val PSBT_OUT_SP_V0_INFO: Byte = 0x09

    /** `PSBT_OUT_SP_V0_LABEL`: 4 bytes — little-endian uint32 label index `m`. */
    const val PSBT_OUT_SP_V0_LABEL: Byte = 0x0a

    // ---- Per-input fields (BIP-376, consumed by Story B: spending a received SP output) ----

    /** `PSBT_IN_SP_TWEAK`: 32 bytes — scalar `t_k` (or `t_k + label_tweak` mod n for labelled receives). */
    const val PSBT_IN_SP_TWEAK: Byte = 0x20

    /**
     * `PSBT_IN_SP_SPEND_BIP32_DERIVATION`: keyed by the 33-byte spend pubkey, value = BIP-32 derivation, which may
     * be a zero fingerprint with no path to keep it private. Preserved as an unknown entry; the signer compares its
     * key only, and there is no typed accessor for the derivation yet.
     */
    const val PSBT_IN_SP_SPEND_BIP32_DERIVATION: Byte = 0x1f

    private const val SP_INFO_LENGTH = 66

    /**
     * Parse a `PSBT_OUT_SP_V0_INFO` value into a v0 [SilentPaymentAddress] (scan + spend pubkeys).
     * @throws IllegalArgumentException if the value is not 66 bytes or the pubkeys are invalid.
     */
    fun parseSilentPaymentInfo(value: ByteVector): SilentPaymentAddress {
        require(value.size() == SP_INFO_LENGTH) {
            "PSBT_OUT_SP_V0_INFO must be $SP_INFO_LENGTH bytes, got ${value.size()}"
        }
        val bytes = value.toByteArray()
        val scan = PublicKey(bytes.copyOfRange(0, 33))
        val spend = PublicKey(bytes.copyOfRange(33, SP_INFO_LENGTH))
        require(scan.isValid() && spend.isValid()) { "PSBT_OUT_SP_V0_INFO contains an invalid public key" }
        return SilentPaymentAddress(scan, spend, version = 0)
    }

    /** Parse a `PSBT_OUT_SP_V0_LABEL` value: a little-endian uint32, returned as an unsigned [Long]. */
    fun parseSilentPaymentLabel(value: ByteVector): Long {
        require(value.size() == 4) { "PSBT_OUT_SP_V0_LABEL must be 4 bytes, got ${value.size()}" }
        return Pack.int32LE(value.toByteArray()).toUInt().toLong()
    }

    /** Parse a `PSBT_IN_SP_TWEAK` value: a 32-byte scalar. */
    fun parseSilentPaymentTweak(value: ByteVector): ByteVector32 {
        require(value.size() == 32) { "PSBT_IN_SP_TWEAK must be 32 bytes, got ${value.size()}" }
        return value.toByteArray().byteVector32()
    }

    /** Build a `PSBT_GLOBAL_SP_ECDH_SHARE` entry for [scanKey]: `0x07 ‖ ser_P(B_scan)` → `ser_P(a·B_scan)`. */
    fun globalEcdhShareEntry(scanKey: PublicKey, ecdhShare: PublicKey): DataEntry =
        DataEntry(ByteVector(byteArrayOf(PSBT_GLOBAL_SP_ECDH_SHARE) + scanKey.value.toByteArray()), ecdhShare.value)

    /** Build a `PSBT_GLOBAL_SP_DLEQ` entry for [scanKey]: `0x08 ‖ ser_P(B_scan)` → 64-byte proof. */
    fun globalDleqProofEntry(scanKey: PublicKey, proof: ByteArray): DataEntry {
        require(proof.size == DleqProof.PROOF_LENGTH) { "DLEQ proof must be ${DleqProof.PROOF_LENGTH} bytes, got ${proof.size}" }
        return DataEntry(ByteVector(byteArrayOf(PSBT_GLOBAL_SP_DLEQ) + scanKey.value.toByteArray()), ByteVector(proof))
    }

    /** Build a `PSBT_IN_SP_ECDH_SHARE` entry for [scanKey]: `0x1d ‖ ser_P(B_scan)` → `ser_P(a_i·B_scan)`. */
    fun inputEcdhShareEntry(scanKey: PublicKey, ecdhShare: PublicKey): DataEntry =
        DataEntry(ByteVector(byteArrayOf(PSBT_IN_SP_ECDH_SHARE) + scanKey.value.toByteArray()), ecdhShare.value)

    /** Build a `PSBT_IN_SP_DLEQ` entry for [scanKey]: `0x1e ‖ ser_P(B_scan)` → 64-byte proof. */
    fun inputDleqProofEntry(scanKey: PublicKey, proof: ByteArray): DataEntry {
        require(proof.size == DleqProof.PROOF_LENGTH) { "DLEQ proof must be ${DleqProof.PROOF_LENGTH} bytes, got ${proof.size}" }
        return DataEntry(ByteVector(byteArrayOf(PSBT_IN_SP_DLEQ) + scanKey.value.toByteArray()), ByteVector(proof))
    }

    /** True if [entry] is a global SP ECDH share or DLEQ proof (`0x07`/`0x08` keyed by a scan key). */
    fun isGlobalSilentPaymentProofEntry(entry: DataEntry): Boolean =
        entry.key.size() == 34 && (entry.key[0] == PSBT_GLOBAL_SP_ECDH_SHARE || entry.key[0] == PSBT_GLOBAL_SP_DLEQ)

    /** True if [entry] is any BIP-375 / registry silent-payment global field. */
    fun isGlobalSilentPaymentEntry(entry: DataEntry): Boolean = isGlobalSilentPaymentProofEntry(entry)

    /** True if [entry] is any silent-payment per-input field (`0x1d`, `0x1e`, `0x1f`, `0x20`). */
    fun isInputSilentPaymentEntry(entry: DataEntry): Boolean = when (entry.key.size()) {
        1 -> entry.key[0] == PSBT_IN_SP_TWEAK
        34 -> entry.key[0] == PSBT_IN_SP_ECDH_SHARE || entry.key[0] == PSBT_IN_SP_DLEQ || entry.key[0] == PSBT_IN_SP_SPEND_BIP32_DERIVATION
        else -> false
    }

    /**
     * True if [entry] is one of the BIP-376 input fields (`0x1f`, `0x20`), which only the signer needs and which tie the
     * spent output to the wallet's spend key. Goes by the type alone, so that a malformed entry counts too.
     */
    internal fun isInputSpendingEntry(entry: DataEntry): Boolean =
        entry.key[0] == PSBT_IN_SP_TWEAK || entry.key[0] == PSBT_IN_SP_SPEND_BIP32_DERIVATION

    /** True if [entry] is a silent-payment per-output field (`0x09`, `0x0a`). */
    fun isOutputSilentPaymentEntry(entry: DataEntry): Boolean =
        entry.key.size() == 1 && (entry.key[0] == PSBT_OUT_SP_V0_INFO || entry.key[0] == PSBT_OUT_SP_V0_LABEL)
}

/** True if this output carries `PSBT_OUT_SP_V0_INFO` (without parsing it). */
val Output.isSilentPaymentOutput: Boolean
    get() = unknown.any { it.key.size() == 1 && it.key[0] == Bip374Fields.PSBT_OUT_SP_V0_INFO }

/** True if any output pays a silent-payment recipient, which triggers the BIP-375 signer rules. */
val Psbt.hasSilentPaymentOutputs: Boolean
    get() = outputs.any { it.isSilentPaymentOutput }

/** True if any silent-payment field is present anywhere; such a PSBT must be version 2 (BIP-375, BIP-376). */
val Psbt.hasSilentPaymentFields: Boolean
    get() = global.unknown.any(Bip374Fields::isGlobalSilentPaymentEntry) ||
        inputs.any { i -> i.unknown.any(Bip374Fields::isInputSilentPaymentEntry) } ||
        outputs.any { o -> o.unknown.any(Bip374Fields::isOutputSilentPaymentEntry) }

/** The per-input SP ECDH shares (`PSBT_IN_SP_ECDH_SHARE`), keyed by scan key. */
val Input.silentPaymentEcdhShares: Map<PublicKey, PublicKey>
    get() = unknown.filter { it.key.size() == 34 && it.key[0] == Bip374Fields.PSBT_IN_SP_ECDH_SHARE }
        .associate { PublicKey(it.key.drop(1).toByteArray()) to PublicKey(it.value.toByteArray()) }

/** The per-input SP DLEQ proofs (`PSBT_IN_SP_DLEQ`), keyed by scan key. */
val Input.silentPaymentDleqProofs: Map<PublicKey, ByteVector>
    get() = unknown.filter { it.key.size() == 34 && it.key[0] == Bip374Fields.PSBT_IN_SP_DLEQ }
        .associate { PublicKey(it.key.drop(1).toByteArray()) to it.value }

/** The global SP ECDH shares (`PSBT_GLOBAL_SP_ECDH_SHARE`), keyed by scan key. */
val Global.silentPaymentEcdhShares: Map<PublicKey, PublicKey>
    get() = unknown.filter { it.key.size() == 34 && it.key[0] == Bip374Fields.PSBT_GLOBAL_SP_ECDH_SHARE }
        .associate { PublicKey(it.key.drop(1).toByteArray()) to PublicKey(it.value.toByteArray()) }

/** The global SP DLEQ proofs (`PSBT_GLOBAL_SP_DLEQ`), keyed by scan key. */
val Global.silentPaymentDleqProofs: Map<PublicKey, ByteVector>
    get() = unknown.filter { it.key.size() == 34 && it.key[0] == Bip374Fields.PSBT_GLOBAL_SP_DLEQ }
        .associate { PublicKey(it.key.drop(1).toByteArray()) to it.value }

/**
 * The silent-payment recipient declared on this output (`PSBT_OUT_SP_V0_INFO`), or `null` if the
 * output carries no SP recipient field. Parsed and validated on access.
 */
val Output.silentPaymentInfo: SilentPaymentAddress?
    get() = unknown.firstOrNull { it.key.size() == 1 && it.key[0] == Bip374Fields.PSBT_OUT_SP_V0_INFO }
        ?.let { Bip374Fields.parseSilentPaymentInfo(it.value) }

/**
 * The labelled-address index (`PSBT_OUT_SP_V0_LABEL`, little-endian uint32) for this output, or
 * `null` if absent. We never compute a label tweak from this — the recipient's `B_m` already
 * arrives pre-computed inside [silentPaymentInfo]; we only preserve and surface the index.
 */
val Output.silentPaymentLabel: Long?
    get() = unknown.firstOrNull { it.key.size() == 1 && it.key[0] == Bip374Fields.PSBT_OUT_SP_V0_LABEL }
        ?.let { Bip374Fields.parseSilentPaymentLabel(it.value) }

/** True if this input carries `PSBT_IN_SP_TWEAK` (without parsing it), i.e. it spends a received silent payment (BIP-376). */
val Input.hasSilentPaymentTweak: Boolean
    get() = unknown.any { it.key.size() == 1 && it.key[0] == Bip374Fields.PSBT_IN_SP_TWEAK }

/** True if this input's `PSBT_IN_SP_SPEND_BIP32_DERIVATION` entries, if there are any, don't include [spendKey]. */
internal fun Input.declaresOtherSilentPaymentSpendKey(spendKey: PublicKey): Boolean {
    val declared = unknown.filter { it.key.size() == 34 && it.key[0] == Bip374Fields.PSBT_IN_SP_SPEND_BIP32_DERIVATION }
    return declared.isNotEmpty() && declared.none { it.key.drop(1) == spendKey.value }
}

/**
 * The per-input silent-payment tweak (`PSBT_IN_SP_TWEAK`, the scalar `t_k` or `t_k + label_tweak`),
 * supplied by the watching wallet when spending a received SP output, or `null` if absent.
 */
val Input.silentPaymentTweak: ByteVector32?
    get() = unknown.firstOrNull { it.key.size() == 1 && it.key[0] == Bip374Fields.PSBT_IN_SP_TWEAK }
        ?.let { Bip374Fields.parseSilentPaymentTweak(it.value) }
