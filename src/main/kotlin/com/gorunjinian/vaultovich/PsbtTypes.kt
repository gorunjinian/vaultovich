package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.crypto.Pack
import com.gorunjinian.vaultovich.io.ByteArrayInput
import com.gorunjinian.vaultovich.io.ByteArrayOutput
import kotlin.jvm.JvmField

/**
 * Data types for [Psbt] (BIP-174 / BIP-370). Extracted from `Psbt.kt` so the class file holds the
 * live operations while the serialized/parsed shapes live here. All types stay in the
 * `lib.bitcoin` package, so this split is invisible to consumers.
 */

/**
 * @param prefix extended public key version bytes.
 * @param masterKeyFingerprint fingerprint of the master key.
 * @param extendedPublicKey BIP32 extended public key.
 */
data class ExtendedPublicKeyWithMaster(@JvmField val prefix: Long, @JvmField val masterKeyFingerprint: Long, @JvmField val extendedPublicKey: DeterministicWallet.ExtendedPublicKey)

/**
 * @param masterKeyFingerprint fingerprint of the master key.
 * @param keyPath bip 32 derivation path.
 */
data class KeyPathWithMaster(@JvmField val masterKeyFingerprint: Long, @JvmField val keyPath: KeyPath)

/**
 * @param masterKeyFingerprint fingerprint of the master key.
 * @param keyPath bip 32 derivation path.
 */
data class TaprootBip32DerivationPath(@JvmField val leaves: List<ByteVector32>, @JvmField val masterKeyFingerprint: Long, @JvmField val keyPath: KeyPath) {
    fun write(): ByteArray {
        val out = ByteArrayOutput()
        BtcSerializer.writeVarint(leaves.size, out)
        leaves.forEach { BtcSerializer.writeBytes(it, out) }
        BtcSerializer.writeBytes(ByteVector(Pack.writeInt32BE(masterKeyFingerprint.toInt())).concat(keyPath.path.map { ByteVector(Pack.writeInt32LE(it.toInt())) }), out)
        return out.toByteArray()
    }

    companion object {
        /** BIP-371 `PSBT_IN/OUT_TAP_BIP32_DERIVATION` value. Throws [IllegalArgumentException] on malformed input. */
        fun read(bin: ByteArray): TaprootBip32DerivationPath {
            val input = ByteArrayInput(bin)
            val numLeaves = BtcSerializer.varint(input)
            require(numLeaves <= (input.availableBytes / 32).toULong()) { "taproot derivation declares more leaf hashes than bytes" }
            val leaves = (0 until numLeaves.toInt()).map { BtcSerializer.bytes(input, 32).byteVector32() }
            require(input.availableBytes >= 4 && input.availableBytes % 4 == 0) { "taproot derivation must end with a fingerprint and whole child indices" }
            // The fingerprint is an unsigned 32-bit value; `toUInt()` before widening keeps
            // fingerprints with the high bit set from sign-extending into a negative Long, which
            // would never compare equal to the wallet's own fingerprint.
            val masterKeyFingerprint = Pack.int32BE(input).toUInt().toLong()
            val childCount = (input.availableBytes / 4)
            val keyPath = KeyPath((0 until childCount).map { _ -> Pack.int32LE(input).toUInt().toLong() })
            return TaprootBip32DerivationPath(leaves, masterKeyFingerprint, keyPath)
        }
    }
}

data class DataEntry(@JvmField val key: ByteVector, @JvmField val value: ByteVector)

/**
 * `PSBT_IN_PARTIAL_SIG`, `PSBT_IN_BIP32_DERIVATION` and `PSBT_OUT_BIP32_DERIVATION` entries for an uncompressed public key.
 * BIP-174 allows them, but [PublicKey] holds compressed keys only, so they are kept as raw entries in `unknown` instead of in
 * [Input.partialSigs] and the `derivationPaths`. The library can't sign with such a key.
 */
internal object UncompressedKeyFields {
    private const val PSBT_IN_PARTIAL_SIG: Byte = 0x02
    private const val PSBT_IN_BIP32_DERIVATION: Byte = 0x06
    private const val PSBT_OUT_BIP32_DERIVATION: Byte = 0x02

    fun isInputSignature(entry: DataEntry): Boolean = entry.key[0] == PSBT_IN_PARTIAL_SIG && hasUncompressedKey(entry)
    fun isInputDerivation(entry: DataEntry): Boolean = entry.key[0] == PSBT_IN_BIP32_DERIVATION && hasUncompressedKey(entry)
    fun isInputEntry(entry: DataEntry): Boolean = isInputSignature(entry) || isInputDerivation(entry)
    fun isOutputDerivation(entry: DataEntry): Boolean = entry.key[0] == PSBT_OUT_BIP32_DERIVATION && hasUncompressedKey(entry)

    private fun hasUncompressedKey(entry: DataEntry): Boolean = Crypto.isPubKeyUncompressed(entry.key.drop(1).toByteArray())
}

/**
 * Global data for the PSBT.
 *
 * @param version psbt version.
 * @param tx partially signed transaction. NB: the transaction must be serialized with the "old" format (without witnesses).
 * @param extendedPublicKeys (optional) extended public keys used when signing inputs and producing outputs.
 * @param unknown (optional) unknown global entries.
 *
 * [explicitVersion] and [inputsOmittingSequence] record two optional fields whose absence the model can't otherwise
 * show, because the reader fills in their defaults. BIP-174 says "the Signer must only add data to a PSBT", so a PSBT
 * read, signed and written again must not gain or lose either field. A PSBT built in code leaves both at their
 * defaults, which write the fields the way earlier versions always did.
 */
data class Global(
    @JvmField val version: Long,
    @JvmField val tx: Transaction,
    @JvmField val extendedPublicKeys: List<ExtendedPublicKeyWithMaster>,
    @JvmField val unknown: List<DataEntry>,
    /** PSBT v2 (BIP-370) fallback locktime (`PSBT_GLOBAL_FALLBACK_LOCKTIME`). Null for v0. */
    @JvmField val fallbackLocktime: Long? = null,
    /** PSBT v2 (BIP-370) tx-modifiable flags (`PSBT_GLOBAL_TX_MODIFIABLE`). Null for v0/absent. */
    @JvmField val txModifiable: Byte? = null,
    /**
     * Whether a v0 PSBT states `PSBT_GLOBAL_VERSION` = 0, which BIP-174 lets it leave out. The writer emits the field
     * for v0 only when this is set. Ignored for v2, which always carries the field.
     */
    @JvmField val explicitVersion: Boolean = false,
    /**
     * The v2 inputs, by outpoint, whose map had no `PSBT_IN_SEQUENCE`. BIP-370 reads an absent sequence as
     * `0xffffffff`, and that is what [tx] holds for them; the writer leaves the field out again for an input listed
     * here as long as its sequence is still final. Ignored for v0, whose sequences live in the global transaction.
     */
    @JvmField val inputsOmittingSequence: Set<OutPoint> = emptySet()
)

/**
 * A PSBT input. A valid PSBT must contain one such input per input of the [[Global.tx]].
 *
 * An input is finalized when it has a final scriptSig or a final script witness, whatever else it holds. BIP-174 asks the
 * finalizer to clear the other fields ("should"), so a finalized input may still have some. Every class keeps every field it
 * was read with: "the Signer must only add data".
 */
sealed class Input {
    // @formatter:off
    /** Non-witness utxo, used when spending non-segwit outputs (may also be included when spending segwit outputs). */
    abstract val nonWitnessUtxo: Transaction?
    /** Witness utxo, used when spending segwit outputs. */
    abstract val witnessUtxo: TxOut?
    /** Sighash type to be used when producing signatures for this output. */
    abstract val sighashType: Int?
    /** Signatures as would be pushed to the stack from a scriptSig or witness. Those by uncompressed keys are in [unknown]. */
    abstract val partialSigs: Map<PublicKey, ByteVector>
    /** Derivation paths used for the signatures. */
    abstract val derivationPaths: Map<PublicKey, KeyPathWithMaster>
    /** Redeem script for this input (when using p2sh). */
    abstract val redeemScript: List<ScriptElt>?
    /** Witness script for this input (when using p2wsh). */
    abstract val witnessScript: List<ScriptElt>?
    /** Fully constructed scriptSig with signatures and any other scripts necessary for the input to pass validation. */
    abstract val scriptSig: List<ScriptElt>?
    /** Fully constructed scriptWitness with signatures and any other scripts necessary for the input to pass validation. */
    abstract val scriptWitness: ScriptWitness?
    /** RipeMD160 preimages (e.g. for miniscript hash challenges). */
    abstract val ripemd160: Set<ByteVector>
    /** Sha256 preimages (e.g. for miniscript hash challenges). */
    abstract val sha256: Set<ByteVector>
    /** Hash160 preimages (e.g. for miniscript hash challenges). */
    abstract val hash160: Set<ByteVector>
    /** Hash256 preimages (e.g. for miniscript hash challenges). */
    abstract val hash256: Set<ByteVector>
    /** taproot keypath signature */
    abstract val taprootKeySignature: ByteVector?
    /** Derivation paths used for taproot signatures, key is the internal key */
    abstract val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath>
    /** Internal key used for taproot signatures */
    abstract val taprootInternalKey: XonlyPublicKey?
    /** (optional) Unknown global entries. */
    abstract val unknown: List<DataEntry>
    // @formatter:on

    /**
     * A partially signed input without details about the utxo.
     * More signatures may need to be added before it can be finalized.
     */
    data class PartiallySignedInputWithoutUtxo(
        override val sighashType: Int?,
        override val derivationPaths: Map<PublicKey, KeyPathWithMaster>,
        override val ripemd160: Set<ByteVector>,
        override val sha256: Set<ByteVector>,
        override val hash160: Set<ByteVector>,
        override val hash256: Set<ByteVector>,
        override val taprootKeySignature: ByteVector?,
        override val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath>,
        override val taprootInternalKey: XonlyPublicKey?,
        override val unknown: List<DataEntry>,
        override val partialSigs: Map<PublicKey, ByteVector> = mapOf(),
        override val redeemScript: List<ScriptElt>? = null,
        override val witnessScript: List<ScriptElt>? = null
    ) : Input() {
        override val nonWitnessUtxo: Transaction? = null
        override val witnessUtxo: TxOut? = null
        override val scriptSig: List<ScriptElt>? = null
        override val scriptWitness: ScriptWitness? = null
    }

    /**
     * A fully signed input without details about the utxo.
     * Input finalizers should keep the utxo to allow transaction extractors to verify the final network serialized
     * transaction, but it's not mandatory, so we may not have it available when parsing psbt inputs.
     */
    data class FinalizedInputWithoutUtxo(
        override val scriptWitness: ScriptWitness?,
        override val scriptSig: List<ScriptElt>?,
        override val ripemd160: Set<ByteVector>,
        override val sha256: Set<ByteVector>,
        override val hash160: Set<ByteVector>,
        override val hash256: Set<ByteVector>,
        override val unknown: List<DataEntry>,
        override val sighashType: Int? = null,
        override val partialSigs: Map<PublicKey, ByteVector> = mapOf(),
        override val derivationPaths: Map<PublicKey, KeyPathWithMaster> = mapOf(),
        override val redeemScript: List<ScriptElt>? = null,
        override val witnessScript: List<ScriptElt>? = null,
        override val taprootKeySignature: ByteVector? = null,
        override val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath> = mapOf(),
        override val taprootInternalKey: XonlyPublicKey? = null
    ) : Input() {
        override val nonWitnessUtxo: Transaction? = null
        override val witnessUtxo: TxOut? = null
    }

    /** An input spending a segwit output. */
    sealed class WitnessInput : Input() {
        abstract val txOut: TxOut
        val amount: Satoshi by lazy { txOut.amount }
        override val witnessUtxo: TxOut? by lazy { txOut }

        /** A partially signed segwit input. More signatures may need to be added before it can be finalized. */
        data class PartiallySignedWitnessInput(
            override val txOut: TxOut,
            override val nonWitnessUtxo: Transaction?,
            override val sighashType: Int?,
            override val partialSigs: Map<PublicKey, ByteVector>,
            override val derivationPaths: Map<PublicKey, KeyPathWithMaster>,
            override val redeemScript: List<ScriptElt>?,
            override val witnessScript: List<ScriptElt>?,
            override val ripemd160: Set<ByteVector>,
            override val sha256: Set<ByteVector>,
            override val hash160: Set<ByteVector>,
            override val hash256: Set<ByteVector>,
            override val taprootKeySignature: ByteVector?,
            override val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath>,
            override val taprootInternalKey: XonlyPublicKey?,
            override val unknown: List<DataEntry>
        ) : WitnessInput() {
            override val scriptSig: List<ScriptElt>? = null
            override val scriptWitness: ScriptWitness? = null
        }

        /** A fully signed segwit input. [scriptWitness] is null only if the PSBT had just a final scriptSig. */
        data class FinalizedWitnessInput(
            override val txOut: TxOut,
            override val nonWitnessUtxo: Transaction?,
            override val scriptWitness: ScriptWitness?,
            override val scriptSig: List<ScriptElt>?,
            override val ripemd160: Set<ByteVector>,
            override val sha256: Set<ByteVector>,
            override val hash160: Set<ByteVector>,
            override val hash256: Set<ByteVector>,
            override val unknown: List<DataEntry>,
            override val sighashType: Int? = null,
            override val partialSigs: Map<PublicKey, ByteVector> = mapOf(),
            override val derivationPaths: Map<PublicKey, KeyPathWithMaster> = mapOf(),
            override val redeemScript: List<ScriptElt>? = null,
            override val witnessScript: List<ScriptElt>? = null,
            override val taprootKeySignature: ByteVector? = null,
            override val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath> = mapOf(),
            override val taprootInternalKey: XonlyPublicKey? = null
        ) : WitnessInput()
    }

    /** An input described by `PSBT_IN_NON_WITNESS_UTXO` alone. It normally spends a non-segwit output, but see [PartiallySignedNonWitnessInput]. */
    sealed class NonWitnessInput : Input() {
        abstract val inputTx: Transaction
        abstract val outputIndex: Int
        val amount: Satoshi by lazy { inputTx.txOut[outputIndex].amount }
        override val nonWitnessUtxo: Transaction? by lazy { inputTx }

        override val witnessUtxo: TxOut? = null

        /**
         * A partially signed input without `PSBT_IN_WITNESS_UTXO`. More signatures may need to be added before it can be finalized.
         *
         * BIP-174 allows this for segwit outputs too, so the class doesn't tell which kind of output is spent: the script does.
         * [Psbt.sign] and [Psbt.finalizeWitnessInput] go by the script, and turn such an input into a [WitnessInput].
         * The witness script and taproot fields are there for those inputs only.
         */
        data class PartiallySignedNonWitnessInput(
            override val inputTx: Transaction,
            override val outputIndex: Int,
            override val sighashType: Int?,
            override val partialSigs: Map<PublicKey, ByteVector>,
            override val derivationPaths: Map<PublicKey, KeyPathWithMaster>,
            override val redeemScript: List<ScriptElt>?,
            override val ripemd160: Set<ByteVector>,
            override val sha256: Set<ByteVector>,
            override val hash160: Set<ByteVector>,
            override val hash256: Set<ByteVector>,
            override val unknown: List<DataEntry>,
            override val witnessScript: List<ScriptElt>? = null,
            override val taprootKeySignature: ByteVector? = null,
            override val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath> = mapOf(),
            override val taprootInternalKey: XonlyPublicKey? = null
        ) : NonWitnessInput() {
            override val scriptSig: List<ScriptElt>? = null
            override val scriptWitness: ScriptWitness? = null

            /**
             * This input as a [WitnessInput], if the output it spends is a witness program, natively or behind the redeem
             * script it hashes; null otherwise. The output comes from [inputTx], which must be the transaction [outPoint] names.
             */
            internal fun toWitnessInput(outPoint: OutPoint): WitnessInput.PartiallySignedWitnessInput? {
                if (inputTx.txid != outPoint.txid) return null
                val txOut = inputTx.txOut.getOrNull(outPoint.index.toInt()) ?: return null
                val isWitness = Script.isNativeWitnessScript(txOut.publicKeyScript) ||
                    (redeemScript != null && Script.isNativeWitnessScript(redeemScript) && txOut.publicKeyScript.contentEquals(Script.write(Script.pay2sh(redeemScript))))
                if (!isWitness) return null
                return WitnessInput.PartiallySignedWitnessInput(
                    txOut, inputTx, sighashType, partialSigs, derivationPaths, redeemScript, witnessScript, ripemd160, sha256, hash160, hash256,
                    taprootKeySignature, taprootDerivationPaths, taprootInternalKey, unknown
                )
            }
        }

        /**
         * A fully signed input without `PSBT_IN_WITNESS_UTXO`. If it spends a segwit output it has a [scriptWitness], and
         * [scriptSig] is null unless the output is P2SH.
         */
        data class FinalizedNonWitnessInput(
            override val inputTx: Transaction,
            override val outputIndex: Int,
            override val scriptSig: List<ScriptElt>?,
            override val ripemd160: Set<ByteVector>,
            override val sha256: Set<ByteVector>,
            override val hash160: Set<ByteVector>,
            override val hash256: Set<ByteVector>,
            override val unknown: List<DataEntry>,
            override val scriptWitness: ScriptWitness? = null,
            override val sighashType: Int? = null,
            override val partialSigs: Map<PublicKey, ByteVector> = mapOf(),
            override val derivationPaths: Map<PublicKey, KeyPathWithMaster> = mapOf(),
            override val redeemScript: List<ScriptElt>? = null,
            override val witnessScript: List<ScriptElt>? = null,
            override val taprootKeySignature: ByteVector? = null,
            override val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath> = mapOf(),
            override val taprootInternalKey: XonlyPublicKey? = null
        ) : NonWitnessInput()
    }
}

/**
 * The sighash type of every signature this input holds: partial signatures, and taproot key-path and script-path ones. Null
 * stands for a signature that has no valid type: an empty ECDSA one, or a taproot one that is neither 64 bytes (`SIGHASH_DEFAULT`)
 * nor 65 bytes ending in another type (BIP-341). Signatures inside a final scriptSig or witness are not included.
 */
internal val Input.signatureSighashTypes: List<Int?>
    get() {
        val byUncompressedKeys = unknown.filter(UncompressedKeyFields::isInputSignature).map { it.value }
        val ecdsa = (partialSigs.values + byUncompressedKeys).map { if (it.isEmpty()) null else it[it.size() - 1].toInt() and 0xff }
        val scriptPath = unknown.filter { it.key[0] == Bip371Fields.PSBT_IN_TAP_SCRIPT_SIG }.map { it.value }
        val schnorr = (listOfNotNull(taprootKeySignature) + scriptPath).map {
            when (it.size()) {
                64 -> SigHash.SIGHASH_DEFAULT
                65 -> (it[64].toInt() and 0xff).takeIf { type -> type != SigHash.SIGHASH_DEFAULT }
                else -> null
            }
        }
        return ecdsa + schnorr
    }

/** A PSBT output. A valid PSBT must contain one such output per output of the [[Global.tx]]. */
sealed class Output {
    // @formatter:off
    /** Redeem script for this output (when using p2sh). */
    abstract val redeemScript: List<ScriptElt>?
    /** Witness script for this output (when using p2wsh). */
    abstract val witnessScript: List<ScriptElt>?
    /** Derivation paths used to produce the public keys associated to this output. */
    abstract val derivationPaths: Map<PublicKey, KeyPathWithMaster>
    /** Internal key used to produce the public key associated to this output. */
    abstract val taprootInternalKey: XonlyPublicKey?
    /** Taproot Derivation paths used to produce the public keys associated to this output. */
    abstract val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath>
    /** (optional) Unknown global entries. */
    abstract val unknown: List<DataEntry>
    // @formatter:on

    /** A non-segwit output. */
    data class NonWitnessOutput(
        override val redeemScript: List<ScriptElt>?,
        override val derivationPaths: Map<PublicKey, KeyPathWithMaster>,
        override val unknown: List<DataEntry>,
        override val taprootInternalKey: XonlyPublicKey? = null,
        override val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath> = mapOf()
    ) : Output() {
        override val witnessScript: List<ScriptElt>? = null
    }

    /** A segwit output. */
    data class WitnessOutput(
        override val witnessScript: List<ScriptElt>?,
        override val redeemScript: List<ScriptElt>?,
        override val derivationPaths: Map<PublicKey, KeyPathWithMaster>,
        override val taprootInternalKey: XonlyPublicKey?,
        override val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath>,
        override val unknown: List<DataEntry>
    ) : Output()

    /** An output for which usage of segwit is currently unknown. */
    data class UnspecifiedOutput(
        override val derivationPaths: Map<PublicKey, KeyPathWithMaster>,
        override val taprootInternalKey: XonlyPublicKey?,
        override val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath>,
        override val unknown: List<DataEntry>
    ) : Output() {
        override val redeemScript: List<ScriptElt>? = null
        override val witnessScript: List<ScriptElt>? = null
    }
}

sealed class UpdateFailure {
    data class InvalidInput(val reason: String) : UpdateFailure()
    data class InvalidNonWitnessUtxo(val reason: String) : UpdateFailure()
    data class InvalidWitnessUtxo(val reason: String) : UpdateFailure()
    data class CannotCombine(val reason: String) : UpdateFailure()
    data class CannotJoin(val reason: String) : UpdateFailure()
    data class CannotUpdateInput(val index: Int, val reason: String) : UpdateFailure()
    data class CannotUpdateOutput(val index: Int, val reason: String) : UpdateFailure()
    data class CannotSignInput(val index: Int, val reason: String) : UpdateFailure()

    /** An input declared a sighash type that is not defined for its script type (BIP-143 / BIP-341). */
    data class UnsupportedSighashType(val index: Int, val sighashType: Int) : UpdateFailure()

    /** The effective sighash type is well-defined but not in [SignPolicy.allowedSighashTypes]. */
    data class SighashTypeNotAllowed(val index: Int, val sighashType: Int) : UpdateFailure()

    /**
     * `SIGHASH_SINGLE` was requested for an input whose index has no matching output. For legacy
     * inputs Bitcoin Core's `SignatureHash` returns the constant `1` in that case (the "SIGHASH_SINGLE
     * bug"), so the resulting signature commits to nothing about the transaction and can be replayed
     * against any other legacy UTXO of the same key. We refuse for every script type.
     */
    data class SighashSingleWithoutMatchingOutput(val index: Int) : UpdateFailure()

    /**
     * A non-taproot segwit input carries `PSBT_IN_WITNESS_UTXO` only. BIP-143 signatures commit only
     * to the amount of the input being signed, so without `PSBT_IN_NON_WITNESS_UTXO` the amounts of
     * the *other* inputs (and therefore the fee shown to the user) cannot be verified. See
     * [SignPolicy.trustWitnessUtxo].
     */
    data class MissingNonWitnessUtxo(val index: Int) : UpdateFailure()

    /**
     * The script being signed (scriptPubKey, redeem script or witness script) references neither the
     * signing key nor its HASH160. The signature would be useless, and a host asking for it is either
     * buggy or harvesting signatures from keys unrelated to the input.
     */
    data class KeyDoesNotMatchInput(val index: Int) : UpdateFailure()

    /**
     * The PSBT pays a silent-payment recipient and breaks one of the BIP-375 signer rules: it must
     * be version 2, every silent-payment output must already carry its derived script, the inputs and
     * outputs must no longer be modifiable, no input may spend a segwit version above 1, and the
     * sighash type of every input and of every signature must be SIGHASH_ALL (or SIGHASH_DEFAULT on
     * taproot). [index] is the input being signed; [reason] says which rule is broken, and where.
     */
    data class SilentPaymentRuleViolation(val index: Int, val reason: String) : UpdateFailure()

    /**
     * An output with `PSBT_OUT_SP_V0_INFO` doesn't pay the silent payment address it names, or the PSBT lacks the ECDH shares
     * and DLEQ proofs that would show it does. [reason] says which. See
     * [verifySilentPaymentOutputs][com.gorunjinian.vaultovich.silentpayments.verifySilentPaymentOutputs].
     */
    data class SilentPaymentOutputsNotVerified(val reason: String) : UpdateFailure()

    /**
     * The input carries `PSBT_IN_SP_TWEAK`: it spends a received silent payment, and BIP-376 adds that tweak to the
     * wallet's spend key. [Psbt.sign] can't tell whether the key it was given is one, so it refuses. Pass the spend key
     * to [Psbt.signSilentPaymentInput] instead.
     */
    data class SilentPaymentSpendKeyRequired(val index: Int) : UpdateFailure()

    /**
     * A taproot output commits to a script tree, so the BIP-86 (no-script) key-path signature we
     * produce cannot satisfy it. [merkleRoot] is non-null when the PSBT declared
     * `PSBT_IN_TAP_MERKLE_ROOT` and it verifiably matches the output being spent.
     */
    data class CannotSignTaprootScriptTree(val index: Int, val merkleRoot: ByteVector32?) : UpdateFailure()

    /**
     * The PSBT declares our key for taproot *script* paths only (its `PSBT_IN_TAP_BIP32_DERIVATION`
     * entry carries tapleaf hashes), not for the key path. Signing it needs script-path support.
     */
    data class CannotSignTaprootScriptPathKey(val index: Int) : UpdateFailure()
    data class CannotFinalizeInput(val index: Int, val reason: String) : UpdateFailure()
    data class CannotExtractTx(val reason: String) : UpdateFailure()
}

data class SignPsbtResult(val psbt: Psbt, val sig: ByteVector)

/**
 * What the BIP-174 signer role is willing to sign. The defaults are the strict settings used by
 * hardware signers (Trezor, Ledger, Coldcard, BDK): every relaxation must be an explicit decision of
 * the host, ideally one the user has been shown.
 *
 * @param trustWitnessUtxo when `false` (default), a non-taproot segwit input is only signed if
 * `PSBT_IN_NON_WITNESS_UTXO` is present, its txid matches the outpoint being spent and the referenced
 * output equals `PSBT_IN_WITNESS_UTXO`. A BIP-143 signature commits only to the amount of the input
 * being signed, so a creator that supplies `witness_utxo` alone can misstate the amounts of the other
 * inputs; across two signing rounds it can then splice one valid signature from each into a
 * transaction that pays the difference as fee (CVE-2020-14199). BIP-174: "The Signer may choose to
 * fail to sign a segwit input if a non-witness UTXO is not provided." Taproot inputs are exempt
 * because a BIP-341 signature under SIGHASH_DEFAULT/ALL commits to every input amount (`sha_amounts`).
 * @param allowedSighashTypes sighash types the signer may produce. The effective type is
 * `PSBT_IN_SIGHASH_TYPE`, defaulting to SIGHASH_ALL for ECDSA inputs and SIGHASH_DEFAULT for taproot.
 * Anything outside this set fails with [UpdateFailure.SighashTypeNotAllowed]. SIGHASH_NONE lets the
 * creator rewrite every output after signing, SIGHASH_SINGLE leaves the other outputs modifiable, and
 * ANYONECANPAY drops the commitment to the other inputs (on taproot: to their amounts as well).
 */
data class SignPolicy(
    val trustWitnessUtxo: Boolean = false,
    val allowedSighashTypes: Set<Int> = setOf(SigHash.SIGHASH_DEFAULT, SigHash.SIGHASH_ALL),
) {
    companion object {
        /** Strict defaults: previous transaction required for segwit v0, SIGHASH_ALL / SIGHASH_DEFAULT only. */
        @JvmField
        val Default: SignPolicy = SignPolicy()

        /**
         * Every sighash type BIP-143 and BIP-341 define, and no previous-transaction requirement.
         * Only for callers that display the consequences to the user, or for tests.
         */
        @JvmField
        val Permissive: SignPolicy = SignPolicy(
            trustWitnessUtxo = true,
            allowedSighashTypes = setOf(
                SigHash.SIGHASH_DEFAULT, SigHash.SIGHASH_ALL, SigHash.SIGHASH_NONE, SigHash.SIGHASH_SINGLE,
                SigHash.SIGHASH_ANYONECANPAY or SigHash.SIGHASH_ALL,
                SigHash.SIGHASH_ANYONECANPAY or SigHash.SIGHASH_NONE,
                SigHash.SIGHASH_ANYONECANPAY or SigHash.SIGHASH_SINGLE,
            ),
        )
    }
}

sealed class ParseFailure {
    object InvalidMagicBytes : ParseFailure()
    object InvalidSeparator : ParseFailure()
    object DuplicateKeys : ParseFailure()
    data class InvalidPsbtVersion(val reason: String) : ParseFailure()
    data class UnsupportedPsbtVersion(val version: Long) : ParseFailure()
    data class InvalidGlobalTx(val reason: String) : ParseFailure()
    object GlobalTxMissing : ParseFailure()
    data class InvalidExtendedPublicKey(val reason: String) : ParseFailure()
    data class InvalidTxInput(val reason: String) : ParseFailure()
    data class InvalidTxOutput(val reason: String) : ParseFailure()
    object InvalidContent : ParseFailure()
}

/**
 * Builds the appropriate [Input] subtype from the parsed fields. Shared by the reader and by
 * [Psbt.combine]. P2A (anchor) and emptied/finalized inputs are detected here.
 */
internal fun createInput(
    txIn: TxIn,
    nonWitnessUtxo: Transaction?,
    witnessUtxo: TxOut?,
    sighashType: Int?,
    partialSigs: Map<PublicKey, ByteVector>,
    derivationPaths: Map<PublicKey, KeyPathWithMaster>,
    redeemScript: List<ScriptElt>?,
    witnessScript: List<ScriptElt>?,
    scriptSig: List<ScriptElt>?,
    scriptWitness: ScriptWitness?,
    ripemd160: Set<ByteVector>,
    sha256: Set<ByteVector>,
    hash160: Set<ByteVector>,
    hash256: Set<ByteVector>,
    taprootKeySignature: ByteVector?,
    taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath>,
    taprootInternalKey: XonlyPublicKey?,
    unknown: List<DataEntry>
): Input {
    val outputIndex = txIn.outPoint.index.toInt()
    val spentOutput = witnessUtxo ?: nonWitnessUtxo?.let { it.txOut[outputIndex] }
    // If the input is P2A, it doesn't need any signature to be finalized, anyone can spend it.
    val isAnchor = spentOutput?.publicKeyScript == Script.write(Script.pay2anchor).byteVector()
    return when {
        // @formatter:off
        isAnchor -> Input.WitnessInput.FinalizedWitnessInput(spentOutput, nonWitnessUtxo, scriptWitness ?: Script.witnessPay2anchor, scriptSig, ripemd160, sha256, hash160, hash256, unknown, sighashType, partialSigs, derivationPaths, redeemScript, witnessScript, taprootKeySignature, taprootDerivationPaths, taprootInternalKey)
        // A final script makes the input finalized, as in Bitcoin Core. Other fields the finalizer left are kept.
        scriptSig != null || scriptWitness != null -> when {
            witnessUtxo != null -> Input.WitnessInput.FinalizedWitnessInput(witnessUtxo, nonWitnessUtxo, scriptWitness, scriptSig, ripemd160, sha256, hash160, hash256, unknown, sighashType, partialSigs, derivationPaths, redeemScript, witnessScript, taprootKeySignature, taprootDerivationPaths, taprootInternalKey)
            nonWitnessUtxo != null -> Input.NonWitnessInput.FinalizedNonWitnessInput(nonWitnessUtxo, outputIndex, scriptSig, ripemd160, sha256, hash160, hash256, unknown, scriptWitness, sighashType, partialSigs, derivationPaths, redeemScript, witnessScript, taprootKeySignature, taprootDerivationPaths, taprootInternalKey)
            else -> Input.FinalizedInputWithoutUtxo(scriptWitness, scriptSig, ripemd160, sha256, hash160, hash256, unknown, sighashType, partialSigs, derivationPaths, redeemScript, witnessScript, taprootKeySignature, taprootDerivationPaths, taprootInternalKey)
        }
        witnessUtxo != null -> Input.WitnessInput.PartiallySignedWitnessInput(witnessUtxo, nonWitnessUtxo, sighashType, partialSigs, derivationPaths, redeemScript, witnessScript, ripemd160, sha256, hash160, hash256, taprootKeySignature, taprootDerivationPaths, taprootInternalKey, unknown)
        nonWitnessUtxo != null -> Input.NonWitnessInput.PartiallySignedNonWitnessInput(nonWitnessUtxo, outputIndex, sighashType, partialSigs, derivationPaths, redeemScript, ripemd160, sha256, hash160, hash256, unknown, witnessScript, taprootKeySignature, taprootDerivationPaths, taprootInternalKey)
        else -> Input.PartiallySignedInputWithoutUtxo(sighashType, derivationPaths, ripemd160, sha256, hash160, hash256, taprootKeySignature, taprootDerivationPaths, taprootInternalKey, unknown, partialSigs, redeemScript, witnessScript)
        // @formatter:on
    }
}

/** Builds the appropriate [Output] subtype from the parsed fields. Shared by the reader and by [Psbt.combine]. */
internal fun createOutput(
    redeemScript: List<ScriptElt>?,
    witnessScript: List<ScriptElt>?,
    derivationPaths: Map<PublicKey, KeyPathWithMaster>,
    taprootInternalKey: XonlyPublicKey?,
    taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath>,
    unknown: List<DataEntry>
): Output = when {
    witnessScript != null -> Output.WitnessOutput(witnessScript, redeemScript, derivationPaths, taprootInternalKey, taprootDerivationPaths, unknown)
    redeemScript != null -> Output.NonWitnessOutput(redeemScript, derivationPaths, unknown, taprootInternalKey, taprootDerivationPaths)
    else -> Output.UnspecifiedOutput(derivationPaths, taprootInternalKey, taprootDerivationPaths, unknown)
}

/**
 * The key types BIP-370 defines for PSBT v2 only, with their names. BIP-174's field tables list
 * each one as requiring exclusion from version 0, and BIP-370's test vectors count a v0 PSBT that
 * carries one as invalid. A v2-aware tool may read the transaction from these fields instead of
 * the unsigned transaction, and so see a different one. The key type alone decides, whatever key
 * data follows it.
 */
internal object PsbtV2OnlyFields {
    val global: Map<Byte, String> = mapOf(
        0x02.toByte() to "PSBT_GLOBAL_TX_VERSION",
        0x03.toByte() to "PSBT_GLOBAL_FALLBACK_LOCKTIME",
        0x04.toByte() to "PSBT_GLOBAL_INPUT_COUNT",
        0x05.toByte() to "PSBT_GLOBAL_OUTPUT_COUNT",
        0x06.toByte() to "PSBT_GLOBAL_TX_MODIFIABLE",
    )
    val input: Map<Byte, String> = mapOf(
        0x0e.toByte() to "PSBT_IN_PREVIOUS_TXID",
        0x0f.toByte() to "PSBT_IN_OUTPUT_INDEX",
        0x10.toByte() to "PSBT_IN_SEQUENCE",
        0x11.toByte() to "PSBT_IN_REQUIRED_TIME_LOCKTIME",
        0x12.toByte() to "PSBT_IN_REQUIRED_HEIGHT_LOCKTIME",
    )
    val output: Map<Byte, String> = mapOf(
        0x03.toByte() to "PSBT_OUT_AMOUNT",
        0x04.toByte() to "PSBT_OUT_SCRIPT",
    )

    /** The name of the first entry in [entries] whose key type is one of [types], or null. */
    fun firstIn(entries: List<DataEntry>, types: Map<Byte, String>): String? =
        entries.firstNotNullOfOrNull { entry -> if (entry.key.size() == 0) null else types[entry.key[0]] }
}

/** The name of the first v2-only field ([PsbtV2OnlyFields]) among this PSBT's unknown entries, or null. */
internal val Psbt.firstV2OnlyField: String?
    get() = PsbtV2OnlyFields.firstIn(global.unknown, PsbtV2OnlyFields.global)
        ?: inputs.firstNotNullOfOrNull { PsbtV2OnlyFields.firstIn(it.unknown, PsbtV2OnlyFields.input) }
        ?: outputs.firstNotNullOfOrNull { PsbtV2OnlyFields.firstIn(it.unknown, PsbtV2OnlyFields.output) }
