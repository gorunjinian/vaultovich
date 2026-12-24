package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.io.ByteArrayInput
import com.gorunjinian.vaultovich.io.ByteArrayOutput
import com.gorunjinian.vaultovich.silentpayments.Bip374Fields
import com.gorunjinian.vaultovich.silentpayments.SilentPaymentSpending
import com.gorunjinian.vaultovich.silentpayments.declaresOtherSilentPaymentSpendKey
import com.gorunjinian.vaultovich.silentpayments.hasSilentPaymentOutputs
import com.gorunjinian.vaultovich.silentpayments.hasSilentPaymentTweak
import com.gorunjinian.vaultovich.silentpayments.isSilentPaymentOutput
import com.gorunjinian.vaultovich.silentpayments.silentPaymentTweak
import com.gorunjinian.vaultovich.silentpayments.verifySilentPaymentOutputs
import com.gorunjinian.vaultovich.utils.Either
import kotlin.jvm.JvmField
import kotlin.jvm.JvmStatic

/**
 * A partially signed bitcoin transaction: see https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki.
 *
 * @param global global psbt data containing the transaction to be signed.
 * @param inputs signing data for each input of the transaction to be signed (order matches the unsigned tx).
 * @param outputs signing data for each output of the transaction to be signed (order matches the unsigned tx).
 */
@Suppress("unused")
data class Psbt(@JvmField val global: Global, @JvmField val inputs: List<Input>, @JvmField val outputs: List<Output>) {

    init {
        require(global.tx.txIn.size == inputs.size) { "there must be one partially signed input per input of the unsigned tx" }
        require(global.tx.txOut.size == outputs.size) { "there must be one partially signed output per output of the unsigned tx" }
    }

    /** Return the input at the given index, or `null` if the index is out of bounds. */
    fun getInput(inputIndex: Int): Input? =
        if (inputIndex in inputs.indices) inputs[inputIndex] else null

    /** Return the input that spends the given outpoint, or `null` if no such input exists. */
    fun getInput(outPoint: OutPoint): Input? {
        val idx = global.tx.txIn.indexOfFirst { it.outPoint == outPoint }
        return if (idx >= 0) inputs[idx] else null
    }

    /**
     * Implements the PSBT signer role: sign a given input.
     * The caller needs to carefully verify that it wants to spend that input, and that the unsigned transaction matches
     * what it expects.
     *
     * @param priv private key used to sign the input.
     * @param outPoint input that should be signed.
     * @param policy what the signer is willing to sign; defaults to the strict [SignPolicy.Default].
     * @return the psbt with a partial signature added (other inputs will not be modified). For v2, `PSBT_GLOBAL_TX_MODIFIABLE`
     * no longer allows changes that would break the signature (BIP-370).
     */
    fun sign(priv: PrivateKey, outPoint: OutPoint, policy: SignPolicy = SignPolicy.Default): Either<UpdateFailure, SignPsbtResult> {
        val inputIndex = global.tx.txIn.indexOfFirst { it.outPoint == outPoint }
        if (inputIndex < 0) return Either.Left(UpdateFailure.InvalidInput("psbt transaction does not spend the provided outpoint"))
        return sign(priv, inputIndex, policy)
    }

    /**
     * Implements the PSBT signer role: sign a given input.
     * The caller needs to carefully verify that it wants to spend that input, and that the unsigned transaction matches
     * what it expects.
     *
     * An input that carries `PSBT_IN_SP_TWEAK` is refused, see [signSilentPaymentInput].
     *
     * This does not check that silent payment outputs pay the addresses in `PSBT_OUT_SP_V0_INFO`. Call
     * [verifySilentPaymentOutputs] once before signing the inputs, unless you derived the scripts yourself.
     *
     * @param priv private key used to sign the input.
     * @param inputIndex index of the input that should be signed.
     * @param policy what the signer is willing to sign; defaults to the strict [SignPolicy.Default].
     * @return the psbt with a partial signature added (other inputs will not be modified). For v2, `PSBT_GLOBAL_TX_MODIFIABLE`
     * no longer allows changes that would break the signature (BIP-370).
     */
    fun sign(priv: PrivateKey, inputIndex: Int, policy: SignPolicy = SignPolicy.Default): Either<UpdateFailure, SignPsbtResult> {
        if (inputIndex >= inputs.size) return Either.Left(UpdateFailure.InvalidInput("input index must exist in the input tx"))
        val input = inputs[inputIndex]
        return sign(priv, inputIndex, input, global, policy, isSpendKey = false).map { SignPsbtResult(withSignedInput(inputIndex, it.first), it.second) }
    }

    /**
     * Sign an input that spends a received silent payment, see [signSilentPaymentInput].
     *
     * @param spendKey the wallet's silent payment spend private key (`b_spend`).
     * @param outPoint input that should be signed.
     * @param policy what the signer is willing to sign; defaults to the strict [SignPolicy.Default].
     */
    fun signSilentPaymentInput(spendKey: PrivateKey, outPoint: OutPoint, policy: SignPolicy = SignPolicy.Default): Either<UpdateFailure, SignPsbtResult> {
        val inputIndex = global.tx.txIn.indexOfFirst { it.outPoint == outPoint }
        if (inputIndex < 0) return Either.Left(UpdateFailure.InvalidInput("psbt transaction does not spend the provided outpoint"))
        return signSilentPaymentInput(spendKey, inputIndex, policy)
    }

    /**
     * Implements the BIP-376 signer role: sign an input that spends a received silent payment, with
     * `d = b_spend + PSBT_IN_SP_TWEAK`.
     *
     * The caller vouches that [spendKey] is its silent payment spend key, taken from its own wallet and not picked
     * because the PSBT names it. The tweak is the PSBT creator's choice, and so is the output being spent: whoever knows
     * the public key `K` can pay to `K + tweak·G`. The check that `d` reproduces the output key therefore catches a wrong
     * tweak, but not a key that was never a spend key.
     *
     * If the input carries `PSBT_IN_SP_SPEND_BIP32_DERIVATION`, it must name [spendKey].
     *
     * @param spendKey the wallet's silent payment spend private key (`b_spend`).
     * @param inputIndex index of the input that should be signed.
     * @param policy what the signer is willing to sign; defaults to the strict [SignPolicy.Default].
     * @return the psbt with a taproot key path signature added (other inputs will not be modified). For v2,
     * `PSBT_GLOBAL_TX_MODIFIABLE` no longer allows changes that would break the signature (BIP-370).
     */
    fun signSilentPaymentInput(spendKey: PrivateKey, inputIndex: Int, policy: SignPolicy = SignPolicy.Default): Either<UpdateFailure, SignPsbtResult> {
        if (inputIndex >= inputs.size) return Either.Left(UpdateFailure.InvalidInput("input index must exist in the input tx"))
        val input = inputs[inputIndex]
        return sign(spendKey, inputIndex, input, global, policy, isSpendKey = true).map { SignPsbtResult(withSignedInput(inputIndex, it.first), it.second) }
    }

    /**
     * This PSBT with [signed] in place of the input at [inputIndex], and `PSBT_GLOBAL_TX_MODIFIABLE` updated for the
     * signature just added. BIP-370: "a signer must update the PSBT_GLOBAL_TX_MODIFIABLE field after signing inputs so
     * that it accurately reflects the state of the PSBT". Bits are only ever taken away from what a constructor may do.
     */
    private fun withSignedInput(inputIndex: Int, signed: Input): Psbt {
        val updated = this.copy(inputs = inputs.updated(inputIndex, signed))
        if (global.version < 2) return updated // the field is not allowed there
        val sighashType = signed.sighashType ?: SigHash.SIGHASH_ALL // or SIGHASH_DEFAULT, which commits to the same
        var flags = global.txModifiable?.toInt() ?: 0
        if (!SigHash.isAnyoneCanPay(sighashType)) flags = flags and INPUTS_MODIFIABLE.inv()
        if (!SigHash.isHashNone(sighashType)) flags = flags and OUTPUTS_MODIFIABLE.inv()
        if (SigHash.isHashSingle(sighashType)) flags = flags or HAS_SIGHASH_SINGLE
        // An absent field already says that nothing is modifiable, so it is added only to state SIGHASH_SINGLE.
        val txModifiable = if (global.txModifiable == null && flags == 0) null else flags.toByte()
        return updated.copy(global = global.copy(txModifiable = txModifiable))
    }

    /** @param isSpendKey whether the caller vouched that [priv] is a silent payment spend key, which `PSBT_IN_SP_TWEAK` applies to. */
    private fun sign(priv: PrivateKey, inputIndex: Int, declaredInput: Input, global: Global, policy: SignPolicy, isSpendKey: Boolean): Either<UpdateFailure, Pair<Input, ByteVector>> {
        val txIn = global.tx.txIn[inputIndex]
        // The spent script decides which digest applies, not the utxo field that describes it (BIP-143, BIP-341).
        val input = declaredInput.resolveWitnessInput(txIn.outPoint)
        checkSilentPaymentRules(inputIndex)?.let { return Either.Left(it) }
        return when (input) {
            is Input.PartiallySignedInputWithoutUtxo -> Either.Left(UpdateFailure.CannotSignInput(inputIndex, "cannot sign: input hasn't been updated with utxo data"))
            is Input.WitnessInput.PartiallySignedWitnessInput -> {
                val nonWitnessUtxo = input.nonWitnessUtxo
                val isTaproot = Script.isPay2tr(input.txOut.publicKeyScript)
                when {
                    !isSpendKey && input.hasSilentPaymentTweak ->
                        Either.Left(UpdateFailure.SilentPaymentSpendKeyRequired(inputIndex))
                    isSpendKey && !isTaproot ->
                        Either.Left(UpdateFailure.CannotSignInput(inputIndex, "not a silent payment: the output is not P2TR"))
                    nonWitnessUtxo != null && nonWitnessUtxo.txid != txIn.outPoint.txid ->
                        Either.Left(UpdateFailure.InvalidNonWitnessUtxo("non-witness utxo does not match unsigned tx input"))
                    nonWitnessUtxo != null && nonWitnessUtxo.txOut.size <= txIn.outPoint.index ->
                        Either.Left(UpdateFailure.InvalidNonWitnessUtxo("non-witness utxo index out of bounds"))
                    // BIP-174: "the Signer must verify that the witness UTXO matches the output referenced
                    // by the non-witness UTXO". The reader checks this, but Input constructors and
                    // combine() are public, so re-check here where it actually matters.
                    nonWitnessUtxo != null && nonWitnessUtxo.txOut[txIn.outPoint.index.toInt()] != input.txOut ->
                        Either.Left(UpdateFailure.InvalidNonWitnessUtxo("non-witness utxo output does not match witness utxo"))
                    // The BIP-143 fee attack: without the previous transaction, the amounts of the
                    // other inputs are unverifiable. Taproot commits to all input amounts (BIP-341).
                    nonWitnessUtxo == null && !isTaproot && !policy.trustWitnessUtxo ->
                        Either.Left(UpdateFailure.MissingNonWitnessUtxo(inputIndex))
                    !Script.isNativeWitnessScript(input.txOut.publicKeyScript) && !Script.isPayToScript(input.txOut.publicKeyScript.toByteArray()) ->
                        Either.Left(UpdateFailure.InvalidWitnessUtxo("witness utxo must use native segwit or P2SH embedded segwit"))
                    else -> signWitness(priv, inputIndex, input, global, policy, isSpendKey)
                }
            }
            is Input.NonWitnessInput.PartiallySignedNonWitnessInput -> {
                if (isSpendKey) {
                    Either.Left(UpdateFailure.CannotSignInput(inputIndex, "not a silent payment: the output is not P2TR"))
                } else if (input.hasSilentPaymentTweak) {
                    Either.Left(UpdateFailure.SilentPaymentSpendKeyRequired(inputIndex))
                } else if (input.inputTx.txid != txIn.outPoint.txid) {
                    Either.Left(UpdateFailure.InvalidNonWitnessUtxo("non-witness utxo does not match unsigned tx input"))
                } else if (input.inputTx.txOut.size <= txIn.outPoint.index) {
                    Either.Left(UpdateFailure.InvalidNonWitnessUtxo("non-witness utxo index out of bounds"))
                } else {
                    signNonWitness(priv, inputIndex, input, global, policy)
                }
            }
            is Input.FinalizedInputWithoutUtxo -> Either.Left(UpdateFailure.CannotSignInput(inputIndex, "cannot sign: input has already been finalized"))
            is Input.WitnessInput.FinalizedWitnessInput -> Either.Left(UpdateFailure.CannotSignInput(inputIndex, "cannot sign: input has already been finalized"))
            is Input.NonWitnessInput.FinalizedNonWitnessInput -> Either.Left(UpdateFailure.CannotSignInput(inputIndex, "cannot sign: input has already been finalized"))

        }
    }

    /** A segwit input that has only `PSBT_IN_NON_WITNESS_UTXO`, as a witness input; any other input unchanged. */
    private fun Input.resolveWitnessInput(outPoint: OutPoint): Input =
        (this as? Input.NonWitnessInput.PartiallySignedNonWitnessInput)?.toWitnessInput(outPoint) ?: this

    /** Whether every signature on this input has the type `PSBT_IN_SIGHASH_TYPE` states, if it states one. */
    private val Input.signaturesMatchSighashType: Boolean
        get() = sighashType == null || signatureSighashTypes.all { it == sighashType }

    /**
     * BIP-375 signer rules, applied whenever an output carries `PSBT_OUT_SP_V0_INFO`:
     *  - "All rules must be followed from PSBTv2" (the fields require exclusion in v0);
     *  - "If any output does not have PSBT_OUT_SCRIPT set, the Signer must not yet add a signature";
     *  - whoever set the scripts "must set the Inputs Modifiable and Outputs Modifiable flags to False": another input or
     *    output would change what the scripts have to be;
     *  - "If any input is spending an output with script using Segwit version > 1, the Signer must fail";
     *  - "A sighash type can be provided in PSBT_IN_SIGHASH_TYPE or by a signature already on the input. If a sighash type is
     *    provided [...], the Signer must fail if the sighash type is not SIGHASH_ALL". A taproot input may use
     *    SIGHASH_DEFAULT, which commits to the same. This goes for every input and not only the one being signed, as in the
     *    BIP's reference validator: the scripts depend on the whole transaction.
     */
    private fun checkSilentPaymentRules(inputIndex: Int): UpdateFailure? {
        if (!hasSilentPaymentOutputs) return null
        fun violation(reason: String) = UpdateFailure.SilentPaymentRuleViolation(inputIndex, reason)
        if (global.version < 2) return violation("silent payment PSBTs must be version 2")
        outputs.forEachIndexed { i, output ->
            if (output.isSilentPaymentOutput && global.tx.txOut[i].publicKeyScript.isEmpty()) return violation("output $i has no script yet")
        }
        val modifiable = global.txModifiable?.toInt() ?: 0
        if (modifiable and (INPUTS_MODIFIABLE or OUTPUTS_MODIFIABLE) != 0) return violation("the inputs or outputs are still modifiable")
        inputs.forEachIndexed { i, other ->
            val spent = other.witnessUtxo ?: other.nonWitnessUtxo?.txOut?.getOrNull(global.tx.txIn[i].outPoint.index.toInt())
            val version = spent?.let { runCatching { Script.getWitnessVersion(Script.parse(it.publicKeyScript)) }.getOrNull() }
            if (version != null && version > 1) return violation("input $i spends a segwit version $version output")
            val isTaproot = spent != null && Script.isPay2tr(spent.publicKeyScript)
            val allowed = if (isTaproot) setOf(SigHash.SIGHASH_DEFAULT, SigHash.SIGHASH_ALL) else setOf(SigHash.SIGHASH_ALL)
            val required = "but paying silent payment outputs requires SIGHASH_ALL"
            if (other.sighashType != null && other.sighashType !in allowed) return violation("input $i has sighash type ${other.sighashType}, $required")
            if (other.signatureSighashTypes.any { it !in allowed }) return violation("input $i has a signature of another sighash type, $required")
        }
        return null
    }

    /**
     * Resolve and vet the sighash type for an input: it must be defined for the script type
     * ([isDefined]), allowed by the [policy], and not the SIGHASH_SINGLE-without-output case.
     */
    private fun checkSighashType(inputIndex: Int, sighashType: Int, isDefined: (Int) -> Boolean, policy: SignPolicy): UpdateFailure? = when {
        !isDefined(sighashType) -> UpdateFailure.UnsupportedSighashType(inputIndex, sighashType)
        sighashType !in policy.allowedSighashTypes -> UpdateFailure.SighashTypeNotAllowed(inputIndex, sighashType)
        SigHash.isHashSingle(sighashType) && inputIndex >= global.tx.txOut.size -> UpdateFailure.SighashSingleWithoutMatchingOutput(inputIndex)
        else -> null
    }

    private fun signNonWitness(priv: PrivateKey, inputIndex: Int, input: Input.NonWitnessInput.PartiallySignedNonWitnessInput, global: Global, policy: SignPolicy): Either<UpdateFailure, Pair<Input.NonWitnessInput.PartiallySignedNonWitnessInput, ByteVector>> {
        val sighashType = input.sighashType ?: SigHash.SIGHASH_ALL
        checkSighashType(inputIndex, sighashType, SigHash::isValidEcdsa, policy)?.let { return Either.Left(it) }
        val txIn = global.tx.txIn[inputIndex]
        val redeemScript = when (input.redeemScript) {
            null -> runCatching {
                Script.parse(input.inputTx.txOut[txIn.outPoint.index.toInt()].publicKeyScript)
            }.getOrElse {
                return Either.Left(UpdateFailure.InvalidNonWitnessUtxo("failed to parse redeem script"))
            }
            else -> {
                // If a redeem script is provided in the partially signed input, the utxo must be a p2sh for that script.
                val p2sh = Script.write(Script.pay2sh(input.redeemScript))
                if (!input.inputTx.txOut[txIn.outPoint.index.toInt()].publicKeyScript.contentEquals(p2sh)) {
                    return Either.Left(UpdateFailure.InvalidNonWitnessUtxo("redeem script does not match non-witness utxo scriptPubKey"))
                } else {
                    input.redeemScript
                }
            }
        }
        if (!scriptReferencesKey(redeemScript, priv.publicKey())) return Either.Left(UpdateFailure.KeyDoesNotMatchInput(inputIndex))
        val sig = ByteVector(Transaction.signInput(global.tx, inputIndex, redeemScript, sighashType, input.amount, SigVersion.SIGVERSION_BASE, priv))
        return Either.Right(Pair(input.copy(partialSigs = input.partialSigs + (priv.publicKey() to sig)), sig))
    }

    /**
     * Whether [script] can be satisfied by [pub]: it pushes the key itself (P2PK, multisig) or its
     * HASH160 (P2PKH script code, P2WPKH program). Only a necessary condition, but it costs nothing
     * and stops a host from collecting signatures for keys the input cannot use.
     */
    private fun scriptReferencesKey(script: List<ScriptElt>, pub: PublicKey): Boolean {
        val hash = ByteVector(pub.hash160())
        return script.any { it is OP_PUSHDATA && (it.data == pub.value || it.data == hash) }
    }

    private fun signWitness(priv: PrivateKey, inputIndex: Int, input: Input.WitnessInput.PartiallySignedWitnessInput, global: Global, policy: SignPolicy, isSpendKey: Boolean): Either<UpdateFailure, Pair<Input.WitnessInput.PartiallySignedWitnessInput, ByteVector>> {
        val pubkeyScript = runCatching {
            Script.parse(input.txOut.publicKeyScript)
        }.getOrElse {
            return Either.Left(UpdateFailure.InvalidWitnessUtxo("failed to parse pubkeyScript"))
        }
        // Taproot carries its own, different allow-list (0x00 is valid there and invalid here), so
        // it is checked inside its own branch below.
        val ecdsaSighashType = input.sighashType ?: SigHash.SIGHASH_ALL
        if (!Script.isPay2tr(pubkeyScript)) {
            checkSighashType(inputIndex, ecdsaSighashType, SigHash::isValidEcdsa, policy)?.let { return Either.Left(it) }
        }
        // BIP-143 P2WPKH script code is `OP_DUP OP_HASH160 <pubKeyHash> OP_EQUALVERIFY OP_CHECKSIG`
        // (i.e. pay2pkh of the pubkey hash from the witness program). PSBT does NOT carry a
        // witnessScript for P2WPKH, so we derive the signing script inline rather than relying on
        // the caller to splice one in temporarily.
        fun signP2wpkh(program: List<ScriptElt>): Either<UpdateFailure, Pair<Input.WitnessInput.PartiallySignedWitnessInput, ByteVector>> {
            if (!scriptReferencesKey(program, priv.publicKey())) return Either.Left(UpdateFailure.KeyDoesNotMatchInput(inputIndex))
            val pubkeyHash = (program[1] as OP_PUSHDATA).data.toByteArray()
            val signingScript = Script.pay2pkh(pubkeyHash)
            val sig = ByteVector(Transaction.signInput(global.tx, inputIndex, signingScript, ecdsaSighashType, input.amount, SigVersion.SIGVERSION_WITNESS_V0, priv))
            return Either.Right(Pair(input.copy(partialSigs = input.partialSigs + (priv.publicKey() to sig)), sig))
        }

        fun signWitnessScript(witnessScript: List<ScriptElt>): Either<UpdateFailure, Pair<Input.WitnessInput.PartiallySignedWitnessInput, ByteVector>> {
            if (!scriptReferencesKey(witnessScript, priv.publicKey())) return Either.Left(UpdateFailure.KeyDoesNotMatchInput(inputIndex))
            val sig = ByteVector(Transaction.signInput(global.tx, inputIndex, witnessScript, ecdsaSighashType, input.amount, SigVersion.SIGVERSION_WITNESS_V0, priv))
            return Either.Right(Pair(input.copy(partialSigs = input.partialSigs + (priv.publicKey() to sig)), sig))
        }

        return when {
            Script.isPay2wpkh(pubkeyScript) -> signP2wpkh(pubkeyScript)
            Script.isPay2wsh(pubkeyScript) -> when {
                input.witnessScript == null -> Either.Left(UpdateFailure.InvalidWitnessUtxo("missing witness script"))
                pubkeyScript != Script.pay2wsh(input.witnessScript) -> Either.Left(UpdateFailure.InvalidWitnessUtxo("witness script does not match redeemScript or scriptPubKey"))
                else -> signWitnessScript(input.witnessScript)
            }
            Script.isPay2tr(pubkeyScript) -> {
                val sighashType = input.sighashType ?: SigHash.SIGHASH_DEFAULT
                val actualOutputKey = Script.pay2trOutputKey(pubkeyScript)
                // Two ways to hold a taproot key:
                //  - BIP-86 key path: `priv` is the internal key and the no-script TapTweak is applied.
                //  - a received silent payment (BIP-352 / BIP-376): the watching wallet supplies
                //    `PSBT_IN_SP_TWEAK`, we sign with `d = b_spend + tweak`, and `d`'s x-only key *is*
                //    the output key (silent-payment outputs carry no TapTweak). Only when the caller
                //    vouched for `priv` as its spend key, see [signSilentPaymentInput].
                // Either way the key we would sign with must reproduce the output key committed to by
                // the scriptPubKey, rather than trusting any declared PSBT field. Checking the script is
                // strictly stronger: it also rejects outputs that commit to a script tree (where the
                // correct tweak is the merkle-root one), which would otherwise yield a silently invalid
                // signature.
                val signingKey: PrivateKey
                val tweak: Crypto.TaprootTweak?
                if (isSpendKey) {
                    val spTweak = runCatching { input.silentPaymentTweak }
                        .getOrElse { return Either.Left(UpdateFailure.CannotSignInput(inputIndex, "malformed silent payment tweak")) }
                        ?: return Either.Left(UpdateFailure.CannotSignInput(inputIndex, "not a silent payment: the input has no PSBT_IN_SP_TWEAK"))
                    if (input.declaresOtherSilentPaymentSpendKey(priv.publicKey())) {
                        return Either.Left(UpdateFailure.CannotSignInput(inputIndex, "PSBT_IN_SP_SPEND_BIP32_DERIVATION names another spend key"))
                    }
                    signingKey = runCatching { SilentPaymentSpending.deriveSpendingPrivateKey(priv, spTweak) }
                        .getOrElse { return Either.Left(UpdateFailure.CannotSignInput(inputIndex, "invalid silent payment tweak")) }
                    tweak = null
                } else {
                    signingKey = priv
                    tweak = Crypto.TaprootTweak.NoScriptTweak
                }
                val expectedOutputKey = if (tweak == null) signingKey.xOnlyPublicKey() else signingKey.xOnlyPublicKey().outputKey(tweak).first
                // Guard before `hashForSigningSchnorr`, whose own `require` used to accept any negative
                // value (a PSBT declaring 0xFFFFFFFF parses to -1) and *throws* for values like 0x41
                // (or SIGHASH_SINGLE past the last output) instead of returning a failure.
                val sighashFailure = checkSighashType(inputIndex, sighashType, SigHash::isValidTaproot, policy)
                when {
                    sighashFailure != null -> Either.Left(sighashFailure)
                    actualOutputKey == null ->
                        Either.Left(UpdateFailure.InvalidWitnessUtxo("could not read the taproot output key"))
                    actualOutputKey != expectedOutputKey ->
                        if (tweak == null) Either.Left(UpdateFailure.CannotSignInput(inputIndex, "silent payment tweak does not reproduce the output key"))
                        else Either.Left(taprootKeyPathRefusal(inputIndex, input, signingKey.xOnlyPublicKey(), actualOutputKey))
                    else -> {
                        // When spending taproot inputs, we include *all* of the transaction's inputs in the signed hash.
                        val spentOutputs = this.inputs.mapIndexedNotNull { idx, txIn -> txIn.witnessUtxo ?: txIn.nonWitnessUtxo?.txOut?.get(this.global.tx.txIn[idx].outPoint.index.toInt()) }
                        if (spentOutputs.size != this.inputs.size) {
                            Either.Left(UpdateFailure.InvalidInput("missing txOut for one of our inputs"))
                        } else {
                            val sig = if (tweak == null) {
                                Crypto.signSchnorr(global.tx.hashForSigningTaprootKeyPath(inputIndex, spentOutputs, sighashType), signingKey, null)
                            } else {
                                Transaction.signInputTaprootKeyPath(signingKey, global.tx, inputIndex, spentOutputs, sighashType, null)
                            }
                            // BIP-341: a 64-byte signature implies SIGHASH_DEFAULT, and a 65-byte one
                            // whose trailing byte is 0x00 is *invalid* — that rule exists to stop
                            // 64-byte signatures being malleated into 65-byte ones. So append the
                            // byte only for non-default sighash types.
                            val sigAndSighashType =
                                if (sighashType != SigHash.SIGHASH_DEFAULT) sig.concat(sighashType.toByte()) else sig
                            Either.Right(Pair(input.copy(taprootKeySignature = sigAndSighashType), sigAndSighashType))
                        }
                    }
                }
            }
            Script.isPay2sh(pubkeyScript) -> when {
                input.redeemScript == null -> Either.Left(UpdateFailure.InvalidWitnessUtxo("missing redeem script"))
                pubkeyScript != Script.pay2sh(input.redeemScript) -> Either.Left(UpdateFailure.InvalidWitnessUtxo("redeem script does not match witness utxo scriptPubKey"))
                Script.isPay2wpkh(input.redeemScript) -> signP2wpkh(input.redeemScript)
                Script.isPay2wsh(input.redeemScript) -> when {
                    input.witnessScript == null -> Either.Left(UpdateFailure.InvalidWitnessUtxo("missing witness script"))
                    input.redeemScript != Script.pay2wsh(input.witnessScript) -> Either.Left(UpdateFailure.InvalidWitnessUtxo("witness script does not match redeemScript or scriptPubKey"))
                    else -> signWitnessScript(input.witnessScript)
                }
                else -> Either.Left(UpdateFailure.InvalidWitnessUtxo("redeem script is not a supported segwit witness program"))
            }
            // Any other witness program (v1 with a non-32-byte program, v2..v16) has no defined
            // signing semantics today. Signing it with BIP-143 over a caller-supplied script would
            // produce a meaningless signature, so refuse.
            else -> Either.Left(UpdateFailure.CannotSignInput(inputIndex, "unsupported witness program"))
        }
    }

    /**
     * Pick the most accurate reason a taproot key-path signature cannot satisfy this input.
     *
     * The *decision* was already made by the output-key comparison in [signWitness]; this only
     * explains it, so nothing here is trusted to permit a signature. Both signals are advisory:
     * the tapleaf hashes attached to our own `PSBT_IN_TAP_BIP32_DERIVATION` entry, and a declared
     * `PSBT_IN_TAP_MERKLE_ROOT` that verifiably reproduces the output key being spent.
     */
    private fun taprootKeyPathRefusal(
        inputIndex: Int,
        input: Input,
        signingKey: XonlyPublicKey,
        actualOutputKey: XonlyPublicKey,
    ): UpdateFailure {
        // The PSBT declares our key with tapleaf hashes: it signs via a script path, not the key path.
        if (input.taprootDerivationPaths[signingKey]?.leaves?.isNotEmpty() == true) {
            return UpdateFailure.CannotSignTaprootScriptPathKey(inputIndex)
        }
        // A declared merkle root that reproduces the output key proves this is a script tree.
        val merkleRoot = input.taprootMerkleRoot
        val provenRoot = merkleRoot?.takeIf { signingKey.outputKey(it).first == actualOutputKey }
        return UpdateFailure.CannotSignTaprootScriptTree(inputIndex, provenRoot)
    }

    /**
     * Implements the PSBT finalizer role: finalizes a given segwit input.
     * This will clear all fields from the input except the utxo, scriptSig, scriptWitness and unknown entries.
     * It also removes `PSBT_IN_SP_TWEAK` and `PSBT_IN_SP_SPEND_BIP32_DERIVATION`, which tie the output to the spend key (BIP-376).
     * It fails if the input states a sighash type and holds a signature with another one (BIP-174).
     *
     * @param outPoint input that should be finalized.
     * @param scriptWitness witness script.
     * @return a psbt with the given input finalized.
     */
    fun finalizeWitnessInput(outPoint: OutPoint, scriptWitness: ScriptWitness): Either<UpdateFailure, Psbt> {
        val inputIndex = global.tx.txIn.indexOfFirst { it.outPoint == outPoint }
        if (inputIndex < 0) return Either.Left(UpdateFailure.InvalidInput("psbt transaction does not spend the provided outpoint"))
        return finalizeWitnessInput(inputIndex, scriptWitness)
    }

    /**
     * Implements the PSBT finalizer role: finalizes a given segwit input.
     * This will clear all fields from the input except the utxo, scriptSig, scriptWitness and unknown entries.
     * It also removes `PSBT_IN_SP_TWEAK` and `PSBT_IN_SP_SPEND_BIP32_DERIVATION`, which tie the output to the spend key (BIP-376).
     * It fails if the input states a sighash type and holds a signature with another one (BIP-174).
     *
     * @param inputIndex index of the input that should be finalized.
     * @param scriptWitness witness script.
     * @return a psbt with the given input finalized.
     */
    fun finalizeWitnessInput(inputIndex: Int, scriptWitness: ScriptWitness): Either<UpdateFailure, Psbt> {
        if (inputIndex >= inputs.size) return Either.Left(UpdateFailure.InvalidInput("input index must exist in the input tx"))
        return when (val input = inputs[inputIndex].resolveWitnessInput(global.tx.txIn[inputIndex].outPoint)) {
            is Input.PartiallySignedInputWithoutUtxo -> Either.Left(UpdateFailure.CannotFinalizeInput(inputIndex, "cannot finalize: input is missing utxo details"))
            is Input.NonWitnessInput.PartiallySignedNonWitnessInput -> Either.Left(UpdateFailure.CannotFinalizeInput(inputIndex, "cannot finalize: input is a non-segwit input"))
            is Input.WitnessInput.PartiallySignedWitnessInput -> {
                if (!input.signaturesMatchSighashType) return Either.Left(UpdateFailure.CannotFinalizeInput(inputIndex, SIGHASH_MISMATCH))
                val scriptSig = input.redeemScript?.let { script -> listOf(OP_PUSHDATA(Script.write(script))) } // p2sh-embedded segwit
                val unknown = input.unknown.filterNot { Bip374Fields.isInputSpendingEntry(it) || UncompressedKeyFields.isInputEntry(it) }
                val finalizedInput = Input.WitnessInput.FinalizedWitnessInput(input.txOut, input.nonWitnessUtxo, scriptWitness, scriptSig, input.ripemd160, input.sha256, input.hash160, input.hash256, unknown)
                Either.Right(this.copy(inputs = this.inputs.updated(inputIndex, finalizedInput)))
            }
            else -> Either.Left(UpdateFailure.CannotFinalizeInput(inputIndex, ("cannot finalize: input has already been finalized")))
        }
    }

    /**
     * Implements the PSBT finalizer role: finalizes a given non-segwit input.
     * This will clear all fields from the input except the utxo, scriptSig and unknown entries.
     * It fails if the input states a sighash type and holds a signature with another one (BIP-174).
     *
     * @param outPoint input that should be finalized.
     * @param scriptSig signature script.
     * @return a psbt with the given input finalized.
     */
    fun finalizeNonWitnessInput(outPoint: OutPoint, scriptSig: List<ScriptElt>): Either<UpdateFailure, Psbt> {
        val inputIndex = global.tx.txIn.indexOfFirst { it.outPoint == outPoint }
        if (inputIndex < 0) return Either.Left(UpdateFailure.InvalidInput("psbt transaction does not spend the provided outpoint"))
        return finalizeNonWitnessInput(inputIndex, scriptSig)
    }

    /**
     * Implements the PSBT finalizer role: finalizes a given non-segwit input.
     * This will clear all fields from the input except the utxo, scriptSig and unknown entries.
     * It fails if the input states a sighash type and holds a signature with another one (BIP-174).
     *
     * @param inputIndex index of the input that should be finalized.
     * @param scriptSig signature script.
     * @return a psbt with the given input finalized.
     */
    fun finalizeNonWitnessInput(inputIndex: Int, scriptSig: List<ScriptElt>): Either<UpdateFailure, Psbt> {
        if (inputIndex >= inputs.size) return Either.Left(UpdateFailure.InvalidInput("input index must exist in the input tx"))
        return when (val input = inputs[inputIndex].resolveWitnessInput(global.tx.txIn[inputIndex].outPoint)) {
            is Input.PartiallySignedInputWithoutUtxo -> Either.Left(UpdateFailure.CannotFinalizeInput(inputIndex, "cannot finalize: input is missing utxo details"))
            is Input.WitnessInput.PartiallySignedWitnessInput -> Either.Left(UpdateFailure.CannotFinalizeInput(inputIndex, "cannot finalize: input is a segwit input"))
            is Input.NonWitnessInput.PartiallySignedNonWitnessInput -> {
                if (!input.signaturesMatchSighashType) return Either.Left(UpdateFailure.CannotFinalizeInput(inputIndex, SIGHASH_MISMATCH))
                val finalizedInput = Input.NonWitnessInput.FinalizedNonWitnessInput(input.inputTx, input.outputIndex, scriptSig, input.ripemd160, input.sha256, input.hash160, input.hash256, input.unknown.filterNot(UncompressedKeyFields::isInputEntry))
                Either.Right(this.copy(inputs = this.inputs.updated(inputIndex, finalizedInput)))
            }
            else -> Either.Left(UpdateFailure.CannotFinalizeInput(inputIndex, ("cannot finalize: input has already been finalized")))
        }
    }

    /**
     * Implements the PSBT extractor role: extracts a valid transaction from the psbt data.
     * If it has silent payment outputs, they must pass [verifySilentPaymentOutputs] (BIP-375).
     *
     * @return a fully signed, ready-to-broadcast transaction.
     */
    fun extract(): Either<UpdateFailure, Transaction> {
        val (finalTxsIn, utxos) = global.tx.txIn.zip(inputs).map { (txIn, input) ->
            val finalTxIn = txIn.copy(
                witness = input.scriptWitness ?: ScriptWitness.empty,
                signatureScript = input.scriptSig?.let { ByteVector(Script.write(it)) } ?: ByteVector.empty
            )
            val utxo = when (input) {
                is Input.NonWitnessInput.FinalizedNonWitnessInput -> {
                    if (input.inputTx.txid != txIn.outPoint.txid) return Either.Left(UpdateFailure.CannotExtractTx("non-witness utxo does not match unsigned tx input"))
                    if (input.inputTx.txOut.size <= txIn.outPoint.index) return Either.Left(UpdateFailure.CannotExtractTx("non-witness utxo index out of bounds"))
                    input.inputTx.txOut[txIn.outPoint.index.toInt()]
                }
                is Input.WitnessInput.FinalizedWitnessInput -> input.txOut
                else -> return Either.Left(UpdateFailure.CannotExtractTx("some utxos are missing"))
            }
            Pair(finalTxIn, txIn.outPoint to utxo)
        }.unzip()
        val finalTx = global.tx.copy(txIn = finalTxsIn)
        return try {
            Transaction.correctlySpends(finalTx, utxos.toMap(), ScriptFlags.STANDARD_SCRIPT_VERIFY_FLAGS)
            verifySilentPaymentOutputs().map { finalTx }
        } catch (_: Exception) {
            Either.Left(UpdateFailure.CannotExtractTx("extracted transaction doesn't pass standard script validation"))
        }
    }

    /**
     * Compute the fees paid by the PSBT.
     * Note that if some inputs have not been updated yet, the fee cannot be computed.
     */
    fun computeFees(): Satoshi? {
        val inputAmounts = inputs.map { input ->
            when (input) {
                is Input.WitnessInput -> input.amount
                is Input.NonWitnessInput -> input.amount
                else -> null
            }
        }
        return when {
            inputAmounts.any { it == null } -> null
            else -> {
                val amountOut = global.tx.txOut.sumOf { it.amount.sat }.toSatoshi()
                val amountIn = inputAmounts.filterNotNull().sumOf { it.sat }.toSatoshi()
                amountIn - amountOut
            }
        }
    }

    @Suppress("ConstPropertyName")
    companion object {

        /** Bits of `PSBT_GLOBAL_TX_MODIFIABLE` (BIP-370). */
        private const val INPUTS_MODIFIABLE = 0x01
        private const val OUTPUTS_MODIFIABLE = 0x02
        private const val HAS_SIGHASH_SINGLE = 0x04

        private const val SIGHASH_MISMATCH = "cannot finalize: a signature does not match PSBT_IN_SIGHASH_TYPE"

        /** Only version 0 is supported for now. */
        const val Version: Long = 0

        /**
         * Implements the PSBT combiner role: combines multiple psbts for the same unsigned transaction.
         *
         * @param psbts partially signed bitcoin transactions to combine.
         * @return a psbt that contains data from all the input psbts.
         */
        @JvmStatic
        fun combine(vararg psbts: Psbt): Either<UpdateFailure, Psbt> {
            return when {
                psbts.map { it.global.tx.txid }.toSet().size != 1 -> Either.Left(UpdateFailure.CannotCombine("cannot combine psbts for distinct transactions"))
                psbts.map { it.inputs.size }.toSet() != setOf(psbts[0].global.tx.txIn.size) -> Either.Left(UpdateFailure.CannotCombine("some psbts have an invalid number of inputs"))
                psbts.map { it.outputs.size }.toSet() != setOf(psbts[0].global.tx.txOut.size) -> Either.Left(UpdateFailure.CannotCombine("some psbts have an invalid number of outputs"))
                else -> {
                    // An optional field any of the PSBTs states is data, and the combiner keeps it.
                    val global = psbts[0].global.copy(
                        unknown = combineUnknown(psbts.map { it.global.unknown }),
                        extendedPublicKeys = combineExtendedPublicKeys(psbts.map { it.global.extendedPublicKeys }),
                        txModifiable = mergeTxModifiable(psbts),
                        explicitVersion = psbts.any { it.global.explicitVersion },
                        inputsOmittingSequence = psbts.map { it.global.inputsOmittingSequence }.reduce { a, b -> a intersect b }
                    )
                    val combined = Psbt(
                        global,
                        global.tx.txIn.indices.map { i -> combineInput(global.tx.txIn[i], psbts.map { it.inputs[i] }) },
                        global.tx.txOut.indices.map { i -> combineOutput(psbts.map { it.outputs[i] }) }
                    )
                    Either.Right(combined)
                }
            }
        }

        /**
         * `PSBT_GLOBAL_TX_MODIFIABLE` for a PSBT made from [psbts], in any order: inputs or outputs are modifiable only if
         * every PSBT says so, as a signature in any of them may rule it out, and an absent field says they are not. Every
         * other bit is kept if any PSBT has it. The first PSBT decides the version, and v0 does not allow the field.
         */
        private fun mergeTxModifiable(psbts: Array<out Psbt>): Byte? {
            if (psbts[0].global.version < 2 || psbts.all { it.global.txModifiable == null }) return psbts[0].global.txModifiable
            val flags = psbts.map { it.global.txModifiable?.toInt() ?: 0 }
            val modifiable = INPUTS_MODIFIABLE or OUTPUTS_MODIFIABLE
            return ((flags.reduce(Int::and) and modifiable) or (flags.reduce(Int::or) and modifiable.inv())).toByte()
        }

        private fun combineUnknown(unknowns: List<List<DataEntry>>): List<DataEntry> = unknowns.flatten().associateBy { it.key }.values.toList()

        private fun combineExtendedPublicKeys(keys: List<List<ExtendedPublicKeyWithMaster>>): List<ExtendedPublicKeyWithMaster> = keys.flatten().associateBy { it.extendedPublicKey }.values.toList()

        private fun combineInput(txIn: TxIn, inputs: List<Input>): Input = createInput(
            txIn,
            inputs.firstNotNullOfOrNull { it.nonWitnessUtxo },
            inputs.firstNotNullOfOrNull { it.witnessUtxo },
            inputs.firstNotNullOfOrNull { it.sighashType },
            inputs.flatMap { it.partialSigs.toList() }.toMap(),
            inputs.flatMap { it.derivationPaths.toList() }.toMap(),
            inputs.firstNotNullOfOrNull { it.redeemScript },
            inputs.firstNotNullOfOrNull { it.witnessScript },
            inputs.firstNotNullOfOrNull { it.scriptSig },
            inputs.firstNotNullOfOrNull { it.scriptWitness },
            inputs.flatMap { it.ripemd160 }.toSet(),
            inputs.flatMap { it.sha256 }.toSet(),
            inputs.flatMap { it.hash160 }.toSet(),
            inputs.flatMap { it.hash256 }.toSet(),
            inputs.firstNotNullOfOrNull { it.taprootKeySignature },
            inputs.flatMap { it.taprootDerivationPaths.toList() }.toMap(),
            inputs.firstNotNullOfOrNull { it.taprootInternalKey },
            combineUnknown(inputs.map { it.unknown })
        )

        private fun combineOutput(outputs: List<Output>): Output = createOutput(
            outputs.firstNotNullOfOrNull { it.redeemScript },
            outputs.firstNotNullOfOrNull { it.witnessScript },
            outputs.flatMap { it.derivationPaths.toList() }.toMap(),
            outputs.firstNotNullOfOrNull { it.taprootInternalKey },
            outputs.flatMap { it.taprootDerivationPaths.toList() }.toMap(),
            combineUnknown(outputs.map { it.unknown })
        )

        /**
         * Joins multiple distinct PSBTs with different inputs and outputs into one PSBT with inputs and outputs from all of
         * the PSBTs. No input in any of the PSBTs can be in more than one of the PSBTs.
         *
         * @param psbts partially signed bitcoin transactions to join.
         * @return a psbt that contains data from all the input psbts.
         */
        @JvmStatic
        fun join(vararg psbts: Psbt): Either<UpdateFailure, Psbt> {
            return when {
                psbts.isEmpty() -> Either.Left(UpdateFailure.CannotJoin("no psbt provided"))
                psbts.map { it.global.version }.toSet().size != 1 -> Either.Left(UpdateFailure.CannotJoin("cannot join psbts with different versions"))
                psbts.map { it.global.tx.version }.toSet().size != 1 -> Either.Left(UpdateFailure.CannotJoin("cannot join psbts with different tx versions"))
                psbts.map { it.global.tx.lockTime }.toSet().size != 1 -> Either.Left(UpdateFailure.CannotJoin("cannot join psbts with different tx lockTime"))
                psbts.any { it.global.tx.txIn.size != it.inputs.size || it.global.tx.txOut.size != it.outputs.size } -> Either.Left(UpdateFailure.CannotJoin("some psbts have an invalid number of inputs/outputs"))
                psbts.flatMap { it.global.tx.txIn.map { txIn -> txIn.outPoint } }.toSet().size != psbts.sumOf { it.global.tx.txIn.size } -> Either.Left(UpdateFailure.CannotJoin("cannot join psbts that spend the same input"))
                else -> {
                    val global = psbts[0].global.copy(
                        tx = psbts[0].global.tx.copy(
                            txIn = psbts.flatMap { it.global.tx.txIn },
                            txOut = psbts.flatMap { it.global.tx.txOut }
                        ),
                        extendedPublicKeys = psbts.flatMap { it.global.extendedPublicKeys }.distinct(),
                        unknown = psbts.flatMap { it.global.unknown }.distinct(),
                        txModifiable = mergeTxModifiable(psbts),
                        explicitVersion = psbts.any { it.global.explicitVersion },
                        // The inputs are distinct (checked above), so each keeps whatever its own PSBT said.
                        inputsOmittingSequence = psbts.flatMap { it.global.inputsOmittingSequence }.toSet()
                    )
                    Either.Right(psbts[0].copy(
                        global = global,
                        inputs = psbts.flatMap { it.inputs },
                        outputs = psbts.flatMap { it.outputs }
                    ))
                }
            }
        }

        @JvmStatic
        fun write(psbt: Psbt): ByteVector {
            val output = ByteArrayOutput()
            PsbtWriter.write(psbt, output)
            return ByteVector(output.toByteArray())
        }

        @JvmStatic
        fun write(psbt: Psbt, out: com.gorunjinian.vaultovich.io.Output): Unit =
            PsbtWriter.write(psbt, out)

        @JvmStatic
        fun read(input: ByteVector): Either<ParseFailure, Psbt> = read(ByteArrayInput(input.toByteArray()))

        @JvmStatic
        fun read(input: ByteArray): Either<ParseFailure, Psbt> = read(ByteArrayInput(input))

        /**
         * Parse a PSBT. Never throws on malformed input: the bytes come from an untrusted host, so
         * anything the reader does not handle explicitly is reported as [ParseFailure.InvalidContent].
         */
        @JvmStatic
        fun read(input: com.gorunjinian.vaultovich.io.Input): Either<ParseFailure, Psbt> =
            try {
                PsbtReader.read(input)
            } catch (_: Exception) {
                Either.Left(ParseFailure.InvalidContent)
            }
    }

}

