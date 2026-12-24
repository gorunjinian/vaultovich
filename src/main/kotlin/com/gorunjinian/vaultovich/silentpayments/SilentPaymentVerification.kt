package com.gorunjinian.vaultovich.silentpayments

import com.gorunjinian.vaultovich.ByteVector
import com.gorunjinian.vaultovich.ByteVector32
import com.gorunjinian.vaultovich.Crypto
import com.gorunjinian.vaultovich.Input
import com.gorunjinian.vaultovich.LexicographicalOrdering
import com.gorunjinian.vaultovich.OP_PUSHDATA
import com.gorunjinian.vaultovich.Psbt
import com.gorunjinian.vaultovich.PublicKey
import com.gorunjinian.vaultovich.Script
import com.gorunjinian.vaultovich.ScriptTree
import com.gorunjinian.vaultovich.UncompressedKeyFields
import com.gorunjinian.vaultovich.UpdateFailure
import com.gorunjinian.vaultovich.XonlyPublicKey
import com.gorunjinian.vaultovich.byteVector32
import com.gorunjinian.vaultovich.silentpayments.SilentPaymentInputs.SpInputKind
import com.gorunjinian.vaultovich.taprootMerkleRoot
import com.gorunjinian.vaultovich.utils.Either

/**
 * Checks that every output with `PSBT_OUT_SP_V0_INFO` really pays the silent payment address it names (BIP-375).
 *
 * Without this, a PSBT can name one recipient and pay another: `PSBT_OUT_SCRIPT` is what gets signed, and nothing in the
 * transaction ties it to the address. [Psbt.extract] calls this; [Psbt.sign] does not, so a signer that shows the address, or
 * relies on it in any other way, must call this first, or derive the scripts itself with [SilentPayments.deriveOutputs].
 *
 * It succeeds only if, for the scan key of every such output, the PSBT has a global ECDH share or one for each eligible input,
 * all of them have valid DLEQ proofs, and the scripts derived from them are the ones in the PSBT. No private key is needed.
 * It also succeeds if the PSBT has no silent payment output. A PSBT that is still missing a share or a script fails.
 *
 * Inputs may be finalized or not. Which inputs count, and with which public key, depends on the outputs they spend. Those are
 * taken as the PSBT states them, so a signer should also have checked `PSBT_IN_WITNESS_UTXO` against the previous transaction.
 */
fun Psbt.verifySilentPaymentOutputs(): Either<UpdateFailure, Unit> = try {
    SilentPaymentVerifier(this).verify()
    Either.Right(Unit)
} catch (e: SilentPaymentVerifier.NotVerified) {
    Either.Left(UpdateFailure.SilentPaymentOutputsNotVerified(e.reason))
} catch (e: Exception) {
    // The field accessors throw on malformed values, and the reader keeps those (see Bip374Fields).
    Either.Left(UpdateFailure.SilentPaymentOutputsNotVerified("malformed silent payment data: ${e.message}"))
}

private class SilentPaymentVerifier(private val psbt: Psbt) {
    class NotVerified(val reason: String) : Exception(reason)

    private fun fail(reason: String): Nothing = throw NotVerified(reason)

    fun verify() {
        val recipients = psbt.outputs.mapIndexedNotNull { i, output -> output.silentPaymentInfo?.let { i to it } }
        if (recipients.isEmpty()) return

        val inputKeys = psbt.inputs.mapIndexedNotNull { i, input -> eligiblePublicKey(i, input)?.let { i to it } }
        if (inputKeys.isEmpty()) fail("no input is eligible for silent payments")
        val sum = combine(inputKeys.map { it.second }) ?: fail("the public keys of the eligible inputs sum to the point at infinity")

        val shares = recipients.distinctBy { (_, info) -> info.scanPubKey }.associate { (i, info) -> info.scanPubKey to ecdhShare(info.scanPubKey, i, inputKeys, sum) }
        val derived = SilentPayments.deriveOutputs(
            sum, psbt.global.tx.txIn.map { it.outPoint }, recipients.map { (_, info) -> SilentPayments.RecipientKeys(info.scanPubKey, info.spendPubKey) }
        ) { scanKey -> shares.getValue(scanKey) }

        for ((recipientIndex, outputKey) in derived.sortedBy { it.recipientIndex }) {
            val outputIndex = recipients[recipientIndex].first
            val script = psbt.global.tx.txOut[outputIndex].publicKeyScript
            if (script.isEmpty()) fail("output $outputIndex has no script yet")
            if (script != ByteVector(Script.write(Script.pay2tr(outputKey)))) fail("output $outputIndex does not pay its silent payment address")
        }
    }

    /**
     * The proven `a·B_scan` for [scanKey]: the global share if there is one, otherwise the sum of the inputs' shares. The proofs
     * of per-input shares are checked in both cases. Shares of ineligible inputs are ignored.
     */
    private fun ecdhShare(scanKey: PublicKey, outputIndex: Int, inputKeys: List<Pair<Int, PublicKey>>, sum: PublicKey): PublicKey {
        val inputShares = inputKeys.map { (i, publicKey) ->
            psbt.inputs[i].silentPaymentEcdhShares[scanKey]?.also { share ->
                val proof = psbt.inputs[i].silentPaymentDleqProofs[scanKey] ?: fail("the ECDH share of input $i has no DLEQ proof")
                if (!DleqProof.verify(publicKey, scanKey, share, proof.toByteArray())) fail("the DLEQ proof of input $i is invalid")
            }
        }
        psbt.global.silentPaymentEcdhShares[scanKey]?.let { share ->
            val proof = psbt.global.silentPaymentDleqProofs[scanKey] ?: fail("the global ECDH share has no DLEQ proof")
            if (!DleqProof.verify(sum, scanKey, share, proof.toByteArray())) fail("the global DLEQ proof is invalid")
            return share
        }
        val complete = inputShares.mapIndexed { n, share -> share ?: fail("input ${inputKeys[n].first} has no ECDH share for the scan key of output $outputIndex") }
        return combine(complete) ?: fail("the ECDH shares sum to the point at infinity")
    }

    /** The public key [input] adds to the BIP-352 sum, or null if receivers skip it. Fails if the PSBT doesn't tell. */
    private fun eligiblePublicKey(index: Int, input: Input): PublicKey? {
        val outPoint = psbt.global.tx.txIn[index].outPoint
        val spent = input.witnessUtxo ?: input.nonWitnessUtxo?.txOut?.getOrNull(outPoint.index.toInt()) ?: fail("input $index has no UTXO")
        val script = spent.publicKeyScript
        val witnessVersion = Script.getWitnessVersion(script)
        if (witnessVersion != null && witnessVersion > 1) fail("input $index spends a segwit version $witnessVersion output")

        val scriptSigPushes = input.scriptSig.orEmpty().filterIsInstance<OP_PUSHDATA>().map { it.data }
        val redeemScript = if (!Script.isPay2sh(script.toByteArray())) null else {
            // A finalized input has its redeem script in the scriptSig only.
            val redeem = input.redeemScript?.let { ByteVector(Script.write(it)) } ?: scriptSigPushes.lastOrNull() ?: fail("input $index has no redeem script")
            if (script != ByteVector(Script.write(Script.pay2sh(redeem.toByteArray())))) fail("input $index has a redeem script that does not match its output")
            redeem
        }
        val keyHash = when (SilentPaymentInputs.classify(script, redeemScript)) {
            SpInputKind.INELIGIBLE -> return null
            SpInputKind.P2TR -> {
                val outputKey = Script.pay2trOutputKey(script) ?: fail("input $index has no taproot output key")
                if (isProvenNums(input, outputKey)) return null
                return PublicKey(ByteVector("02") + outputKey.value).takeIf { it.isValid() } ?: fail("input $index has an invalid taproot output key")
            }
            SpInputKind.P2WPKH -> push(script, 1)
            SpInputKind.P2SH_P2WPKH -> push(redeemScript!!, 1)
            SpInputKind.P2PKH -> push(script, 2)
        }
        // The script commits to the key's hash, so it doesn't matter which field the key comes from. A finalized input has
        // it in the witness or scriptSig only.
        val uncompressed = input.unknown.filter(UncompressedKeyFields::isInputEntry).map { it.key.drop(1) }
        val candidates = (input.derivationPaths.keys + input.partialSigs.keys).map { it.value } + uncompressed + scriptSigPushes + input.scriptWitness?.stack.orEmpty()
        val key = candidates.firstOrNull { (it.size() == 33 || it.size() == 65) && ByteVector(Crypto.hash160(it)) == keyHash }
            ?: fail("input $index has no public key that matches the output it spends")
        // BIP-352: "only X-only and compressed public keys are permitted".
        if (key.size() != 33) return null
        return PublicKey(key).takeIf { it.isValid() } ?: fail("input $index has an invalid public key")
    }

    /**
     * Whether [outputKey] provably has the NUMS point as its internal key; receivers skip such an input (BIP-352). Naming the point
     * in `PSBT_IN_TAP_INTERNAL_KEY` proves nothing: it must give [outputKey] with the merkle root, or with the root that a
     * control block from `PSBT_IN_TAP_LEAF_SCRIPT` or the final witness leads to. If it doesn't, the input counts.
     */
    private fun isProvenNums(input: Input, outputKey: XonlyPublicKey): Boolean {
        val nums = XonlyPublicKey(SilentPaymentInputs.NUMS_H)
        val declaredRoot = input.taprootMerkleRoot.takeIf { input.taprootInternalKey == nums }
        val leafScripts = input.unknown
            .filter { it.key[0] == PSBT_IN_TAP_LEAF_SCRIPT && it.value.size() > 0 }
            .map { it.value.take(it.value.size() - 1) to it.key.drop(1) }
        val spentLeaf = input.scriptWitness?.stack?.let { SilentPaymentInputs.scriptPathLeaf(it) }
        val roots = listOfNotNull(declaredRoot) + (leafScripts + listOfNotNull(spentLeaf)).mapNotNull { (script, controlBlock) -> numsMerkleRoot(script, controlBlock) }
        return roots.any { nums.outputKey(it).first == outputKey }
    }

    /** The merkle root [controlBlock] leads to from [script] (BIP-341), if its internal key is the NUMS point. */
    private fun numsMerkleRoot(script: ByteVector, controlBlock: ByteVector): ByteVector32? {
        val pathSize = controlBlock.size() - 33
        if (pathSize < 0 || pathSize % 32 != 0 || pathSize / 32 > 128) return null
        if (controlBlock.slice(1, 33) != SilentPaymentInputs.NUMS_H) return null
        val leaf = ScriptTree.Leaf(script, controlBlock[0].toInt() and Script.TAPROOT_LEAF_MASK)
        return (0 until pathSize / 32).map { controlBlock.slice(33 + 32 * it, 65 + 32 * it).toByteArray().byteVector32() }.fold(leaf.hash()) { a, b ->
            Crypto.taggedHash(if (LexicographicalOrdering.isLessThan(a, b)) a.toByteArray() + b.toByteArray() else b.toByteArray() + a.toByteArray(), "TapBranch")
        }
    }

    private fun push(script: ByteVector, index: Int): ByteVector = (Script.parse(script)[index] as OP_PUSHDATA).data

    /** The sum of [keys], or null if it is the point at infinity. An intermediate sum may be (BIP-352 1.1.1). */
    private fun combine(keys: List<PublicKey>): PublicKey? {
        if (keys.any { !it.isValid() }) fail("a public key or ECDH share is not a valid point")
        return PublicKey.combine(keys)
    }

    private companion object {
        const val PSBT_IN_TAP_LEAF_SCRIPT: Byte = 0x15
    }
}
