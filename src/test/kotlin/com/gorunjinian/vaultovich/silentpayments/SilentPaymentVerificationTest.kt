package com.gorunjinian.vaultovich.silentpayments

import com.gorunjinian.vaultovich.ByteVector
import com.gorunjinian.vaultovich.ByteVector32
import com.gorunjinian.vaultovich.DataEntry
import com.gorunjinian.vaultovich.DeterministicWallet
import com.gorunjinian.vaultovich.Global
import com.gorunjinian.vaultovich.Input
import com.gorunjinian.vaultovich.KeyPath
import com.gorunjinian.vaultovich.KeyPathWithMaster
import com.gorunjinian.vaultovich.OP_0
import com.gorunjinian.vaultovich.OP_CHECKSIG
import com.gorunjinian.vaultovich.OP_PUSHDATA
import com.gorunjinian.vaultovich.OutPoint
import com.gorunjinian.vaultovich.Output
import com.gorunjinian.vaultovich.PrivateKey
import com.gorunjinian.vaultovich.Psbt
import com.gorunjinian.vaultovich.PublicKey
import com.gorunjinian.vaultovich.Satoshi
import com.gorunjinian.vaultovich.Script
import com.gorunjinian.vaultovich.ScriptElt
import com.gorunjinian.vaultovich.ScriptTree
import com.gorunjinian.vaultovich.ScriptWitness
import com.gorunjinian.vaultovich.SigHash
import com.gorunjinian.vaultovich.SignPolicy
import com.gorunjinian.vaultovich.Transaction
import com.gorunjinian.vaultovich.TxHash
import com.gorunjinian.vaultovich.TxIn
import com.gorunjinian.vaultovich.TxOut
import com.gorunjinian.vaultovich.UpdateFailure
import com.gorunjinian.vaultovich.XonlyPublicKey
import com.gorunjinian.vaultovich.utils.Either
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/** [verifySilentPaymentOutputs] and its use in [Psbt.extract], against the BIP-375 vectors and PSBTs built here. */
class SilentPaymentVerificationTest {

    // ------------------------------------------------------------------ BIP-375 vectors

    private class Vector(val valid: Boolean, val task: String, val description: String, val psbt: ByteArray)

    private val vectors = javaClass.getResourceAsStream("/bip375_test_vectors.tsv")!!.bufferedReader().readLines()
        .filterNot { it.startsWith("#") }
        .map { it.split("\t") }
        .map { (kind, task, description, psbt) -> Vector(kind == "valid", task, description, Base64.getDecoder().decode(psbt)) }

    /** Its input 1 has an uncompressed key, which the library keeps among the unknown entries. */
    private val uncompressedKeyVector = "can finalize: two mixed input types - only eligible inputs contribute ECDH shares (uncompressed P2PKH excluded)"

    private fun read(vector: Vector): Psbt = Psbt.read(vector.psbt).value(vector.description)

    private fun <L, R> Either<L, R>.value(message: String = ""): R {
        assertTrue("$message: expected Right, got $this", this is Either.Right)
        return (this as Either.Right).value
    }

    private fun reason(result: Either<UpdateFailure, *>, message: String = ""): String {
        val failure = (result as? Either.Left)?.value
        assertTrue("$message: expected SilentPaymentOutputsNotVerified, got $result", failure is UpdateFailure.SilentPaymentOutputsNotVerified)
        return (failure as UpdateFailure.SilentPaymentOutputsNotVerified).reason
    }

    @Test
    fun theReaderRefusesEveryVectorThatMustNotParse() {
        val malformed = vectors.filter { it.task == "fail_deserialize" }
        assertEquals(11, malformed.size)
        assertEquals(emptyList<String>(), malformed.filter { Psbt.read(it.psbt) is Either.Right }.map { it.description })
    }

    @Test
    fun acceptsEveryCompleteVector() {
        val complete = vectors.filter { it.valid && it.task == "finalize" }
        assertEquals(20, complete.size)
        for (vector in complete) read(vector).verifySilentPaymentOutputs().value(vector.description)
    }

    @Test
    fun acceptsEveryCompleteVectorOnceFinalized() {
        // The finalizer clears the derivation paths and redeem scripts, so the keys must come from the final scripts.
        for (vector in vectors.filter { it.valid && it.task == "finalize" }) {
            val finalized = finalizeAll(read(vector))
            finalized.verifySilentPaymentOutputs().value(vector.description)
            finalized.extract().value(vector.description)
            Psbt.read(Psbt.write(finalized)).value().extract().value(vector.description)
        }
    }

    @Test
    fun reportsWhatAnUnfinishedVectorIsMissing() {
        val unfinished = vectors.filter { it.valid && it.task != "finalize" }.associate { vector ->
            vector.description.substringAfter("in progress: ") to (read(vector).verifySilentPaymentOutputs() as? Either.Left)?.let { reason(it) }
        }
        assertEquals(
            mapOf(
                "two P2TR inputs, neither is signed" to null,
                "one P2TR input / one sp output with no ECDH shares when PSBT_OUT_SCRIPT field is not set" to "input 0 has no ECDH share for the scan key of output 0",
                "two inputs / one sp output, input 1 missing ECDH share when PSBT_OUT_SCRIPT field is not set" to "input 1 has no ECDH share for the scan key of output 0",
                "one input / two sp outputs, input 0 missing ECDH share for output 0 when PSBT_OUT_SCRIPT field is not set" to "input 0 has no ECDH share for the scan key of output 0",
                "two mixed input types - only eligible inputs contribute ECDH shares (bare OP_2 excluded, not a segwit v2 witness program)" to null,
                "large PSBT with nine mixed inputs / six outputs - some inputs signed" to null,
            ),
            unfinished
        )
    }

    @Test
    fun refusesEveryInvalidVectorForItsOwnReason() {
        val expected = mapOf(
            "ecdh coverage: only one ineligible P2SH multisig input when PSBT_OUT_SCRIPT set for sp output" to "no input is eligible",
            "ecdh coverage: missing PSBT_IN_SP_ECDH_SHARE field for input 0 when PSBT_OUT_SCRIPT set for sp output" to "input 0 has no ECDH share",
            "ecdh coverage: input 1 with no PSBT_IN_WITNESS_UTXO or PSBT_IN_NON_WITNESS_UTXO and no ECDH share" to "input 1 has no UTXO",
            "ecdh coverage: P2SH input 1 with no PSBT_IN_REDEEM_SCRIPT and no ECDH share" to "input 1 has no redeem script",
            "ecdh coverage: missing PSBT_IN_SP_DLEQ field for input when PSBT_IN_SP_ECDH_SHARE set" to "ECDH share of input 0 has no DLEQ proof",
            "ecdh coverage: invalid proof in PSBT_IN_SP_DLEQ field" to "DLEQ proof of input 0 is invalid",
            "ecdh coverage: invalid proof in PSBT_IN_SP_DLEQ field when PSBT_OUT_SCRIPT not set for sp output" to "DLEQ proof of input 0 is invalid",
            "ecdh coverage: missing PSBT_GLOBAL_SP_DLEQ field when PSBT_GLOBAL_SP_ECDH_SHARE set" to "global ECDH share has no DLEQ proof",
            "ecdh coverage: invalid proof in PSBT_GLOBAL_SP_DLEQ field" to "global DLEQ proof is invalid",
            "ecdh coverage: invalid proof in PSBT_GLOBAL_SP_DLEQ field when PSBT_OUT_SCRIPT not set for sp output" to "global DLEQ proof is invalid",
            "ecdh coverage: PSBT_GLOBAL_SP_DLEQ proven without input 1 (also missing PSBT_IN_BIP32_DERIVATION)" to "input 1 has no public key",
            "ecdh coverage: PSBT_GLOBAL_SP_ECDH_SHARE set when the only input is ineligible (P2TR with NUMS internal key)" to "no input is eligible",
            "ecdh coverage: eligible input keys sum to the point at infinity when PSBT_GLOBAL_SP_ECDH_SHARE set and PSBT_OUT_SCRIPT not set for sp output" to "point at infinity",
            "ecdh coverage: missing PSBT_IN_BIP32_DERIVATION field for input when PSBT_IN_SP_DLEQ set" to "input 0 has no public key",
            "ecdh coverage: output 1 missing ECDH share for scan key with one input / three sp outputs (different scan keys)" to "input 0 has no ECDH share for the scan key of output 1",
            "ecdh coverage: input 1 missing ECDH share for output 1 with two inputs / two sp outputs (different scan keys)" to "input 1 has no ECDH share for the scan key of output 1",
            "ecdh coverage: input 1 missing ECDH share for scan key with two inputs / one sp output" to "input 1 has no ECDH share",
            "ecdh coverage: P2WPKH PSBT_IN_BIP32_DERIVATION pubkey does not match scriptPubKey" to "input 1 has no public key",
            "ecdh coverage: P2PKH PSBT_IN_BIP32_DERIVATION pubkey does not match scriptPubKey" to "input 1 has no public key",
            "ecdh coverage: P2SH-P2WPKH PSBT_IN_BIP32_DERIVATION pubkey does not match scriptPubKey" to "input 1 has no public key",
            "ecdh coverage: global ECDH share computed from a PSBT_IN_BIP32_DERIVATION pubkey not matching scriptPubKey" to "input 1 has no public key",
            "ecdh coverage: P2TR input 1 with a NUMS PSBT_IN_TAP_INTERNAL_KEY that does not tweak to scriptPubKey and no ECDH share" to "input 1 has no ECDH share",
            "ecdh coverage: P2SH-P2WPKH input 1 with a non-P2WPKH PSBT_IN_REDEEM_SCRIPT that does not hash to scriptPubKey and no ECDH share" to "input 1 has a redeem script that does not match",
            "input eligibility: segwit version greater than 1 in transaction inputs with sp output" to "input 0 spends a segwit version 2 output",
            "input eligibility: segwit version greater than 1 supplied via PSBT_IN_NON_WITNESS_UTXO when PSBT_OUT_SCRIPT not set for sp output" to "input 0 spends a segwit version 2 output",
            "input eligibility: input signed before every sp output has PSBT_OUT_SCRIPT" to "input 0 has no ECDH share",
            "output scripts: P2TR input with NUMS internal key cannot derive sp output" to "no input is eligible",
            "output scripts: PSBT_OUT_SCRIPT does not match derived sp output" to "output 0 does not pay its silent payment address",
            "output scripts: two sp outputs (same scan / different spend keys) not sorted lexicographically by spend key" to "output 0 does not pay its silent payment address",
            "output scripts: k values assigned to wrong output indices with three sp outputs (same scan / spend keys)" to "output 1 does not pay its silent payment address",
            "output scripts: PSBT_OUT_SCRIPT set for sp output when the eligible input keys sum to the point at infinity" to "point at infinity",
        )
        // The rest break the signer's rules on sighash types and modifiable flags, with correct output scripts: see below.
        val refused = vectors.filter { !it.valid && it.task == "fail_sign" && it.description in expected }
        assertEquals(expected.size, refused.size)
        for (vector in refused) {
            val reason = reason(read(vector).verifySilentPaymentOutputs(), vector.description)
            assertTrue("${vector.description}: $reason", reason.contains(expected.getValue(vector.description)))
        }
        val others = vectors.filter { !it.valid && it.task == "fail_sign" && it.description !in expected }
        assertEquals(9, others.size)
        assertTrue(others.all { it.description.contains("SIGHASH") || it.description.contains("MODIFIABLE") })
        others.forEach { read(it).verifySilentPaymentOutputs().value(it.description) }
    }

    @Test
    fun signRefusesTheVectorsThatBreakTheSignersRules() {
        val expected = mapOf(
            "non-SIGHASH_ALL signature on input with sp output" to "input 0 has sighash type 2",
            "non-SIGHASH_ALL signature on input with sp output and PSBT_IN_SIGHASH_TYPE omitted" to "input 0 has a signature",
            "non-SIGHASH_ALL signature on ineligible input with sp output" to "input 1 has sighash type 2",
            "non-SIGHASH_ALL signature on ineligible input with sp output and PSBT_IN_SIGHASH_TYPE omitted" to "input 1 has a signature",
            "SIGHASH_NONE signature on taproot input with sp output" to "input 0 has sighash type 2",
            "SIGHASH_NONE signature on taproot input with sp output and PSBT_IN_SIGHASH_TYPE omitted" to "input 0 has a signature",
            "SIGHASH_ALL|ANYONECANPAY sighash type on input with sp output" to "input 0 has sighash type 129",
            "SIGHASH_DEFAULT sighash type on non-taproot input with sp output" to "input 0 has sighash type 0",
            "PSBT_GLOBAL_TX_MODIFIABLE Inputs/Outputs Modifiable flags not cleared when PSBT_OUT_SCRIPT set for sp output" to "modifiable",
            "segwit version greater than 1 in transaction inputs with sp output" to "input 0 spends a segwit version 2 output",
            "segwit version greater than 1 supplied via PSBT_IN_NON_WITNESS_UTXO when PSBT_OUT_SCRIPT not set for sp output" to "output 0 has no script yet",
            "input signed before every sp output has PSBT_OUT_SCRIPT" to "has no script yet",
        )
        val eligibility = vectors.filter { it.description.startsWith("input eligibility: ") }
        assertEquals(expected.keys, eligibility.map { it.description.removePrefix("input eligibility: ") }.toSet())
        for (vector in eligibility) {
            val psbt = read(vector)
            for (i in psbt.inputs.indices) {
                val failure = (psbt.sign(key(1), i, SignPolicy.Permissive) as Either.Left).value
                assertTrue("${vector.description}: $failure", failure is UpdateFailure.SilentPaymentRuleViolation && failure.index == i)
                val reason = (failure as UpdateFailure.SilentPaymentRuleViolation).reason
                assertTrue("${vector.description}: $reason", reason.contains(expected.getValue(vector.description.removePrefix("input eligibility: "))))
            }
        }
    }

    @Test
    fun theSignersRulesAllowEveryValidVector() {
        for (vector in vectors.filter { it.valid }) {
            val psbt = read(vector)
            val hasScripts = psbt.global.tx.txOut.none { it.publicKeyScript.isEmpty() }
            for (i in psbt.inputs.indices) {
                // The key is not one of the vector's, so signing fails, but later and for that reason.
                val failure = (psbt.sign(key(1), i, SignPolicy.Permissive) as Either.Left).value
                assertEquals("${vector.description}: $failure", hasScripts, failure !is UpdateFailure.SilentPaymentRuleViolation)
            }
        }
    }

    @Test
    fun signaturesByUncompressedKeysAreCheckedAndClearedLikeAnyOther() {
        val psbt = read(vectors.single { it.description == uncompressedKeyVector })
        val input = psbt.inputs[1] as Input.NonWitnessInput.PartiallySignedNonWitnessInput
        assertEquals(listOf("02", "06"), input.unknown.map { it.key.take(1).toHex() })
        assertEquals(psbt, Psbt.read(Psbt.write(psbt)).value())

        // The finalizer clears signatures and derivation paths, and keeps fields it doesn't know (BIP-174).
        val other = DataEntry(ByteVector("fc0101"), ByteVector("02"))
        val finalized = finalizeAll(psbt.copy(inputs = listOf(psbt.inputs[0], input.copy(unknown = input.unknown + other))))
        assertEquals(listOf(other), finalized.inputs[1].unknown)

        // The same signature, with SIGHASH_NONE as its type.
        val changed = input.copy(sighashType = SigHash.SIGHASH_ALL, unknown = input.unknown.map { if (it.key[0] == 0x02.toByte()) it.copy(value = it.value.update(it.value.size() - 1, 2)) else it })
        val mismatched = psbt.copy(inputs = listOf(psbt.inputs[0], changed))
        val refusal = (mismatched.finalizeNonWitnessInput(1, emptyList()) as? Either.Left)?.value
        assertTrue("$refusal", refusal is UpdateFailure.CannotFinalizeInput && refusal.reason.contains("PSBT_IN_SIGHASH_TYPE"))
        val violation = (mismatched.sign(key(1), 0, SignPolicy.Permissive) as Either.Left).value
        assertTrue("$violation", violation is UpdateFailure.SilentPaymentRuleViolation && violation.reason.contains("input 1 has a signature"))
    }

    /** Finalizes every input from the signatures the PSBT holds. */
    private fun finalizeAll(psbt: Psbt): Psbt = psbt.inputs.foldIndexed(psbt) { i, current, input ->
        val script = Script.parse((input.witnessUtxo ?: input.nonWitnessUtxo!!.txOut[psbt.global.tx.txIn[i].outPoint.index.toInt()]).publicKeyScript)
        val redeem = input.redeemScript
        val sigs = input.partialSigs.toList()
        val rawSig = input.unknown.firstOrNull { it.key[0] == 0x02.toByte() } // by an uncompressed key
        fun entry(type: Int) = input.unknown.first { it.key[0] == type.toByte() }
        when {
            Script.isPay2wpkh(script) || (redeem != null && Script.isPay2wpkh(redeem)) ->
                current.finalizeWitnessInput(i, ScriptWitness(listOf(sigs[0].second, sigs[0].first.value)))
            rawSig != null -> current.finalizeNonWitnessInput(i, listOf(OP_PUSHDATA(rawSig.value), OP_PUSHDATA(rawSig.key.drop(1))))
            Script.isPay2pkh(script) -> current.finalizeNonWitnessInput(i, listOf(OP_PUSHDATA(sigs[0].second), OP_PUSHDATA(sigs[0].first)))
            Script.isPay2sh(script) -> {
                val keys = redeem!!.filterIsInstance<OP_PUSHDATA>().map { it.data }
                val ordered = sigs.sortedBy { keys.indexOf(it.first.value) }.map { OP_PUSHDATA(it.second) }
                current.finalizeNonWitnessInput(i, listOf(OP_0) + ordered + OP_PUSHDATA(Script.write(redeem)))
            }
            input.taprootKeySignature != null -> current.finalizeWitnessInput(i, ScriptWitness(listOf(input.taprootKeySignature!!)))
            else -> current.finalizeWitnessInput(i, ScriptWitness(listOf(entry(0x14).value, entry(0x15).value.let { it.take(it.size() - 1) }, entry(0x15).key.drop(1))))
        }.value("input $i")
    }

    // ------------------------------------------------------------------ PSBTs built here

    private val master = DeterministicWallet.generate(ByteVector(ByteArray(32) { 61 }))
    private fun key(i: Int): PrivateKey = master.derivePrivateKey(KeyPath("m/84'/1'/0'/0/$i")).privateKey
    private fun bytes(script: List<ScriptElt>) = ByteVector(Script.write(script))
    private val recipient = SilentPaymentAddress(key(100).publicKey(), key(101).publicKey(), version = 0)

    private fun prevTx(script: List<ScriptElt>, salt: Int) = Transaction(
        2, listOf(TxIn(OutPoint(TxHash(ByteVector32(ByteArray(32) { salt.toByte() })), 0), ByteVector.empty, 0)), listOf(TxOut(Satoshi(100_000), bytes(script))), 0
    )

    private fun partial(prev: Transaction, keys: List<PublicKey>, redeem: List<ScriptElt>? = null, unknown: List<DataEntry> = emptyList()) =
        Input.WitnessInput.PartiallySignedWitnessInput(
            prev.txOut[0], prev, null, emptyMap(), keys.associateWith { KeyPathWithMaster(0, KeyPath.empty) }, redeem, null,
            emptySet(), emptySet(), emptySet(), emptySet(), null, emptyMap(), null, unknown
        )

    /** Pays [recipient] from [inputs], with the global share and proof of the sum [a]; [script] replaces the derived one. */
    private fun payment(inputs: List<Pair<Transaction, Input>>, a: PrivateKey, script: ByteVector? = null): Psbt {
        val outPoints = inputs.map { OutPoint(it.first, 0) }
        val derived = SilentPayments.deriveOutputs(
            listOf(SilentPayments.EligibleInputKey(a, isTaproot = false)), outPoints, listOf(SilentPayments.RecipientKeys(recipient.scanPubKey, recipient.spendPubKey))
        ).single().outputKey
        val tx = Transaction(2, outPoints.map { TxIn(it, ByteVector.empty, 0xfffffffdL) }, listOf(TxOut(Satoshi(90_000), script ?: bytes(Script.pay2tr(derived)))), 0)
        val proofs = listOf(
            Bip374Fields.globalEcdhShareEntry(recipient.scanPubKey, SilentPayments.ecdhShare(a, recipient.scanPubKey)),
            Bip374Fields.globalDleqProofEntry(recipient.scanPubKey, DleqProof.generate(a, recipient.scanPubKey, ByteArray(32) { 5 })!!),
        )
        val info = DataEntry(ByteVector("09"), recipient.scanPubKey.value + recipient.spendPubKey.value)
        return Psbt(Global(2, tx, emptyList(), proofs), inputs.map { it.second }, listOf(Output.UnspecifiedOutput(emptyMap(), null, emptyMap(), listOf(info))))
    }

    private fun Psbt.signP2wpkh(key: PrivateKey): Psbt {
        val signed = sign(key, 0).value()
        return signed.psbt.finalizeWitnessInput(0, ScriptWitness(listOf(signed.sig, key.publicKey().value))).value()
    }

    @Test
    fun anOutputThatPaysSomeoneElseIsNotExtracted() {
        // The PSBT names the recipient in PSBT_OUT_SP_V0_INFO and pays another key. Shares, proofs and signatures are all valid.
        val k = key(1)
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 1)
        val input = partial(prev, listOf(k.publicKey()))
        payment(listOf(prev to input), k).signP2wpkh(k).extract().value()

        val swapped = payment(listOf(prev to input), k, bytes(Script.pay2tr(key(66).xOnlyPublicKey())))
        val expected = "output 0 does not pay its silent payment address"
        assertEquals(expected, reason(swapped.verifySilentPaymentOutputs()))
        assertEquals(expected, reason(swapped.signP2wpkh(k).extract()))
        assertEquals("output 0 has no script yet", reason(payment(listOf(prev to input), k, ByteVector.empty).verifySilentPaymentOutputs()))
    }

    @Test
    fun keysMayCancelOutAlongTheWay() {
        // BIP-352 1.1.1: only a final sum of zero is a failure.
        val k = key(1)
        val inputs = listOf(k.publicKey(), -k.publicKey(), key(2).publicKey()).mapIndexed { i, publicKey ->
            prevTx(Script.pay2wpkh(publicKey), i + 1).let { it to partial(it, listOf(publicKey)) }
        }
        payment(inputs, key(2)).verifySilentPaymentOutputs().value()
        assertTrue(reason(payment(inputs.take(2), key(2)).verifySilentPaymentOutputs()).contains("point at infinity"))
    }

    @Test
    fun aPsbtWithoutSilentPaymentsNeedsNoProof() {
        val k = key(1)
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 1)
        val psbt = payment(listOf(prev to partial(prev, listOf(k.publicKey()))), k)
        val plain = psbt.copy(global = psbt.global.copy(unknown = emptyList()), outputs = listOf(Output.UnspecifiedOutput(emptyMap(), null, emptyMap(), emptyList())))
        plain.verifySilentPaymentOutputs().value()
        plain.signP2wpkh(k).extract().value()
    }

    @Test
    fun aKeyIsTakenFromASignatureToo() {
        val k = key(1)
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 1)
        val psbt = payment(listOf(prev to partial(prev, emptyList())), k)
        assertTrue(reason(psbt.verifySilentPaymentOutputs()).contains("input 0 has no public key"))
        psbt.sign(k, 0).value().psbt.verifySilentPaymentOutputs().value()
    }

    @Test
    fun malformedFieldsAreAFailureNotAnException() {
        val k = key(1)
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 1)
        val psbt = payment(listOf(prev to partial(prev, listOf(k.publicKey()))), k)
        val badInfo = psbt.copy(outputs = listOf(Output.UnspecifiedOutput(emptyMap(), null, emptyMap(), listOf(DataEntry(ByteVector("09"), ByteVector("0102"))))))
        reason(badInfo.verifySilentPaymentOutputs())
        for (badShare in listOf(ByteVector("02"), ByteVector("02") + ByteVector(ByteArray(32) { 0xff.toByte() }))) {
            val entries = psbt.global.unknown.map { if (it.key[0] == Bip374Fields.PSBT_GLOBAL_SP_ECDH_SHARE) it.copy(value = badShare) else it }
            reason(psbt.copy(global = psbt.global.copy(unknown = entries)).verifySilentPaymentOutputs())
        }
    }

    @Test
    fun aNumsInputIsLeftOutOnlyIfItIsProvenToBeOne() {
        val k = key(1)
        val numsKey = XonlyPublicKey(SilentPaymentInputs.NUMS_H)
        val leaf = ScriptTree.Leaf(listOf(OP_PUSHDATA(key(2).xOnlyPublicKey()), OP_CHECKSIG))
        val tree = ScriptTree.Branch(leaf, ScriptTree.Leaf(listOf(OP_PUSHDATA(key(3).xOnlyPublicKey()), OP_CHECKSIG)))
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 1)
        val controlBlock = Script.ControlBlock.build(numsKey, tree, leaf)
        val leafScript = DataEntry(ByteVector("15") + controlBlock, leaf.script + byteArrayOf(leaf.leafVersion.toByte()))
        val merkleRoot = DataEntry(ByteVector("18"), tree.hash())
        fun verify(outputKey: XonlyPublicKey, internalKey: XonlyPublicKey?, vararg unknown: DataEntry): Either<UpdateFailure, Unit> {
            val taproot = prevTx(Script.pay2tr(outputKey), 2)
            val input = partial(taproot, emptyList(), unknown = unknown.toList()).copy(taprootInternalKey = internalKey)
            return payment(listOf(prev to partial(prev, listOf(k.publicKey())), taproot to input), k).verifySilentPaymentOutputs()
        }
        val nums = numsKey.outputKey(tree.hash()).first
        // Either the merkle root or a control block proves it, and the share then covers the other input only.
        verify(nums, numsKey, merkleRoot).value()
        verify(nums, null, leafScript).value()
        // The bare claim doesn't, nor does a proof for another output: the input counts, and the share misses it.
        val other = key(4).xOnlyPublicKey().outputKey(tree.hash()).first
        for (result in listOf(verify(nums, numsKey), verify(other, numsKey, merkleRoot), verify(other, null, leafScript))) {
            assertEquals("the global DLEQ proof is invalid", reason(result))
        }
    }
}
