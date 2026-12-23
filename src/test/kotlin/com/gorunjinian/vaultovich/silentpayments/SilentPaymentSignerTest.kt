package com.gorunjinian.vaultovich.silentpayments

import com.gorunjinian.vaultovich.ByteVector
import com.gorunjinian.vaultovich.ByteVector32
import com.gorunjinian.vaultovich.Crypto
import com.gorunjinian.vaultovich.DataEntry
import com.gorunjinian.vaultovich.DeterministicWallet
import com.gorunjinian.vaultovich.Global
import com.gorunjinian.vaultovich.Input
import com.gorunjinian.vaultovich.KeyPath
import com.gorunjinian.vaultovich.OP_2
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
import com.gorunjinian.vaultovich.silentpayments.SilentPayments.FailureReason
import com.gorunjinian.vaultovich.silentpayments.SilentPayments.RecipientKeys
import com.gorunjinian.vaultovich.silentpayments.SilentPayments.SilentPaymentMathException
import com.gorunjinian.vaultovich.silentpayments.SilentPayments.SpentInput
import com.gorunjinian.vaultovich.utils.Either
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * BIP-352 sender-side key checks, BIP-375 signer rules, and spending a received silent payment.
 */
class SilentPaymentSignerTest {

    private val master = DeterministicWallet.generate(ByteVector(ByteArray(32) { 21 }))
    private fun key(i: Int): PrivateKey = master.derivePrivateKey(KeyPath("m/86'/1'/0'/0/$i")).privateKey
    private fun op(i: Int) = OutPoint(TxHash(ByteVector32(ByteArray(32) { i.toByte() })), 0)
    private fun spk(elts: List<ScriptElt>) = ByteVector(Script.write(elts))
    private val recipient = SilentPaymentAddress.decode(
        "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv"
    )

    private fun assertKeyMismatch(block: () -> Any?) {
        val e = runCatching(block).exceptionOrNull()
        assertTrue("expected KEY_DOES_NOT_MATCH_INPUT, got $e", e is SilentPaymentMathException && e.reason == FailureReason.KEY_DOES_NOT_MATCH_INPUT)
    }

    // ------------------------------------------------------------------ BIP-352 input keys

    @Test
    fun taprootInputsRequireTheOutputKeyPrivateKey() {
        // BIP-352: "the sender uses the private key corresponding to the taproot output key (i.e. the
        // tweaked private key)". Handing over the BIP-86 internal key would derive a payment nobody
        // can find.
        val internal = key(1)
        val bip86 = spk(Script.pay2tr(internal.xOnlyPublicKey(), null as ScriptTree?))
        assertKeyMismatch { SilentPayments.eligibleKey(SpentInput(op(1), internal, bip86)) }

        val outputPriv = SilentPayments.taprootOutputPrivateKey(internal)
        val eligible = SilentPayments.eligibleKey(SpentInput(op(1), outputPriv, bip86))!!
        assertTrue(eligible.isTaproot)
        assertEquals(Script.pay2trOutputKey(bip86), eligible.privateKey.xOnlyPublicKey())

        // With a script tree the tweak commits to its root.
        val root = ByteVector32(Crypto.sha256("leaf".encodeToByteArray()))
        val withTree = spk(Script.pay2tr(internal.xOnlyPublicKey(), root))
        assertKeyMismatch { SilentPayments.eligibleKey(SpentInput(op(1), outputPriv, withTree)) }
        assertEquals(Script.pay2trOutputKey(withTree), SilentPayments.eligibleKey(SpentInput(op(1), SilentPayments.taprootOutputPrivateKey(internal, root), withTree))!!.privateKey.xOnlyPublicKey())
    }

    @Test
    fun keyHashInputsMustMatchTheKey() {
        val k = key(2)
        val p2wpkh = spk(Script.pay2wpkh(k.publicKey()))
        assertEquals(false, SilentPayments.eligibleKey(SpentInput(op(2), k, p2wpkh))!!.isTaproot)
        assertKeyMismatch { SilentPayments.eligibleKey(SpentInput(op(2), key(3), p2wpkh)) }

        val p2pkh = spk(Script.pay2pkh(k.publicKey()))
        assertEquals(k, SilentPayments.eligibleKey(SpentInput(op(3), k, p2pkh))!!.privateKey)
        assertKeyMismatch { SilentPayments.eligibleKey(SpentInput(op(3), key(3), p2pkh)) }

        val redeem = Script.pay2wpkh(k.publicKey())
        val nested = spk(Script.pay2sh(redeem))
        assertEquals(k, SilentPayments.eligibleKey(SpentInput(op(4), k, nested, ByteVector(Script.write(redeem))))!!.privateKey)
        assertKeyMismatch { SilentPayments.eligibleKey(SpentInput(op(4), key(3), nested, ByteVector(Script.write(redeem)))) }
        // A redeem script that does not hash to the scriptPubKey is a lie about the input.
        assertKeyMismatch { SilentPayments.eligibleKey(SpentInput(op(4), k, nested, ByteVector(Script.write(Script.pay2wpkh(key(3).publicKey()))))) }
    }

    @Test
    fun uncompressedKeyInputsAreSkippedNotUsed() {
        // BIP-352: "only X-only and compressed public keys are permitted"; receivers skip inputs whose
        // scriptSig / witness key is uncompressed, so the sender must leave them out of the sum.
        val k = key(2)
        val uncompressedHash = Crypto.hash160(k.publicKey().toUncompressedBin())
        assertNull(SilentPayments.eligibleKey(SpentInput(op(5), k, spk(Script.pay2pkh(uncompressedHash)))))
        assertNull(SilentPayments.eligibleKey(SpentInput(op(5), k, spk(Script.pay2wpkh(uncompressedHash)))))
    }

    @Test
    fun otherScriptTypesAreIneligible() {
        val k = key(2)
        val p2wsh = spk(Script.pay2wsh(Script.pay2wpkh(k.publicKey())))
        assertNull(SilentPayments.eligibleKey(SpentInput(op(6), k, p2wsh)))
        // P2SH without a redeem script cannot be classified as P2SH-P2WPKH.
        assertNull(SilentPayments.eligibleKey(SpentInput(op(6), k, spk(Script.pay2sh(Script.pay2wpkh(k.publicKey()))))))
    }

    @Test
    fun deriveOutputsFromInputsUsesEveryOutpointForTheInputHash() {
        val a = key(7); val b = key(8); val c = key(9)
        val inputs = listOf(
            SpentInput(OutPoint(TxHash(ByteVector32(ByteArray(32) { 0x7f })), 3), a, spk(Script.pay2wpkh(a.publicKey()))),
            SpentInput(OutPoint(TxHash(ByteVector32(ByteArray(32) { 0x7e })), 0), b, spk(Script.pay2wpkh(b.publicKey()))),
            // Ineligible (P2WSH) but its outpoint is the smallest, and BIP-352 takes the smallest over *all* inputs.
            SpentInput(OutPoint(TxHash(ByteVector32(ByteArray(32))), 0), c, spk(Script.pay2wsh(Script.pay2wpkh(c.publicKey())))),
        )
        val recipients = listOf(RecipientKeys(recipient.scanPubKey, recipient.spendPubKey))
        val derived = SilentPayments.deriveOutputs(inputs, recipients)
        val eligible = SilentPayments.eligibleKeys(inputs)
        assertEquals(2, eligible.size)
        assertEquals(SilentPayments.deriveOutputs(eligible, inputs.map { it.outPoint }, recipients), derived)
        assertNotEquals(SilentPayments.deriveOutputs(eligible, inputs.take(2).map { it.outPoint }, recipients), derived)
    }

    @Test
    fun sameScanKeyRecipientsGetKInAscendingSpendKeyOrder() {
        // BIP-375: "If there are multiple silent payment codes with the same scan key, sort the codes
        // lexicographically in ascending order to determine the ordering of the k value."
        val spendA = key(10).publicKey(); val spendB = key(11).publicKey()
        val (lo, hi) = if (spendA.value.toHex() < spendB.value.toHex()) spendA to spendB else spendB to spendA
        val a = key(7)
        val inputs = listOf(SpentInput(op(1), a, spk(Script.pay2wpkh(a.publicKey()))))
        // Hand the larger spend key first: it must still get k = 1.
        val recipients = listOf(RecipientKeys(recipient.scanPubKey, hi), RecipientKeys(recipient.scanPubKey, lo))
        val derived = SilentPayments.deriveOutputs(inputs, recipients).associate { it.recipientIndex to it.outputKey }

        val sum = SilentPayments.summedPrivateKey(SilentPayments.eligibleKeys(inputs))
        val hash = SilentPayments.inputHash(SilentPayments.smallestOutpoint(inputs.map { it.outPoint }), sum.publicKey())
        val secret = SilentPayments.sharedSecret(hash, sum, recipient.scanPubKey)
        assertEquals(SilentPayments.outputKey(lo, secret, 0), derived[1])
        assertEquals(SilentPayments.outputKey(hi, secret, 1), derived[0])
    }

    // ------------------------------------------------------------------ BIP-375 signer rules

    private fun prevTx(script: List<ScriptElt>, salt: Int) = Transaction(
        2, listOf(TxIn(OutPoint(TxHash(ByteVector32(ByteArray(32) { salt.toByte() })), 0), ByteVector.empty, 0)),
        listOf(TxOut(Satoshi(100_000), ByteVector(Script.write(script)))), 0,
    )

    private fun witnessInput(prev: Transaction, sighash: Int? = null, unknown: List<DataEntry> = emptyList(), withPrev: Boolean = true) =
        Input.WitnessInput.PartiallySignedWitnessInput(
            prev.txOut[0], if (withPrev) prev else null, sighash, emptyMap(), emptyMap(), null, null,
            emptySet(), emptySet(), emptySet(), emptySet(), null, emptyMap(), null, unknown,
        )

    private val spInfoEntry = DataEntry(ByteVector("09"), ByteVector(recipient.scanPubKey.value.toByteArray() + recipient.spendPubKey.value.toByteArray()))

    /** A v2 PSBT paying one silent-payment output (script already derived unless [outputScript] is empty). */
    private fun spPsbt(
        version: Long = 2,
        outputScript: ByteVector = spk(Script.pay2tr(key(30).xOnlyPublicKey())),
        inputs: List<Pair<Transaction, Input>>,
    ): Psbt {
        val tx = Transaction(
            2,
            inputs.map { (prev, _) -> TxIn(OutPoint(prev, 0), ByteVector.empty, TxIn.SEQUENCE_FINAL) },
            listOf(TxOut(Satoshi(90_000), outputScript)),
            0,
        )
        return Psbt(Global(version, tx, emptyList(), emptyList()), inputs.map { it.second }, listOf(Output.UnspecifiedOutput(emptyMap(), null, emptyMap(), listOf(spInfoEntry))))
    }

    private fun assertViolation(result: Either<UpdateFailure, *>, fragment: String) {
        val f = (result as? Either.Left)?.value
        assertTrue("expected SilentPaymentRuleViolation containing '$fragment', got $result", f is UpdateFailure.SilentPaymentRuleViolation && f.reason.contains(fragment))
    }

    @Test
    fun silentPaymentPsbtSignsUnderDefaults() {
        val k = key(12)
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 1)
        val psbt = spPsbt(inputs = listOf(prev to witnessInput(prev)))
        assertTrue(psbt.sign(k, 0) is Either.Right)
        assertTrue(psbt.sign(k, 0, SignPolicy.Permissive) is Either.Right)
        val explicitAll = spPsbt(inputs = listOf(prev to witnessInput(prev, SigHash.SIGHASH_ALL)))
        assertTrue(explicitAll.sign(k, 0) is Either.Right)
    }

    @Test
    fun sighashOtherThanAllIsRefusedEvenWhenThePolicyAllowsIt() {
        val k = key(12)
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 1)
        for (type in listOf(SigHash.SIGHASH_NONE, SigHash.SIGHASH_SINGLE, 0x81)) {
            val psbt = spPsbt(inputs = listOf(prev to witnessInput(prev, type)))
            assertViolation(psbt.sign(k, 0, SignPolicy.Permissive), "SIGHASH_ALL")
        }
    }

    @Test
    fun taprootInputsAcceptDefaultAndAllOnly() {
        val internal = key(13)
        val prev = prevTx(Script.pay2tr(internal.xOnlyPublicKey(), null as ScriptTree?), 2)
        assertTrue(spPsbt(inputs = listOf(prev to witnessInput(prev, null, withPrev = false))).sign(internal, 0) is Either.Right)
        assertTrue(spPsbt(inputs = listOf(prev to witnessInput(prev, SigHash.SIGHASH_ALL, withPrev = false))).sign(internal, 0) is Either.Right)
        assertViolation(spPsbt(inputs = listOf(prev to witnessInput(prev, 0x81, withPrev = false))).sign(internal, 0, SignPolicy.Permissive), "SIGHASH_ALL")
    }

    @Test
    fun outputScriptMustBeDerivedBeforeSigning() {
        val k = key(12)
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 1)
        val psbt = spPsbt(outputScript = ByteVector.empty, inputs = listOf(prev to witnessInput(prev)))
        assertViolation(psbt.sign(k, 0), "no script yet")
    }

    @Test
    fun silentPaymentPsbtMustBeVersion2() {
        val k = key(12)
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 1)
        val psbt = spPsbt(version = 0, inputs = listOf(prev to witnessInput(prev)))
        assertViolation(psbt.sign(k, 0), "version 2")
    }

    @Test
    fun inputsSpendingSegwitAboveVersion1AreRefused() {
        val k = key(12)
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 1)
        val future = prevTx(listOf(OP_2, OP_PUSHDATA(ByteArray(32) { 9 })), 3)
        val psbt = spPsbt(inputs = listOf(prev to witnessInput(prev), future to witnessInput(future)))
        assertViolation(psbt.sign(k, 0), "segwit version 2")
    }

    // ------------------------------------------------------------------ spending a received payment

    private val tweak = ByteVector32(Crypto.sha256("t_k".encodeToByteArray()))
    private fun tweakEntry(value: ByteArray = tweak.toByteArray()) = DataEntry(ByteVector("20"), ByteVector(value))
    /** `PSBT_IN_SP_SPEND_BIP32_DERIVATION` with the private form BIP-376 allows: a zero fingerprint and no path. */
    private fun spendKeyEntry(spendKey: PublicKey) = DataEntry(ByteVector(byteArrayOf(0x1f) + spendKey.value.toByteArray()), ByteVector(ByteArray(4)))

    /** A PSBT whose only input is [input], spending output 0 of [prev]. */
    private fun spendPsbt(prev: Transaction, input: Input): Psbt {
        val tx = Transaction(2, listOf(TxIn(OutPoint(prev, 0), ByteVector.empty, TxIn.SEQUENCE_FINAL)), listOf(TxOut(Satoshi(90_000), spk(Script.pay2wpkh(key(1).publicKey())))), 0)
        return Psbt(Global(2, tx, emptyList(), emptyList()), listOf(input), listOf(Output.UnspecifiedOutput(emptyMap(), null, emptyMap(), emptyList())))
    }

    /** The output `B_spend + tweak·G` of a received silent payment: a raw output key, with no TapTweak. */
    private fun receivedOutput(spendKey: PrivateKey) =
        prevTx(Script.pay2tr(SilentPaymentSpending.deriveSpendingPrivateKey(spendKey, tweak).xOnlyPublicKey()), 4)

    private fun assertCannotSign(result: Either<UpdateFailure, *>, fragment: String) {
        val f = (result as? Either.Left)?.value
        assertTrue("expected CannotSignInput containing '$fragment', got $result", f is UpdateFailure.CannotSignInput && f.reason.contains(fragment))
    }

    private fun assertSpends(psbt: Psbt, prev: Transaction, spendKey: PrivateKey) {
        val outputKey = Script.pay2trOutputKey(prev.txOut[0].publicKeyScript)!!
        val digest = psbt.global.tx.hashForSigningTaprootKeyPath(0, listOf(prev.txOut[0]), SigHash.SIGHASH_DEFAULT)
        for (result in listOf(psbt.signSilentPaymentInput(spendKey, 0), psbt.signSilentPaymentInput(spendKey, OutPoint(prev, 0)))) {
            assertTrue("expected Right, got $result", result is Either.Right)
            val signed = (result as Either.Right).value
            assertEquals(64, signed.sig.size())
            assertEquals(signed.sig, signed.psbt.inputs[0].taprootKeySignature)
            assertTrue(Crypto.verifySignatureSchnorr(digest, signed.sig, outputKey))
        }
    }

    @Test
    fun spendsAReceivedSilentPaymentWithTheTweak() {
        // Enough keys to cover both parities of d·G: BIP-376 "MUST negate d if the y-coordinate of d·G is odd".
        val spendKeys = (40..55).map { key(it) }
        assertEquals(setOf(true, false), spendKeys.map { SilentPaymentSpending.deriveSpendingPrivateKey(it, tweak).publicKey().isEven() }.toSet())
        for (spendKey in spendKeys) {
            val prev = receivedOutput(spendKey)
            assertSpends(spendPsbt(prev, witnessInput(prev, null, listOf(tweakEntry()), withPrev = false)), prev, spendKey)
        }
    }

    @Test
    fun genericSignRefusesAnInputWithASilentPaymentTweak() {
        val spendKey = key(14)
        val prev = receivedOutput(spendKey)
        val refused = Either.Left(UpdateFailure.SilentPaymentSpendKeyRequired(0))
        val psbt = spendPsbt(prev, witnessInput(prev, null, listOf(tweakEntry()), withPrev = false))
        assertEquals(refused, psbt.sign(spendKey, 0))
        assertEquals(refused, psbt.sign(spendKey, OutPoint(prev, 0)))
        assertEquals(refused, psbt.sign(spendKey, 0, SignPolicy.Permissive))
        // Presence is what matters, not whether the value parses.
        assertEquals(refused, spendPsbt(prev, witnessInput(prev, null, listOf(tweakEntry(ByteArray(31))), withPrev = false)).sign(spendKey, 0))
        // Nor does the script type: no other kind of input has a use for the field.
        val p2wpkh = prevTx(Script.pay2wpkh(spendKey.publicKey()), 5)
        assertEquals(refused, spendPsbt(p2wpkh, witnessInput(p2wpkh, null, listOf(tweakEntry()))).sign(spendKey, 0))
        val p2pkh = prevTx(Script.pay2pkh(spendKey.publicKey()), 6)
        val legacy = Input.NonWitnessInput.PartiallySignedNonWitnessInput(
            p2pkh, 0, null, emptyMap(), emptyMap(), null, emptySet(), emptySet(), emptySet(), emptySet(), listOf(tweakEntry()),
        )
        assertEquals(refused, spendPsbt(p2pkh, legacy).sign(spendKey, 0))
    }

    @Test
    fun aTapTweakPassedAsSilentPaymentTweakGetsNoKeyPathSignature() {
        // The PSBT's creator picks a script tree over our key and passes its TapTweak off as PSBT_IN_SP_TWEAK. The output
        // key is then exactly priv + tweak, so only the refusal stands between them and a key-path signature.
        val internal = (60..80).map { key(it) }.first { it.publicKey().isEven() }
        val root = ByteVector32(ByteArray(32) { 9 })
        val prev = prevTx(Script.pay2tr(internal.xOnlyPublicKey(), root), 7)
        val tapTweak = internal.xOnlyPublicKey().tweak(Crypto.TaprootTweak.ScriptTweak(root))
        assertEquals(Script.pay2trOutputKey(prev.txOut[0].publicKeyScript), SilentPaymentSpending.deriveSpendingPrivateKey(internal, tapTweak).xOnlyPublicKey())
        val psbt = spendPsbt(prev, witnessInput(prev, null, listOf(tweakEntry(tapTweak.toByteArray())), withPrev = false))
        assertEquals(Either.Left(UpdateFailure.SilentPaymentSpendKeyRequired(0)), psbt.sign(internal, 0))
    }

    @Test
    fun silentPaymentSpendNeedsAMatchingTweak() {
        val spendKey = key(14)
        val prev = receivedOutput(spendKey)
        fun signWith(vararg entries: DataEntry) = spendPsbt(prev, witnessInput(prev, null, entries.toList(), withPrev = false)).signSilentPaymentInput(spendKey, 0)
        assertCannotSign(signWith(), "no PSBT_IN_SP_TWEAK")
        assertCannotSign(signWith(tweakEntry(ByteArray(31))), "malformed silent payment tweak")
        assertCannotSign(signWith(tweakEntry(ByteArray(32) { 0xff.toByte() })), "invalid silent payment tweak")
        assertCannotSign(signWith(tweakEntry(ByteArray(32) { 3 })), "does not reproduce the output key")

        // A BIP-86 output of the same key is not a silent payment: no fallback to the key path.
        val bip86 = prevTx(Script.pay2tr(spendKey.xOnlyPublicKey(), null as ScriptTree?), 8)
        assertCannotSign(spendPsbt(bip86, witnessInput(bip86, withPrev = false)).signSilentPaymentInput(spendKey, 0), "no PSBT_IN_SP_TWEAK")
    }

    @Test
    fun silentPaymentSpendIsForTaprootInputsOnly() {
        val spendKey = key(14)
        val p2wpkh = prevTx(Script.pay2wpkh(spendKey.publicKey()), 5)
        assertCannotSign(spendPsbt(p2wpkh, witnessInput(p2wpkh, null, listOf(tweakEntry()))).signSilentPaymentInput(spendKey, 0), "not P2TR")
        val p2pkh = prevTx(Script.pay2pkh(spendKey.publicKey()), 6)
        assertCannotSign(spendPsbt(p2pkh, nonWitnessInput(p2pkh)).signSilentPaymentInput(spendKey, 0), "not P2TR")
        assertTrue(spendPsbt(p2pkh, nonWitnessInput(p2pkh)).signSilentPaymentInput(spendKey, 1) is Either.Left)
    }

    @Test
    fun silentPaymentSpendDoesNotNeedAWitnessUtxo() {
        // The previous transaction describes the output just as well, and the tweak is still not for the generic signer.
        val spendKey = key(14)
        val prev = receivedOutput(spendKey)
        val psbt = spendPsbt(prev, nonWitnessInput(prev))
        assertEquals(Either.Left(UpdateFailure.SilentPaymentSpendKeyRequired(0)), psbt.sign(spendKey, 0))
        assertSpends(psbt, prev, spendKey)
    }

    private fun nonWitnessInput(prev: Transaction) = Input.NonWitnessInput.PartiallySignedNonWitnessInput(
        prev, 0, null, emptyMap(), emptyMap(), null, emptySet(), emptySet(), emptySet(), emptySet(), listOf(tweakEntry()),
    )

    @Test
    fun silentPaymentSpendKeepsTheSighashPolicy() {
        val spendKey = key(14)
        val prev = receivedOutput(spendKey)
        val psbt = spendPsbt(prev, witnessInput(prev, SigHash.SIGHASH_NONE, listOf(tweakEntry()), withPrev = false))
        assertEquals(Either.Left(UpdateFailure.SighashTypeNotAllowed(0, SigHash.SIGHASH_NONE)), psbt.signSilentPaymentInput(spendKey, 0))
        assertTrue(psbt.signSilentPaymentInput(spendKey, 0, SignPolicy.Permissive) is Either.Right)
    }

    @Test
    fun silentPaymentSpendChecksTheDeclaredSpendKey() {
        val spendKey = key(14)
        val prev = receivedOutput(spendKey)
        val declared = spendPsbt(prev, witnessInput(prev, null, listOf(spendKeyEntry(spendKey.publicKey()), tweakEntry()), withPrev = false))
        assertSpends(declared, prev, spendKey)
        val other = spendPsbt(prev, witnessInput(prev, null, listOf(spendKeyEntry(key(15).publicKey()), tweakEntry()), withPrev = false))
        assertCannotSign(other.signSilentPaymentInput(spendKey, 0), "PSBT_IN_SP_SPEND_BIP32_DERIVATION")
    }

    // ------------------------------------------------------------------ per-input BIP-375 fields

    @Test
    fun aFinalizedSpendDoesNotRevealTheTweakOrTheSpendKey() {
        // BIP-376: "The Input Finalizer MUST remove the PSBT_IN_SP_TWEAK, PSBT_IN_SP_SPEND_BIP32_DERIVATION, and
        // PSBT_IN_TAP_KEY_SIG fields". BIP-375 has no such rule for the ECDH share and proof, and BIP-174 keeps unknown fields.
        val spendKey = key(14)
        val prev = receivedOutput(spendKey)
        val scanKey = key(16).publicKey()
        val kept = listOf(
            Bip374Fields.inputEcdhShareEntry(scanKey, key(17).publicKey()),
            Bip374Fields.inputDleqProofEntry(scanKey, ByteArray(DleqProof.PROOF_LENGTH) { 1 }),
            DataEntry(ByteVector("fc0101"), ByteVector("02")),
        )
        val entries = listOf(spendKeyEntry(spendKey.publicKey()), spendKeyEntry(spendKey.publicKey()).copy(key = ByteVector("1f")), tweakEntry()) + kept
        for (withPrev in listOf(true, false)) {
            val signed = (spendPsbt(prev, witnessInput(prev, null, entries, withPrev)).signSilentPaymentInput(spendKey, 0) as Either.Right).value
            assertEquals(entries, signed.psbt.inputs[0].unknown)
            val finalized = (signed.psbt.finalizeWitnessInput(0, ScriptWitness(listOf(signed.sig))) as Either.Right).value
            val read = (Psbt.read(Psbt.write(finalized)) as Either.Right).value
            assertEquals(kept, read.inputs[0].unknown)
            assertNull(read.inputs[0].taprootKeySignature)
            assertTrue(read.extract() is Either.Right)
        }
    }

    @Test
    fun perInputShareAndProofEntriesRoundTrip() {
        val k = key(15)
        val prev = prevTx(Script.pay2wpkh(k.publicKey()), 5)
        val share = SilentPayments.ecdhShare(k, recipient.scanPubKey)
        val proof = DleqProof.generate(k, recipient.scanPubKey, ByteArray(32) { 8 })!!
        val entries = listOf(
            Bip374Fields.inputEcdhShareEntry(recipient.scanPubKey, share),
            Bip374Fields.inputDleqProofEntry(recipient.scanPubKey, proof),
        )
        val psbt = spPsbt(inputs = listOf(prev to witnessInput(prev, null, entries)))
        assertTrue(psbt.hasSilentPaymentFields)
        val reread = (Psbt.read(Psbt.write(psbt)) as Either.Right).value
        assertEquals(mapOf(recipient.scanPubKey to share), reread.inputs[0].silentPaymentEcdhShares)
        assertEquals(mapOf(recipient.scanPubKey to ByteVector(proof)), reread.inputs[0].silentPaymentDleqProofs)
        // The proof verifies against the input's public key: A = a·G, C = a·B_scan.
        assertTrue(DleqProof.verify(k.publicKey(), recipient.scanPubKey, share, proof))
    }
}
