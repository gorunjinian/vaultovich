package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.utils.Either
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * BIP-174: "If the input has a `PSBT_IN_SIGHASH_TYPE` field, the Input Finalizer must fail to finalize that input if any
 * signature does not match the specified sighash type."
 */
class FinalizerSighashTest {

    private val master = DeterministicWallet.generate(ByteVector(ByteArray(32) { 71 }))
    private fun key(i: Int): PrivateKey = master.derivePrivateKey(KeyPath("m/84'/1'/0'/0/$i")).privateKey
    private val k0 = key(0)
    private val k1 = key(1)

    private fun prevTx(script: List<ScriptElt>) = Transaction(
        2, listOf(TxIn(OutPoint(TxHash(ByteVector32(ByteArray(32) { 1 })), 0), ByteVector.empty, 0)), listOf(TxOut(Satoshi(100_000), Script.write(script).byteVector())), 0
    )

    /** An input spending [script] that states [sighashType] and holds the given signatures. */
    private fun psbt(
        script: List<ScriptElt>, sighashType: Int?, partialSigs: Map<PublicKey, ByteVector> = emptyMap(), keySignature: ByteVector? = null, unknown: List<DataEntry> = emptyList()
    ): Psbt {
        val prev = prevTx(script)
        val input = if (Script.isPay2pkh(script)) {
            Input.NonWitnessInput.PartiallySignedNonWitnessInput(prev, 0, sighashType, partialSigs, emptyMap(), null, emptySet(), emptySet(), emptySet(), emptySet(), unknown)
        } else {
            Input.WitnessInput.PartiallySignedWitnessInput(
                prev.txOut[0], prev, sighashType, partialSigs, emptyMap(), null, null, emptySet(), emptySet(), emptySet(), emptySet(), keySignature, emptyMap(), null, unknown
            )
        }
        val tx = Transaction(2, listOf(TxIn(OutPoint(prev, 0), ByteVector.empty, TxIn.SEQUENCE_FINAL)), listOf(TxOut(Satoshi(90_000), Script.write(Script.pay2wpkh(k1.publicKey())).byteVector())), 0)
        return Psbt(Global(0, tx, emptyList(), emptyList()), listOf(input), listOf(Output.UnspecifiedOutput(emptyMap(), null, emptyMap(), emptyList())))
    }

    private fun Psbt.finalizeFirst() =
        if (inputs[0] is Input.NonWitnessInput) finalizeNonWitnessInput(0, listOf(OP_0)) else finalizeWitnessInput(0, ScriptWitness.empty)

    private fun assertFinalizes(psbt: Psbt) = psbt.finalizeFirst().let { assertTrue("expected Right, got $it", it is Either.Right) }

    private fun assertRefused(psbt: Psbt) {
        val failure = (psbt.finalizeFirst() as? Either.Left)?.value
        assertTrue("expected CannotFinalizeInput, got $failure", failure is UpdateFailure.CannotFinalizeInput)
        assertEquals("cannot finalize: a signature does not match PSBT_IN_SIGHASH_TYPE", (failure as UpdateFailure.CannotFinalizeInput).reason)
    }

    private fun ecdsa(sighashType: Int) = ByteVector(ByteArray(70) { 1 } + sighashType.toByte())
    private fun schnorr(sighashType: Int?) = ByteVector(ByteArray(64) { 1 } + listOfNotNull(sighashType?.toByte()))

    @Test
    fun ecdsaSignatures() {
        for (script in listOf(Script.pay2wpkh(k0.publicKey()), Script.pay2pkh(k0.publicKey()))) {
            for (type in listOf(SigHash.SIGHASH_ALL, SigHash.SIGHASH_NONE, SigHash.SIGHASH_SINGLE, 0x81)) {
                assertFinalizes(psbt(script, type, mapOf(k0.publicKey() to ecdsa(type))))
                assertFinalizes(psbt(script, null, mapOf(k0.publicKey() to ecdsa(type))))
                // Any signature counts, not only the first.
                assertRefused(psbt(script, type, mapOf(k0.publicKey() to ecdsa(type), k1.publicKey() to ecdsa(0x82))))
            }
            assertRefused(psbt(script, SigHash.SIGHASH_ALL, mapOf(k0.publicKey() to ecdsa(SigHash.SIGHASH_NONE))))
            assertRefused(psbt(script, SigHash.SIGHASH_ALL, mapOf(k0.publicKey() to ByteVector.empty)))
            // The field has 32 bits and a signature 8: nothing matches this.
            assertRefused(psbt(script, 0x101, mapOf(k0.publicKey() to ecdsa(SigHash.SIGHASH_ALL))))
            assertFinalizes(psbt(script, SigHash.SIGHASH_ALL))
        }
    }

    @Test
    fun taprootSignatures() {
        val script = Script.pay2tr(k0.xOnlyPublicKey(), null as ScriptTree?)
        fun keyPath(type: Int?, signature: ByteVector) = psbt(script, type, keySignature = signature)
        fun scriptPath(type: Int?, signature: ByteVector) = psbt(script, type, unknown = listOf(DataEntry(ByteVector(byteArrayOf(0x14) + ByteArray(64)), signature)))
        for (input in listOf(::keyPath, ::scriptPath)) {
            assertFinalizes(input(SigHash.SIGHASH_DEFAULT, schnorr(null)))
            assertFinalizes(input(SigHash.SIGHASH_ALL, schnorr(SigHash.SIGHASH_ALL)))
            assertFinalizes(input(null, schnorr(SigHash.SIGHASH_NONE)))
            assertRefused(input(SigHash.SIGHASH_ALL, schnorr(null)))
            assertRefused(input(SigHash.SIGHASH_DEFAULT, schnorr(SigHash.SIGHASH_ALL)))
            assertRefused(input(SigHash.SIGHASH_ALL, schnorr(SigHash.SIGHASH_NONE)))
            // BIP-341: a 65-byte signature must not end in 0x00.
            assertRefused(input(SigHash.SIGHASH_DEFAULT, schnorr(0)))
        }
    }

    @Test
    fun aSignatureMadeHereMatches() {
        for (type in listOf(null, SigHash.SIGHASH_ALL, SigHash.SIGHASH_NONE)) {
            for (script in listOf(Script.pay2wpkh(k0.publicKey()), Script.pay2pkh(k0.publicKey()), Script.pay2tr(k0.xOnlyPublicKey(), null as ScriptTree?))) {
                val signed = psbt(script, type).sign(k0, 0, SignPolicy.Permissive)
                assertTrue("expected Right, got $signed", signed is Either.Right)
                assertFinalizes((signed as Either.Right).value.psbt)
            }
        }
    }
}
