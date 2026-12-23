package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.utils.Either
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * BIP-370: "a signer must update the `PSBT_GLOBAL_TX_MODIFIABLE` field after signing inputs so that it accurately reflects
 * the state of the PSBT", and a PSBT made from several must not lose what one of them says.
 */
class PsbtTxModifiableTest {

    private val master = DeterministicWallet.generate(ByteVector(ByteArray(32) { 73 }))
    private fun key(i: Int): PrivateKey = master.derivePrivateKey(KeyPath("m/84'/1'/0'/0/$i")).privateKey
    private val k0 = key(0)
    private val k1 = key(1)

    private val p2pkh = Script.pay2pkh(k0.publicKey())
    private val p2wpkh = Script.pay2wpkh(k0.publicKey())
    private val p2tr = Script.pay2tr(k0.xOnlyPublicKey(), null as ScriptTree?)

    private val all = SigHash.SIGHASH_ALL
    private val none = SigHash.SIGHASH_NONE
    private val single = SigHash.SIGHASH_SINGLE
    private val anyoneCanPay = SigHash.SIGHASH_ANYONECANPAY

    private fun prevTx(script: List<ScriptElt>, salt: Int) = Transaction(
        2, listOf(TxIn(OutPoint(TxHash(ByteVector32(ByteArray(32) { salt.toByte() })), 0), ByteVector.empty, 0)), listOf(TxOut(Satoshi(100_000), Script.write(script).byteVector())), 0
    )

    private fun input(prev: Transaction, sighashType: Int?, unknown: List<DataEntry> = emptyList()): Input =
        if (Script.isPay2pkh(Script.parse(prev.txOut[0].publicKeyScript))) {
            Input.NonWitnessInput.PartiallySignedNonWitnessInput(prev, 0, sighashType, emptyMap(), emptyMap(), null, emptySet(), emptySet(), emptySet(), emptySet(), unknown)
        } else {
            Input.WitnessInput.PartiallySignedWitnessInput(
                prev.txOut[0], prev, sighashType, emptyMap(), emptyMap(), null, null, emptySet(), emptySet(), emptySet(), emptySet(), null, emptyMap(), null, unknown
            )
        }

    /** One input spending [script], with one output for each input. */
    private fun psbt(
        script: List<ScriptElt>, sighashType: Int?, txModifiable: Int?, version: Long = 2, salt: Int = 1, unknown: List<DataEntry> = emptyList()
    ): Psbt {
        val prev = prevTx(script, salt)
        val tx = Transaction(2, listOf(TxIn(OutPoint(prev, 0), ByteVector.empty, TxIn.SEQUENCE_FINAL)), listOf(TxOut(Satoshi(90_000), Script.write(Script.pay2wpkh(k1.publicKey())).byteVector())), 0)
        return Psbt(
            Global(version, tx, emptyList(), emptyList(), txModifiable = txModifiable?.toByte()),
            listOf(input(prev, sighashType, unknown)), listOf(Output.UnspecifiedOutput(emptyMap(), null, emptyMap(), emptyList()))
        )
    }

    private fun <T> Either<*, T>.value(): T {
        assertTrue("expected Right, got $this", this is Either.Right)
        return (this as Either.Right).value
    }

    private fun Psbt.signed(): Psbt = sign(k0, 0, SignPolicy.Permissive).value().psbt

    private val Psbt.flags: Int? get() = global.txModifiable?.let { it.toInt() and 0xff }

    /** The flags as another participant would read them. */
    private fun Psbt.writtenFlags(): Int? = Psbt.read(Psbt.write(this)).value().flags

    @Test
    fun everySighashType() {
        // Sighash type to the flags left of 0x03, and of an absent field.
        val expected = listOf(
            Triple(null, 0x00, null),
            Triple(all, 0x00, null),
            Triple(none, 0x02, null),
            Triple(single, 0x04, 0x04),
            Triple(all or anyoneCanPay, 0x01, null),
            Triple(none or anyoneCanPay, 0x03, null),
            Triple(single or anyoneCanPay, 0x05, 0x04),
        )
        for (script in listOf(p2pkh, p2wpkh, p2tr)) {
            for ((type, fromModifiable, fromAbsent) in expected) {
                assertEquals("$type", fromModifiable, psbt(script, type, 0x03).signed().writtenFlags())
                assertEquals("$type", fromAbsent, psbt(script, type, null).signed().writtenFlags())
            }
        }
        assertEquals(0x00, psbt(p2tr, SigHash.SIGHASH_DEFAULT, 0x03).signed().writtenFlags())
    }

    @Test
    fun signingNeverAllowsMoreAndKeepsOtherBits() {
        for (type in listOf(all, none, single, all or anyoneCanPay, none or anyoneCanPay, single or anyoneCanPay)) {
            for (before in 0..0xff) {
                val after = psbt(p2wpkh, type, before).signed().flags!!
                assertEquals("$type $before", 0, after and 0x03 and before.inv())
                assertEquals("$type $before", before and 0xf8, after and 0xf8)
                assertEquals("$type $before", (before and 0x04) or (if (type and 0x1f == single) 0x04 else 0), after and 0x04)
            }
        }
    }

    @Test
    fun silentPaymentInput() {
        val tweak = ByteVector32(ByteArray(32) { 9 })
        val script = Script.pay2tr((k0 + PrivateKey(tweak)).xOnlyPublicKey())
        val unknown = listOf(DataEntry(ByteVector(byteArrayOf(0x20)), tweak))
        for ((type, flags) in listOf(null to 0x00, single to 0x04, none or anyoneCanPay to 0x03)) {
            val signed = psbt(script, type, 0x03, unknown = unknown).signSilentPaymentInput(k0, 0, SignPolicy.Permissive).value().psbt
            assertEquals(flags, signed.writtenFlags())
        }
    }

    @Test
    fun version0HasNoFlags() {
        for (type in listOf(null, all, single)) assertEquals(null, psbt(p2wpkh, type, null, version = 0).signed().writtenFlags())
    }

    @Test
    fun aRefusedSignatureChangesNothing() {
        val psbt = psbt(p2wpkh, none, 0x03)
        assertTrue(psbt.sign(k0, 0) is Either.Left)
        assertEquals(0x03, psbt.flags)
    }

    @Test
    fun combineKeepsTheRestrictionsOfEveryPsbt() {
        fun combined(a: Int?, b: Int?): Int? {
            val results = listOf(a to b, b to a).map { (x, y) -> Psbt.combine(psbt(p2wpkh, null, x), psbt(p2wpkh, null, y)).value().flags }
            assertEquals("order matters for $a and $b", results[0], results[1])
            return results[0]
        }
        assertEquals(null, combined(null, null))
        assertEquals(0x03, combined(0x03, 0x03))
        assertEquals(0x01, combined(0x03, 0x01))
        assertEquals(0x00, combined(0x01, 0x02))
        assertEquals(0x04, combined(0x03, 0x04))
        assertEquals(0x00, combined(0x03, null))
        assertEquals(0x04, combined(null, 0x07))
        assertEquals(0x88, combined(0x80, 0x0b))
    }

    @Test
    fun combineWithAnUnsignedCopy() {
        for ((type, flags) in listOf(all to 0x00, single to 0x04, none or anyoneCanPay to 0x03)) {
            val unsigned = psbt(p2wpkh, type, 0x03)
            val signed = unsigned.signed()
            for (combined in listOf(Psbt.combine(unsigned, signed), Psbt.combine(signed, unsigned))) {
                assertEquals(flags, combined.value().writtenFlags())
                assertEquals(1, combined.value().inputs[0].partialSigs.size)
            }
        }
    }

    @Test
    fun combineKeepsTheFieldOutOfVersion0() {
        assertEquals(null, Psbt.combine(psbt(p2wpkh, null, null, version = 0), psbt(p2wpkh, null, 0x07)).value().writtenFlags())
    }

    @Test
    fun joinKeepsTheRestrictionsOfEveryPsbt() {
        val modifiable = psbt(p2wpkh, null, 0x03, salt = 1)
        val signed = psbt(p2wpkh, single or anyoneCanPay, 0x03, salt = 2).signed()
        assertEquals(0x05, Psbt.join(modifiable, signed).value().writtenFlags())
        assertEquals(0x05, Psbt.join(signed, modifiable).value().writtenFlags())
        assertEquals(0x03, Psbt.join(modifiable, psbt(p2wpkh, null, 0x03, salt = 3)).value().writtenFlags())
    }
}
