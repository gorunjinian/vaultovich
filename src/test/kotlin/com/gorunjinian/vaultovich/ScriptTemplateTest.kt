package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.silentpayments.SilentPaymentInputs
import com.gorunjinian.vaultovich.silentpayments.SilentPayments
import com.gorunjinian.vaultovich.utils.Either
import fr.acinq.secp256k1.Hex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The standard output templates are exact byte patterns: BIP-16 requires "the push-20-bytes-onto-the-stack opcode
 * (0x14)", BIP-141 "a direct data push between 2 and 40 bytes". The same data pushed with OP_PUSHDATA1/2/4 is a
 * different script, with different spending rules.
 */
class ScriptTemplateTest {

    private val key = DeterministicWallet.generate(ByteVector(ByteArray(32) { 7 })).derivePrivateKey(KeyPath("m/84'/1'/0'/0/0")).privateKey
    private val pub = key.publicKey()
    private val chain = Block.LivenetGenesisBlock.hash

    private val p2pkh = Script.pay2pkh(pub)
    private val p2wpkh = Script.pay2wpkh(pub)
    private val p2sh = Script.pay2sh(p2wpkh)
    private val p2wsh = Script.pay2wsh(listOf(OP_PUSHDATA(pub), OP_CHECKSIG))
    private val p2tr = Script.pay2tr(pub.xOnly(), null as ScriptTree?)
    private val segwitV2 = listOf(OP_2, OP_PUSHDATA(ByteArray(16) { 1 }))
    private val templates = listOf(p2pkh, p2sh, p2wpkh, p2wsh, p2tr, segwitV2)

    /** The same script with its push written with each of the longer opcodes. */
    private fun widened(script: List<ScriptElt>): List<ByteArray> =
        listOf(OP_PUSHDATA1.code, OP_PUSHDATA2.code, OP_PUSHDATA4.code).map { code ->
            Script.write(script.map { if (it is OP_PUSHDATA) OP_PUSHDATA(it.data, code) else it })
        }

    private fun matchesAnyTemplate(script: ByteArray): Boolean =
        Script.isPay2pkh(script) || Script.isPay2sh(script) || Script.isPay2wpkh(script) || Script.isPay2wsh(script) ||
            Script.isPay2tr(script) || Script.isNativeWitnessScript(ByteVector(script)) || Script.getWitnessVersion(ByteVector(script)) != null

    @Test
    fun widenedPushesMatchNoTemplate() {
        for (template in templates) {
            assertTrue(matchesAnyTemplate(Script.write(template)))
            assertTrue(Bitcoin.addressFromPublicKeyScript(chain, Script.write(template)) is Either.Right)
            for (script in widened(template)) {
                val hex = Hex.encode(script)
                assertFalse(hex, matchesAnyTemplate(script))
                assertNull(hex, Script.pay2trOutputKey(script))
                assertEquals(hex, Either.Left(BitcoinError.InvalidScript), Bitcoin.addressFromPublicKeyScript(chain, script))
            }
        }
    }

    @Test
    fun aWidenedP2wpkhOutputIsSpendableByAnyone() {
        // Why the address must not be shown: no signature is needed to spend this output.
        val prev = prevTx(widened(p2wpkh).first())
        spend(prev).correctlySpends(listOf(prev), ScriptFlags.SCRIPT_VERIFY_P2SH or ScriptFlags.SCRIPT_VERIFY_WITNESS)
    }

    @Test
    fun truncatedScriptsMatchNoTemplate() {
        for (script in listOf("5120aabb", "512000", "0014aabb", "76a914aabb", "a914aabb", "004c", "00")) {
            assertFalse(script, matchesAnyTemplate(Hex.decode(script)))
            assertNull(script, Script.pay2trOutputKey(Hex.decode(script)))
            assertEquals(script, SilentPaymentInputs.SpInputKind.INELIGIBLE, SilentPaymentInputs.classify(ByteVector(script)))
        }
    }

    @Test
    fun getWitnessVersionReturnsNullForOtherTwoElementScripts() {
        assertNull(Script.getWitnessVersion(listOf(OP_DUP, OP_PUSHDATA(ByteArray(20)))))
        assertNull(Script.getWitnessVersion(listOf(OP_1NEGATE, OP_PUSHDATA(ByteArray(20)))))
        assertNull(Script.getWitnessVersion(listOf(OP_0, OP_PUSHDATA(ByteArray(16)))))
        assertEquals(0, Script.getWitnessVersion(p2wpkh))
        assertEquals(1, Script.getWitnessVersion(p2tr))
        assertEquals(2, Script.getWitnessVersion(segwitV2))
    }

    @Test
    fun isPushExpectsTheSmallestOpcodeForItsSize() {
        assertTrue(OP_PUSHDATA(ByteArray(75)).isPush(75))
        assertFalse(OP_PUSHDATA(ByteArray(75), OP_PUSHDATA1.code).isPush(75))
        // There is no direct push above 75 bytes.
        assertTrue(OP_PUSHDATA(ByteArray(76)).isPush(76))
        assertFalse(OP_PUSHDATA(ByteArray(76), OP_PUSHDATA2.code).isPush(76))
    }

    @Test
    fun signerRefusesAWitnessUtxoWithAWidenedProgram() {
        for (script in widened(p2wpkh) + widened(p2tr)) {
            val prev = prevTx(script)
            val input = Input.WitnessInput.PartiallySignedWitnessInput(
                prev.txOut[0], prev, null, emptyMap(), emptyMap(), null, null,
                emptySet(), emptySet(), emptySet(), emptySet(), null, emptyMap(), null, emptyList(),
            )
            val psbt = Psbt(Global(0, spend(prev), emptyList(), emptyList()), listOf(input), listOf(Output.UnspecifiedOutput(emptyMap(), null, emptyMap(), emptyList())))
            val failure = (psbt.sign(key, 0) as? Either.Left)?.value
            assertTrue("${Hex.encode(script)}: $failure", failure is UpdateFailure.InvalidWitnessUtxo)
        }
    }

    @Test
    fun silentPaymentInputsWithAWidenedPushAreIneligible() {
        val outPoint = OutPoint(TxHash(ByteVector32.Zeroes), 0)
        for (script in widened(p2pkh) + widened(p2wpkh) + widened(p2tr)) {
            assertNull(Hex.encode(script), SilentPayments.eligibleKey(SilentPayments.SpentInput(outPoint, key, ByteVector(script))))
        }
        for (redeemScript in widened(p2wpkh)) {
            val script = ByteVector(Script.write(Script.pay2sh(redeemScript)))
            assertNull(SilentPayments.eligibleKey(SilentPayments.SpentInput(outPoint, key, script, ByteVector(redeemScript))))
        }
    }

    private fun prevTx(script: ByteArray) = Transaction(
        2,
        listOf(TxIn(OutPoint(TxHash(ByteVector32(ByteArray(32) { 1 })), 0), ByteVector.empty, 0)),
        listOf(TxOut(Satoshi(100_000), ByteVector(script))),
        0,
    )

    private fun spend(prev: Transaction) = Transaction(
        2,
        listOf(TxIn(OutPoint(prev, 0), ByteVector.empty, TxIn.SEQUENCE_FINAL)),
        listOf(TxOut(Satoshi(90_000), ByteVector(Script.write(p2wpkh)))),
        0,
    )
}
