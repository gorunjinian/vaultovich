package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.crypto.Pack
import com.gorunjinian.vaultovich.utils.Either
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * Segwit inputs described by `PSBT_IN_NON_WITNESS_UTXO` alone, which BIP-174 allows ("can be present for inputs that
 * spend segwit outputs"). The spent script decides how to sign, not the UTXO field: a witness program is verified
 * against the BIP-143 or BIP-341 digest, so a legacy signature for it is one that "would return false".
 *
 * The PSBTs are encoded by hand, map by map, so that reading them back proves nothing was added or dropped.
 */
class SegwitNonWitnessUtxoTest {

    private val master = DeterministicWallet.generate(ByteVector(ByteArray(32) { 47 }))
    private fun key(i: Int): PrivateKey = master.derivePrivateKey(KeyPath("m/84'/1'/0'/0/$i")).privateKey
    private val k0 = key(0)
    private val k1 = key(1)
    private val stranger = key(9)

    private val multisig = Script.createMultiSigMofN(2, listOf(k0.publicKey(), k1.publicKey()))

    /** An input to spend: the output script, what the PSBT says about it, who signs, and the witness they make. */
    private class Case(
        val name: String,
        val script: List<ScriptElt>,
        val fields: List<DataEntry>,
        val signers: List<PrivateKey>,
        val witness: (List<ByteVector>) -> ScriptWitness,
    )

    private val cases = listOf(
        Case("P2WPKH", Script.pay2wpkh(k0.publicKey()), emptyList(), listOf(k0)) { ScriptWitness(listOf(it[0], k0.publicKey().value)) },
        Case("P2SH-P2WPKH", Script.pay2sh(Script.pay2wpkh(k0.publicKey())), listOf(redeemScript(Script.pay2wpkh(k0.publicKey()))), listOf(k0)) {
            ScriptWitness(listOf(it[0], k0.publicKey().value))
        },
        Case("P2WSH", Script.pay2wsh(multisig), listOf(witnessScript(multisig)), listOf(k0, k1)) {
            ScriptWitness(listOf(ByteVector.empty) + it + ByteVector(Script.write(multisig)))
        },
        Case("P2SH-P2WSH", Script.pay2sh(Script.pay2wsh(multisig)), listOf(redeemScript(Script.pay2wsh(multisig)), witnessScript(multisig)), listOf(k0, k1)) {
            ScriptWitness(listOf(ByteVector.empty) + it + ByteVector(Script.write(multisig)))
        },
        Case(
            "P2TR", Script.pay2tr(k0.xOnlyPublicKey(), null as ScriptTree?),
            listOf(
                // PSBT_IN_TAP_BIP32_DERIVATION: no leaves, a zero fingerprint and no path; then PSBT_IN_TAP_INTERNAL_KEY.
                DataEntry(ByteVector("16") + k0.xOnlyPublicKey().value, ByteVector(ByteArray(5))),
                entry(0x17, k0.xOnlyPublicKey().value.toByteArray()),
            ),
            listOf(k0),
        ) { ScriptWitness(it) },
    )

    // ------------------------------------------------------------------ hand encoding

    private fun entry(keyType: Int, value: ByteArray) = DataEntry(ByteVector(byteArrayOf(keyType.toByte())), ByteVector(value))
    private fun redeemScript(script: List<ScriptElt>) = entry(0x04, Script.write(script))
    private fun witnessScript(script: List<ScriptElt>) = entry(0x05, Script.write(script))
    private fun int32(v: Long) = Pack.writeInt32LE(v.toInt())

    private fun prevTx(script: List<ScriptElt>) = Transaction(
        2,
        listOf(TxIn(OutPoint(TxHash(ByteVector32(ByteArray(32) { 1 })), 0), ByteVector.empty, 0)),
        // The spent output is not the first one, so that a wrong index shows.
        listOf(TxOut(Satoshi(1), Script.pay2pkh(stranger.publicKey())), TxOut(Satoshi(100_000), script)),
        0,
    )

    private val destination = TxOut(Satoshi(90_000), Script.pay2wpkh(key(5).publicKey()))

    private fun encode(maps: List<List<DataEntry>>): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x70, 0x73, 0x62, 0x74, 0xff.toByte()))
        fun writeBytes(bytes: ByteVector) {
            require(bytes.size() < 0xfd) { "test fixtures stay below the one-byte varint limit" }
            out.write(bytes.size())
            out.write(bytes.toByteArray())
        }
        maps.forEach { map ->
            map.forEach { writeBytes(it.key); writeBytes(it.value) }
            out.write(0x00)
        }
        return out.toByteArray()
    }

    /** A PSBT whose only input spends output 1 of [prev] and has [fields], without `PSBT_IN_WITNESS_UTXO`. */
    private fun psbtBytes(version: Int, prev: Transaction, fields: List<DataEntry>): ByteArray {
        val utxo = entry(0x00, Transaction.write(prev))
        if (version == 0) {
            val tx = Transaction(2, listOf(TxIn(OutPoint(prev, 1), ByteVector.empty, TxIn.SEQUENCE_FINAL)), listOf(destination), 0)
            return encode(listOf(listOf(entry(0x00, Transaction.write(tx))), listOf(utxo) + fields, emptyList()))
        }
        return encode(
            listOf(
                listOf(entry(0x02, int32(2)), entry(0x04, byteArrayOf(1)), entry(0x05, byteArrayOf(1)), entry(0xfb, int32(2))),
                listOf(utxo) + fields + listOf(entry(0x0e, OutPoint(prev, 1).hash.value.toByteArray()), entry(0x0f, int32(1))),
                listOf(entry(0x03, Pack.writeInt64LE(destination.amount.sat)), entry(0x04, destination.publicKeyScript.toByteArray())),
            )
        )
    }

    private fun read(bytes: ByteArray): Psbt = Psbt.read(bytes).value()

    private fun <L, R> Either<L, R>.value(): R {
        assertTrue("expected Right, got $this", this is Either.Right)
        return (this as Either.Right).value
    }

    private fun Psbt.failure(key: PrivateKey): UpdateFailure? = (sign(key, 0) as? Either.Left)?.value

    private fun forEachCase(check: (String, Case, Transaction, Int) -> Unit) {
        for (case in cases) for (version in listOf(0, 2)) check("${case.name} v$version", case, prevTx(case.script), version)
    }

    // ------------------------------------------------------------------ tests

    @Test
    fun readingAndWritingChangesNothing() = forEachCase { name, case, prev, version ->
        val bytes = psbtBytes(version, prev, case.fields)
        assertArrayEquals(name, bytes, Psbt.write(read(bytes)).toByteArray())
    }

    @Test
    fun signsToAWitnessThatSpendsTheOutput() = forEachCase { name, case, prev, version ->
        var psbt = read(psbtBytes(version, prev, case.fields))
        val signatures = case.signers.map { signer ->
            val result = psbt.sign(signer, 0)
            assertTrue("$name: expected Right, got $result", result is Either.Right)
            result.value().also { psbt = it.psbt }.sig
        }
        // extract() runs the script interpreter with the standard flags.
        val tx = psbt.finalizeWitnessInput(0, case.witness(signatures)).value().extract().value()
        assertEquals(name, case.witness(signatures), tx.txIn[0].witness)
    }

    @Test
    fun signingAddsTheWitnessUtxoAndKeepsTheRest() = forEachCase { name, case, prev, version ->
        // As Bitcoin Core does ("If we have a witness signature, put a witness UTXO").
        val signed = read(psbtBytes(version, prev, case.fields)).sign(k0, 0).value().psbt.inputs[0]
        assertEquals(name, prev.txOut[1], signed.witnessUtxo)
        assertEquals(name, prev, signed.nonWitnessUtxo)
        val before = read(psbtBytes(version, prev, case.fields + entry(0x01, TxOut.write(prev.txOut[1])))).inputs[0]
        assertEquals(name, before.redeemScript, signed.redeemScript)
        assertEquals(name, before.witnessScript, signed.witnessScript)
        assertEquals(name, before.taprootInternalKey, signed.taprootInternalKey)
        assertEquals(name, before.taprootDerivationPaths, signed.taprootDerivationPaths)
    }

    @Test
    fun theSignatureIsTheOneForTheSameInputWithAWitnessUtxo() {
        // ECDSA signatures are deterministic, so the two must be equal.
        for (case in cases.filter { it.name != "P2TR" }) {
            val prev = prevTx(case.script)
            val both = read(psbtBytes(0, prev, case.fields + entry(0x01, TxOut.write(prev.txOut[1]))))
            assertEquals(case.name, both.sign(k0, 0).value(), read(psbtBytes(0, prev, case.fields)).sign(k0, 0).value())
        }
    }

    @Test
    fun refusalsGiveTheRealReason() {
        fun failure(script: List<ScriptElt>, vararg fields: DataEntry, key: PrivateKey = k0) =
            read(psbtBytes(0, prevTx(script), fields.toList())).failure(key)

        for (case in cases.filter { it.name != "P2TR" }) {
            assertEquals(case.name, UpdateFailure.KeyDoesNotMatchInput(0), failure(case.script, *case.fields.toTypedArray(), key = stranger))
        }
        assertEquals(UpdateFailure.InvalidWitnessUtxo("missing witness script"), failure(Script.pay2wsh(multisig)))
        assertEquals(UpdateFailure.CannotSignTaprootScriptTree(0, null), failure(Script.pay2tr(k0.xOnlyPublicKey(), ByteVector32(ByteArray(32) { 3 }))))
        assertEquals(UpdateFailure.CannotSignInput(0, "unsupported witness program"), failure(listOf(OP_2, OP_PUSHDATA(k0.publicKey().hash160()))))
        // The redeem script is a witness program, but not the one the output commits to.
        val otherRedeem = redeemScript(Script.pay2wpkh(k0.publicKey()))
        assertTrue(failure(Script.pay2sh(Script.pay2wpkh(k1.publicKey())), otherRedeem) is UpdateFailure.InvalidNonWitnessUtxo)
    }

    @Test
    fun legacyInputsAreStillSignedAsLegacy() {
        val prev = prevTx(Script.pay2pkh(k0.publicKey()))
        val signed = read(psbtBytes(0, prev, emptyList())).sign(k0, 0).value()
        assertEquals("a legacy input must not gain a witness utxo", null, signed.psbt.inputs[0].witnessUtxo)
        signed.psbt.finalizeNonWitnessInput(0, listOf(OP_PUSHDATA(signed.sig), OP_PUSHDATA(k0.publicKey()))).value().extract().value()
    }

    @Test
    fun anInputSignedElsewhereCanBeFinalized() {
        // Another signer may add its signature without PSBT_IN_WITNESS_UTXO.
        val case = cases.first { it.name == "P2SH-P2WPKH" }
        val prev = prevTx(case.script)
        val sig = read(psbtBytes(0, prev, case.fields)).sign(k0, 0).value().sig
        val partialSig = DataEntry(ByteVector("02") + k0.publicKey().value, sig)
        val psbt = read(psbtBytes(0, prev, listOf(partialSig) + case.fields))
        assertTrue(psbt.finalizeNonWitnessInput(0, listOf(OP_0)) is Either.Left)
        psbt.finalizeWitnessInput(0, case.witness(listOf(sig))).value().extract().value()
    }

    @Test
    fun silentPaymentRulesSeeATaprootInput() {
        // SIGHASH_DEFAULT is allowed when paying a silent payment, but only for taproot inputs (BIP-375).
        val info = entry(0x09, k0.publicKey().value.toByteArray() + k1.publicKey().value.toByteArray())
        fun signWithSighashDefault(name: String): Either<UpdateFailure, SignPsbtResult> {
            val case = cases.first { it.name == name }
            val psbt = read(psbtBytes(2, prevTx(case.script), case.fields + entry(0x03, int32(0))))
            return psbt.copy(outputs = listOf(Output.UnspecifiedOutput(emptyMap(), null, emptyMap(), listOf(info)))).sign(k0, 0)
        }
        assertEquals(64, signWithSighashDefault("P2TR").value().sig.size())
        assertTrue((signWithSighashDefault("P2WPKH") as? Either.Left)?.value is UpdateFailure.SilentPaymentRuleViolation)
    }

    @Test
    fun combineKeepsBothSignersData() {
        val case = cases.first { it.name == "P2WSH" }
        val psbt = read(psbtBytes(0, prevTx(case.script), case.fields))
        val first = psbt.sign(k0, 0).value()
        val second = psbt.sign(k1, 0).value()
        val combined = Psbt.combine(psbt, first.psbt, second.psbt).value()
        combined.finalizeWitnessInput(0, case.witness(listOf(first.sig, second.sig))).value().extract().value()
    }
}
