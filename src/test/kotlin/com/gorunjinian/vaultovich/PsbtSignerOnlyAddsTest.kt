package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.crypto.Pack
import com.gorunjinian.vaultovich.utils.Either
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * BIP-174: "The Signer must only add data to a PSBT." The writer re-serializes the parsed model, so an optional field
 * the reader fills in with a default must not come back out as data the host never sent, and one the host did send
 * must not be dropped. Two such fields:
 *
 *  - `PSBT_GLOBAL_VERSION` = 0, which a v0 PSBT may state or leave out.
 *  - `PSBT_IN_SEQUENCE`, which a v2 input may leave out to mean `0xffffffff`.
 *
 * The PSBTs here are encoded by hand, map by map, rather than by [Psbt.write]: a fixture made by the writer would
 * make the round trip prove nothing. Entries are listed in the order the writer emits them, so an unchanged PSBT
 * must come back byte for byte, and a signed one must hold every original entry plus partial signatures only.
 */
class PsbtSignerOnlyAddsTest {

    private val master = DeterministicWallet.generate(ByteVector(ByteArray(32) { 37 }))
    private fun key(i: Int): PrivateKey = master.derivePrivateKey(KeyPath("m/84'/1'/0'/0/$i")).privateKey
    private fun p2wpkh(k: PrivateKey) = ByteVector(Script.write(Script.pay2wpkh(k.publicKey())))

    private val signer = key(0)
    private val destination = TxOut(Satoshi(90_000), p2wpkh(key(1)))

    /** A previous transaction paying our key at output 0; [salt] keeps outpoints distinct. */
    private fun prevTx(salt: Int) = Transaction(
        version = 2,
        txIn = listOf(TxIn(OutPoint(TxHash(ByteVector32(ByteArray(32) { salt.toByte() })), 0), ByteVector.empty, 0)),
        txOut = listOf(TxOut(Satoshi(100_000), p2wpkh(signer))),
        lockTime = 0,
    )

    // ------------------------------------------------------------------ hand encoding

    private fun entry(keyType: Int, value: ByteArray) = DataEntry(ByteVector(byteArrayOf(keyType.toByte())), ByteVector(value))
    private fun int32(v: Long) = Pack.writeInt32LE(v.toInt())

    private fun varint(n: Int, out: ByteArrayOutputStream) {
        require(n < 0xfd) { "test fixtures stay below the one-byte varint limit" }
        out.write(n)
    }

    private fun encode(maps: List<List<DataEntry>>): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x70, 0x73, 0x62, 0x74, 0xff.toByte()))
        maps.forEach { map ->
            map.forEach { e ->
                varint(e.key.size(), out); out.write(e.key.toByteArray())
                varint(e.value.size(), out); out.write(e.value.toByteArray())
            }
            out.write(0x00)
        }
        return out.toByteArray()
    }

    /** Splits PSBT bytes back into their key-value maps, without interpreting any of them. */
    private fun decode(bytes: ByteArray): List<List<DataEntry>> {
        assertArrayEquals(byteArrayOf(0x70, 0x73, 0x62, 0x74, 0xff.toByte()), bytes.copyOfRange(0, 5))
        var pos = 5
        fun readVarint(): Int {
            val first = bytes[pos++].toInt() and 0xff
            if (first < 0xfd) return first
            assertEquals("only 0xfd varints are expected", 0xfd, first)
            return (bytes[pos++].toInt() and 0xff) or ((bytes[pos++].toInt() and 0xff) shl 8)
        }
        fun take(n: Int) = ByteVector(bytes.copyOfRange(pos, pos + n)).also { pos += n }
        val maps = mutableListOf<List<DataEntry>>()
        while (pos < bytes.size) {
            val map = mutableListOf<DataEntry>()
            while (true) {
                val keyLength = readVarint()
                if (keyLength == 0) break
                val key = take(keyLength)
                map.add(DataEntry(key, take(readVarint())))
            }
            maps.add(map)
        }
        return maps
    }

    /** v0: a global unsigned tx, optionally with an explicit `PSBT_GLOBAL_VERSION` = 0. */
    private fun v0(explicitVersion: Boolean): ByteArray {
        val prev = prevTx(1)
        val tx = Transaction(2, listOf(TxIn(OutPoint(prev, 0), ByteVector.empty, TxIn.SEQUENCE_FINAL)), listOf(destination), 0)
        val global = listOf(entry(0x00, Transaction.write(tx))) + if (explicitVersion) listOf(entry(0xfb, int32(0))) else emptyList()
        val input = listOf(entry(0x00, Transaction.write(prev)), entry(0x01, TxOut.write(prev.txOut[0])))
        return encode(listOf(global, input, emptyList()))
    }

    /** v2: one input per entry of [sequences], whose `PSBT_IN_SEQUENCE` is left out where the entry is null. */
    private fun v2(vararg sequences: Long?, salt: Int = 1): ByteArray {
        val prevs = sequences.indices.map { prevTx(salt + it) }
        val global = listOf(
            entry(0x02, int32(2)), // PSBT_GLOBAL_TX_VERSION
            entry(0x04, byteArrayOf(sequences.size.toByte())), // PSBT_GLOBAL_INPUT_COUNT
            entry(0x05, byteArrayOf(1)), // PSBT_GLOBAL_OUTPUT_COUNT
            entry(0xfb, int32(2)), // PSBT_GLOBAL_VERSION
        )
        val inputs = sequences.mapIndexed { i, sequence ->
            listOfNotNull(
                entry(0x00, Transaction.write(prevs[i])),
                entry(0x01, TxOut.write(prevs[i].txOut[0])),
                entry(0x0e, OutPoint(prevs[i], 0).hash.value.toByteArray()), // PSBT_IN_PREVIOUS_TXID
                entry(0x0f, int32(0)), // PSBT_IN_OUTPUT_INDEX
                sequence?.let { entry(0x10, int32(it)) }, // PSBT_IN_SEQUENCE
            )
        }
        val output = listOf(
            entry(0x03, Pack.writeInt64LE(destination.amount.sat)), // PSBT_OUT_AMOUNT
            entry(0x04, destination.publicKeyScript.toByteArray()), // PSBT_OUT_SCRIPT
        )
        return encode(listOf(global) + inputs + listOf(output))
    }

    // ------------------------------------------------------------------ helpers

    private fun read(bytes: ByteArray): Psbt {
        val result = Psbt.read(bytes)
        assertTrue("expected Right, got $result", result is Either.Right)
        return (result as Either.Right).value
    }

    private fun Psbt.signAll(): Psbt = inputs.indices.fold(this) { psbt, i ->
        val result = psbt.sign(signer, i)
        assertTrue("expected Right, got $result", result is Either.Right)
        (result as Either.Right).value.psbt
    }

    private fun <T> Either<UpdateFailure, T>.value(): T {
        assertTrue("expected Right, got $this", this is Either.Right)
        return (this as Either.Right).value
    }

    private fun List<DataEntry>.has(keyType: Int) = any { it.key.size() == 1 && it.key[0] == keyType.toByte() }

    /** Every map of [signed] holds every entry of the same map in [original], and adds partial signatures only. */
    private fun assertOnlySignaturesAdded(original: ByteArray, signed: ByteArray) {
        val before = decode(original)
        val after = decode(signed)
        assertEquals("map count", before.size, after.size)
        before.zip(after).forEachIndexed { i, (b, a) ->
            assertTrue("map $i lost entries: ${b - a.toSet()}", a.containsAll(b))
            val added = a - b.toSet()
            assertTrue("map $i gained more than partial signatures: $added", added.all { it.key[0] == 0x02.toByte() })
        }
        assertTrue("signing added no signature", after.sumOf { it.size } > before.sumOf { it.size })
    }

    // ------------------------------------------------------------------ PSBT_GLOBAL_VERSION

    @Test
    fun v0ExplicitVersionZeroIsKept() {
        val original = v0(explicitVersion = true)
        val psbt = read(original)
        assertTrue(psbt.global.explicitVersion)
        assertArrayEquals(original, Psbt.write(psbt).toByteArray())

        val signed = Psbt.write(psbt.signAll()).toByteArray()
        assertOnlySignaturesAdded(original, signed)
        assertTrue(decode(signed)[0].has(0xfb))
    }

    @Test
    fun v0WithoutVersionGainsNone() {
        val original = v0(explicitVersion = false)
        val psbt = read(original)
        assertFalse(psbt.global.explicitVersion)
        assertArrayEquals(original, Psbt.write(psbt).toByteArray())

        val signed = Psbt.write(psbt.signAll()).toByteArray()
        assertOnlySignaturesAdded(original, signed)
        assertFalse(decode(signed)[0].has(0xfb))
    }

    @Test
    fun combineKeepsAVersionEitherSideStates() {
        val explicit = read(v0(explicitVersion = true))
        val implicit = read(v0(explicitVersion = false))
        for (combined in listOf(Psbt.combine(explicit, implicit), Psbt.combine(implicit, explicit))) {
            assertTrue(decode(Psbt.write(combined.value()).toByteArray())[0].has(0xfb))
        }
        assertFalse(decode(Psbt.write(Psbt.combine(implicit, implicit).value()).toByteArray())[0].has(0xfb))
    }

    // ------------------------------------------------------------------ PSBT_IN_SEQUENCE

    @Test
    fun v2SequenceIsWrittenExactlyWhereItWasRead() {
        // Left out, stated as final, stated as non-final: only the first may stay without the field.
        val original = v2(null, TxIn.SEQUENCE_FINAL, 0xfffffffdL)
        val psbt = read(original)
        assertEquals(listOf(TxIn.SEQUENCE_FINAL, TxIn.SEQUENCE_FINAL, 0xfffffffdL), psbt.global.tx.txIn.map { it.sequence })
        assertEquals(setOf(psbt.global.tx.txIn[0].outPoint), psbt.global.inputsOmittingSequence)
        assertArrayEquals(original, Psbt.write(psbt).toByteArray())

        val signed = Psbt.write(psbt.signAll()).toByteArray()
        assertOnlySignaturesAdded(original, signed)
        assertEquals(listOf(false, true, true), decode(signed).subList(1, 4).map { it.has(0x10) })
    }

    @Test
    fun aSequenceChangedAwayFromFinalIsWritten() {
        val psbt = read(v2(null))
        val txIn = psbt.global.tx.txIn[0]
        val changed = psbt.copy(global = psbt.global.copy(tx = psbt.global.tx.copy(txIn = listOf(txIn.copy(sequence = 0xfffffffdL)))))
        val written = decode(Psbt.write(changed).toByteArray())[1]
        assertTrue(written.contains(entry(0x10, int32(0xfffffffdL))))
    }

    @Test
    fun combineKeepsASequenceEitherSideStates() {
        val omitting = read(v2(null))
        val stating = read(v2(TxIn.SEQUENCE_FINAL))
        assertEquals("same transaction", omitting.global.tx.txid, stating.global.tx.txid)
        for (combined in listOf(Psbt.combine(omitting, stating), Psbt.combine(stating, omitting))) {
            assertTrue(decode(Psbt.write(combined.value()).toByteArray())[1].has(0x10))
        }
        assertFalse(decode(Psbt.write(Psbt.combine(omitting, omitting).value()).toByteArray())[1].has(0x10))
    }

    @Test
    fun joinKeepsEachInputsOwnSequenceField() {
        val omitting = read(v2(null, salt = 1))
        val stating = read(v2(TxIn.SEQUENCE_FINAL, salt = 2))
        val joined = decode(Psbt.write(Psbt.join(omitting, stating).value()).toByteArray())
        assertEquals(listOf(false, true), joined.subList(1, 3).map { it.has(0x10) })
    }

    // ------------------------------------------------------------------ fields of an input or output in any combination

    private val redeem = Script.pay2wpkh(signer.publicKey())
    private val nested = Script.pay2sh(redeem)
    private val fingerprintAndPath = int32(0) + int32(1)

    /** A valid entry for each field an input can have, in the order the writer emits them. */
    private fun inputFields(prev: Transaction) = listOf(
        entry(0x00, Transaction.write(prev)),
        entry(0x01, TxOut.write(prev.txOut[0])),
        DataEntry(ByteVector("02") + signer.publicKey().value, ByteVector(ByteArray(71) { 1 })), // PSBT_IN_PARTIAL_SIG
        entry(0x03, int32(1)), // PSBT_IN_SIGHASH_TYPE
        entry(0x04, Script.write(redeem)), // PSBT_IN_REDEEM_SCRIPT
        entry(0x05, Script.write(Script.pay2pkh(signer.publicKey()))), // PSBT_IN_WITNESS_SCRIPT
        DataEntry(ByteVector("06") + signer.publicKey().value, ByteVector(fingerprintAndPath)), // PSBT_IN_BIP32_DERIVATION
        entry(0x07, Script.write(listOf(OP_PUSHDATA(Script.write(redeem))))), // PSBT_IN_FINAL_SCRIPTSIG
        entry(0x08, ScriptWitness.write(ScriptWitness(listOf(ByteVector("01"))))), // PSBT_IN_FINAL_SCRIPTWITNESS
        entry(0x13, ByteArray(64) { 2 }), // PSBT_IN_TAP_KEY_SIG
        DataEntry(ByteVector("16") + signer.xOnlyPublicKey().value, ByteVector(byteArrayOf(0) + fingerprintAndPath)), // PSBT_IN_TAP_BIP32_DERIVATION
        entry(0x17, signer.xOnlyPublicKey().value.toByteArray()), // PSBT_IN_TAP_INTERNAL_KEY
    )

    private fun payingTo(script: List<ScriptElt>, salt: Int = 1) = prevTx(salt).copy(txOut = listOf(TxOut(Satoshi(100_000), ByteVector(Script.write(script)))))

    /** A PSBT whose inputs spend output 0 of each transaction and hold exactly the given fields. */
    private fun psbtWith(version: Int, inputs: List<Pair<Transaction, List<DataEntry>>>, outputFields: List<DataEntry> = emptyList()): ByteArray {
        if (version == 0) {
            val tx = Transaction(2, inputs.map { TxIn(OutPoint(it.first, 0), ByteVector.empty, TxIn.SEQUENCE_FINAL) }, listOf(destination), 0)
            return encode(listOf(listOf(entry(0x00, Transaction.write(tx)))) + inputs.map { it.second } + listOf(outputFields))
        }
        val global = listOf(entry(0x02, int32(2)), entry(0x04, byteArrayOf(inputs.size.toByte())), entry(0x05, byteArrayOf(1)), entry(0xfb, int32(2)))
        val inputMaps = inputs.map { (prev, fields) -> fields + entry(0x0e, OutPoint(prev, 0).hash.value.toByteArray()) + entry(0x0f, int32(0)) }
        val amountAndScript = listOf(entry(0x03, Pack.writeInt64LE(destination.amount.sat)), entry(0x04, destination.publicKeyScript.toByteArray()))
        return encode(listOf(global) + inputMaps + listOf((outputFields + amountAndScript).sortedBy { it.key[0] }))
    }

    private fun <T> subsets(all: List<T>): Sequence<List<T>> = (0 until (1 shl all.size)).asSequence().map { bits -> all.filterIndexed { i, _ -> bits shr i and 1 == 1 } }

    private fun List<DataEntry>.keyTypes() = joinToString(" ") { "%02x".format(it.key[0]) }

    private fun List<DataEntry>.only(vararg types: Int) = filter { (it.key[0].toInt() and 0xff) in types }

    @Test
    fun everyCombinationOfInputFieldsIsKept() {
        for (script in listOf(redeem, nested, Script.pay2pkh(signer.publicKey()))) for (version in listOf(0, 2)) {
            val prev = payingTo(script)
            for (fields in subsets(inputFields(prev))) {
                val original = psbtWith(version, listOf(prev to fields))
                val written = Psbt.write(read(original)).toByteArray()
                if (!original.contentEquals(written)) assertEquals("v$version $script", fields.keyTypes(), decode(written)[1].keyTypes())
                assertArrayEquals(original, written)
            }
        }
    }

    @Test
    fun everyCombinationOfOutputFieldsIsKept() {
        val all = listOf(
            entry(0x00, Script.write(redeem)), // PSBT_OUT_REDEEM_SCRIPT
            entry(0x01, Script.write(Script.pay2pkh(signer.publicKey()))), // PSBT_OUT_WITNESS_SCRIPT
            DataEntry(ByteVector("02") + signer.publicKey().value, ByteVector(fingerprintAndPath)), // PSBT_OUT_BIP32_DERIVATION
            entry(0x05, signer.xOnlyPublicKey().value.toByteArray()), // PSBT_OUT_TAP_INTERNAL_KEY
            DataEntry(ByteVector("07") + signer.xOnlyPublicKey().value, ByteVector(byteArrayOf(0) + fingerprintAndPath)), // PSBT_OUT_TAP_BIP32_DERIVATION
        )
        val prev = prevTx(1)
        for (version in listOf(0, 2)) for (fields in subsets(all)) {
            val original = psbtWith(version, listOf(prev to emptyList()), fields)
            assertArrayEquals("v$version ${fields.keyTypes()}", original, Psbt.write(read(original)).toByteArray())
        }
    }

    @Test
    fun anAnchorInputLosesNothing() {
        // The reader finalizes these by itself, so entries may be added.
        val prev = payingTo(Script.pay2anchor)
        for (fields in subsets(inputFields(prev))) {
            val written = decode(Psbt.write(read(psbtWith(0, listOf(prev to fields)))).toByteArray())[1]
            assertTrue("${fields.keyTypes()} became ${written.keyTypes()}", written.containsAll(fields))
        }
    }

    @Test
    fun signingLeavesTheOtherInputsAlone() {
        val prev = prevTx(1)
        val other = payingTo(nested, 2)
        val all = inputFields(other)
        val shapes = listOf(
            all.only(0x02, 0x04, 0x05), // no UTXO yet, but already signed by someone
            all.only(0x00, 0x05, 0x13, 0x17), // segwit fields next to the previous transaction only
            all.only(0x00, 0x01, 0x03, 0x06, 0x08), // finalized, with leftovers
            all.only(0x00, 0x07, 0x08), // finalized, without PSBT_IN_WITNESS_UTXO
        )
        for (version in listOf(0, 2)) for (shape in shapes) {
            val original = psbtWith(version, listOf(prev to inputFields(prev).only(0x00, 0x01), other to shape))
            assertOnlySignaturesAdded(original, Psbt.write(read(original).sign(signer, 0).value().psbt).toByteArray())
        }
    }

    @Test
    fun aFinalizedInputIsFinalizedWhateverElseItHolds() {
        for (script in listOf(redeem, nested)) {
            val prev = payingTo(script)
            val signature = read(psbtWith(0, listOf(prev to inputFields(prev).only(0x00, 0x01, 0x04)))).sign(signer, 0).value().sig
            val final = listOfNotNull(
                if (script == nested) entry(0x07, Script.write(listOf(OP_PUSHDATA(Script.write(redeem))))) else null,
                entry(0x08, ScriptWitness.write(ScriptWitness(listOf(signature, signer.publicKey().value)))),
            )
            val leftovers = inputFields(prev).only(0x02, 0x03, 0x04, 0x06)
            for (utxo in listOf(listOf(0x00), listOf(0x01), listOf(0x00, 0x01))) for (extra in listOf(emptyList(), leftovers)) {
                val psbt = read(psbtWith(0, listOf(prev to inputFields(prev).only(*utxo.toIntArray()) + extra + final)))
                val refusal = (psbt.sign(signer, 0) as Either.Left).value as UpdateFailure.CannotSignInput
                assertTrue(refusal.reason, refusal.reason.contains("already been finalized"))
                assertEquals(signature, psbt.extract().value().txIn[0].witness.stack[0])
            }
        }
    }

    @Test
    fun combineKeepsWhatEitherSideHolds() {
        val prev = prevTx(1)
        val all = inputFields(prev)
        fun combined(a: List<DataEntry>, b: List<DataEntry>): List<List<DataEntry>> {
            val (first, second) = listOf(a, b).map { read(psbtWith(0, listOf(prev to it))) }
            return listOf(Psbt.combine(first, second), Psbt.combine(second, first)).map { result ->
                val bytes = Psbt.write(result.value()).toByteArray()
                read(bytes) // a repeated key would be refused here
                decode(bytes)[1]
            }
        }
        // A signature on an input without a UTXO, and the same input with one; then a finalized input and a signed one.
        for ((a, b) in listOf(all.only(0x02, 0x04) to all.only(0x00, 0x01, 0x02, 0x03), all.only(0x00, 0x01, 0x08) to all.only(0x00, 0x01, 0x02, 0x03, 0x06))) {
            for (result in combined(a, b)) assertEquals((a + b).toSet(), result.toSet())
        }
    }
}
