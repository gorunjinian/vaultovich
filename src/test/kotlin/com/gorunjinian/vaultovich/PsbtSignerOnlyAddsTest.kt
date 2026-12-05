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
}
