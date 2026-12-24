package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.crypto.Pack
import com.gorunjinian.vaultovich.utils.Either
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/**
 * BIP-174: "If any key or value does not match the specified format for that type, the PSBT must be considered invalid.
 * For example, any key that has no data except for the type specifier must only have the type specifier in the key."
 *
 * A reader that skips such an entry, or the end of a value, reads another transaction than a strict one does from the
 * same file, and drops what it skipped when it writes the PSBT again. The PSBTs here are encoded by hand, since
 * [Psbt.write] can't produce them. They hold every field whose key has no data, and nothing else about them is
 * meaningful: the inputs are not signable.
 */
class PsbtStrictFormatTest {

    private val key = DeterministicWallet.generate(ByteVector(ByteArray(32) { 43 })).derivePrivateKey(KeyPath("m/84'/1'/0'/0/0")).privateKey
    private val script = Script.write(Script.pay2wpkh(key.publicKey()))
    private val prev = Transaction(
        2,
        listOf(TxIn(OutPoint(TxHash(ByteVector32(ByteArray(32) { 1 })), 0), ByteVector.empty, 0)),
        listOf(TxOut(Satoshi(100_000), ByteVector(script))),
        0,
    )
    private val unsignedTx = Transaction(
        2,
        listOf(TxIn(OutPoint(prev, 0), ByteVector.empty, TxIn.SEQUENCE_FINAL)),
        listOf(TxOut(Satoshi(90_000), ByteVector(script))),
        0,
    )

    private fun int32(v: Long) = Pack.writeInt32LE(v.toInt())
    private fun entry(keyType: Int, value: ByteArray) = DataEntry(ByteVector(byteArrayOf(keyType.toByte())), ByteVector(value))
    private fun entry(keyType: Int, keyData: ByteArray, value: ByteArray) = DataEntry(ByteVector(byteArrayOf(keyType.toByte()) + keyData), ByteVector(value))
    private fun DataEntry.withKeyData() = copy(key = key + ByteVector("00"))
    private fun DataEntry.withTrailingByte() = copy(value = value + ByteVector("00"))
    private fun DataEntry.isType(keyType: Int) = key[0] == keyType.toByte()

    // ------------------------------------------------------------------ fixtures: global, input and output map

    private val commonInput = listOf(
        entry(0x00, Transaction.write(prev)), // PSBT_IN_NON_WITNESS_UTXO
        entry(0x01, TxOut.write(prev.txOut[0])), // PSBT_IN_WITNESS_UTXO
        entry(0x03, int32(1)), // PSBT_IN_SIGHASH_TYPE
        entry(0x04, byteArrayOf(0x51)), // PSBT_IN_REDEEM_SCRIPT
        entry(0x05, byteArrayOf(0x51)), // PSBT_IN_WITNESS_SCRIPT
        entry(0x07, byteArrayOf(0x51)), // PSBT_IN_FINAL_SCRIPTSIG
        entry(0x08, byteArrayOf(1, 1, 7)), // PSBT_IN_FINAL_SCRIPTWITNESS: a stack of one 1-byte item
        entry(0x13, ByteArray(64)), // PSBT_IN_TAP_KEY_SIG
        entry(0x17, key.xOnlyPublicKey().value.toByteArray()), // PSBT_IN_TAP_INTERNAL_KEY
        entry(0x18, ByteArray(32)), // PSBT_IN_TAP_MERKLE_ROOT
    )
    private val commonOutput = listOf(
        entry(0x00, byteArrayOf(0x51)), // PSBT_OUT_REDEEM_SCRIPT
        entry(0x01, byteArrayOf(0x51)), // PSBT_OUT_WITNESS_SCRIPT
        entry(0x05, key.xOnlyPublicKey().value.toByteArray()), // PSBT_OUT_TAP_INTERNAL_KEY
    )
    private val message = entry(0x09, byteArrayOf(0x68, 0x69)) // PSBT_GLOBAL_GENERIC_SIGNED_MESSAGE

    private val v0 = listOf(
        listOf(entry(0x00, Transaction.write(unsignedTx)), message, entry(0xfb, int32(0))),
        commonInput,
        commonOutput,
    )
    private val v2 = listOf(
        listOf(
            entry(0x02, int32(2)), // PSBT_GLOBAL_TX_VERSION
            entry(0x03, int32(1000)), // PSBT_GLOBAL_FALLBACK_LOCKTIME
            entry(0x04, byteArrayOf(1)), // PSBT_GLOBAL_INPUT_COUNT
            entry(0x05, byteArrayOf(1)), // PSBT_GLOBAL_OUTPUT_COUNT
            entry(0x06, byteArrayOf(3)), // PSBT_GLOBAL_TX_MODIFIABLE
            message,
            entry(0xfb, int32(2)), // PSBT_GLOBAL_VERSION
        ),
        commonInput + listOf(
            entry(0x0e, OutPoint(prev, 0).hash.value.toByteArray()), // PSBT_IN_PREVIOUS_TXID
            entry(0x0f, int32(0)), // PSBT_IN_OUTPUT_INDEX
            entry(0x10, int32(0xfffffffdL)), // PSBT_IN_SEQUENCE
            entry(0x11, int32(600_000_000)), // PSBT_IN_REQUIRED_TIME_LOCKTIME
            entry(0x12, int32(1_000_000)), // PSBT_IN_REQUIRED_HEIGHT_LOCKTIME
            entry(0x20, ByteArray(32) { 5 }), // PSBT_IN_SP_TWEAK
        ),
        commonOutput + listOf(
            entry(0x03, Pack.writeInt64LE(90_000)), // PSBT_OUT_AMOUNT
            entry(0x04, script), // PSBT_OUT_SCRIPT
            entry(0x09, key.publicKey().value.toByteArray() + key.publicKey().value.toByteArray()), // PSBT_OUT_SP_V0_INFO
            entry(0x0a, int32(1)), // PSBT_OUT_SP_V0_LABEL
        ),
    )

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

    /** [maps] with map number [index] changed. */
    private fun edit(maps: List<List<DataEntry>>, index: Int, change: (List<DataEntry>) -> List<DataEntry>) =
        maps.mapIndexed { i, map -> if (i == index) change(map) else map }

    private fun assertInvalid(description: String, maps: List<List<DataEntry>>) {
        val result = Psbt.read(encode(maps))
        assertTrue("$description: expected Left, got $result", result is Either.Left)
    }

    /** Runs [check] on every entry of the v0 and v2 fixtures, with a description and the entry's map number. */
    private fun forEachField(check: (String, List<List<DataEntry>>, Int, DataEntry) -> Unit) {
        for ((version, maps) in listOf(0 to v0, 2 to v2)) maps.forEachIndexed { i, map ->
            map.forEach { check("v$version ${listOf("global", "input", "output")[i]} type ${it.key.toHex()}", maps, i, it) }
        }
    }

    private fun read(maps: List<List<DataEntry>>): Psbt {
        val result = Psbt.read(encode(maps))
        assertTrue("expected Right, got $result", result is Either.Right)
        return (result as Either.Right).value
    }

    // ------------------------------------------------------------------ keys

    @Test
    fun theFixturesAreValid() {
        assertEquals(0L, read(v0).global.version)
        assertEquals(1_000_000L, read(v2).global.tx.lockTime)
    }

    @Test
    fun aTypeWithoutKeyDataMustBeTheWholeKey() = forEachField { field, maps, i, entry ->
        assertInvalid(field, edit(maps, i) { map -> map.map { if (it == entry) it.withKeyData() else it } })
    }

    @Test
    fun aSecondEntryWithKeyDataIsNotSkipped() = forEachField { field, maps, i, entry ->
        // Its key differs from the valid entry's, so this is not a duplicate key.
        assertInvalid("$field, extra entry last", edit(maps, i) { it + entry.withKeyData() })
        assertInvalid("$field, extra entry first", edit(maps, i) { listOf(entry.withKeyData()) + it })
    }

    @Test
    fun locktimesUnderLongerKeysAreNotReadAsLocktimes() {
        // The entry used to be taken for the fallback locktime (key 0300), or to be ignored (keys 1100 and 1200), where
        // a strict parser refuses the PSBT: two cosigners would sign different transactions.
        val noRequired = edit(v2, 1) { map -> map.filterNot { it.isType(0x11) || it.isType(0x12) } }
        assertEquals(1000L, read(noRequired).global.tx.lockTime)
        assertInvalid("fallback locktime", edit(noRequired, 0) { map -> map.map { if (it.isType(0x03)) it.withKeyData() else it } })
        assertInvalid("time locktime", edit(noRequired, 1) { it + DataEntry(ByteVector("1100"), ByteVector(int32(600_000_000))) })
        assertInvalid("height locktime", edit(noRequired, 1) { it + DataEntry(ByteVector("1200"), ByteVector(int32(1_000_000))) })
    }

    @Test
    fun aV2PsbtMustNotHoldAnUnsignedTxUnderAnyKey() {
        val globalTx = v0[0][0]
        assertInvalid("unsigned tx", edit(v2, 0) { it + globalTx })
        assertInvalid("unsigned tx with key data", edit(v2, 0) { it + globalTx.withKeyData() })
    }

    @Test
    fun entriesOfTypesTheLibraryDoesNotReadAreStillKept() {
        // PSBT_IN_POR_COMMITMENT, PSBT_IN_PROPRIETARY and an unassigned type, all with key data.
        val entries = listOf("0901", "fc0174", "f001").map { DataEntry(ByteVector(it), ByteVector("0102")) }
        for (maps in listOf(v0, v2)) assertTrue(read(edit(maps, 1) { it + entries }).inputs[0].unknown.containsAll(entries))
    }

    @Test
    fun uncompressedPublicKeysAreKeptAsTheyAre() {
        // BIP-174 gives the key data as "<bytes pubkey>", and only segwit rules out uncompressed keys.
        val uncompressed = key.publicKey().toUncompressedBin()
        val path = ByteArray(4) { 7 } + int32(0) + int32(5)
        val signature = entry(0x02, uncompressed, ByteArray(71) { 1 })
        val derivation = entry(0x06, uncompressed, path)
        val outputDerivation = entry(0x02, uncompressed, path)
        for (maps in listOf(v0, v2)) {
            val psbt = read(edit(edit(maps, 1) { it + signature + derivation }, 2) { it + outputDerivation })
            for (p in listOf(psbt, (Psbt.read(Psbt.write(psbt)) as Either.Right).value)) {
                assertTrue(p.inputs[0].unknown.containsAll(listOf(signature, derivation)))
                assertTrue(p.outputs[0].unknown.contains(outputDerivation))
            }
        }
    }

    @Test
    fun publicKeysInAnyOtherFormAreRefused() {
        val compressed = key.publicKey().value.toByteArray()
        val uncompressed = key.publicKey().toUncompressedBin()
        val hybrid = uncompressed.copyOf().also { it[0] = 6 }
        val path = ByteArray(8)
        for (maps in listOf(v0, v2)) for ((map, type) in listOf(1 to 0x02, 1 to 0x06, 2 to 0x02)) {
            for (bad in listOf(byteArrayOf(), compressed.copyOf(32), uncompressed.copyOf(64), uncompressed + 0, hybrid)) {
                assertInvalid("map $map type $type, key of ${bad.size} bytes", edit(maps, map) { it + entry(type, bad, path) })
            }
        }
        // The value has to be a derivation path whatever the form of the key.
        for (maps in listOf(v0, v2)) for ((map, type) in listOf(1 to 0x06, 2 to 0x02)) for (k in listOf(compressed, uncompressed)) for (size in listOf(0, 3, 5)) {
            assertInvalid("map $map, path of $size bytes", edit(maps, map) { it + entry(type, k, ByteArray(size)) })
        }
    }

    // ------------------------------------------------------------------ values

    @Test
    fun trailingBytesInAValueAreRefused() {
        fun check(field: String, maps: List<List<DataEntry>>, i: Int, keyType: Int) =
            assertInvalid(field, edit(maps, i) { map -> map.map { if (it.isType(keyType)) it.withTrailingByte() else it } })
        check("global transaction", v0, 0, 0x00)
        check("input count", v2, 0, 0x04)
        check("output count", v2, 0, 0x05)
        for (maps in listOf(v0, v2)) {
            check("non-witness utxo", maps, 1, 0x00)
            check("witness utxo", maps, 1, 0x01)
            check("final script witness", maps, 1, 0x08)
        }
    }

    @Test
    fun bip174ValueThatIsNotItsStatedSize() {
        // BIP-174's invalid vector "PSBT with an invalid value data due to its size being not the stated size".
        val result = Psbt.read(ByteVector("70736274ff0100337401ff0700010000000100ff01000a73317428ff0000000001ff010301000001000000000000000076010000004100090000000000"))
        assertTrue("expected InvalidGlobalTx, got $result", (result as? Either.Left)?.value is ParseFailure.InvalidGlobalTx)
    }

    @Test
    fun readFullyTakesTheWholeInput() {
        val bytes = TxOut.write(prev.txOut[0])
        assertEquals(prev.txOut[0], TxOut.readFully(bytes))
        assertArrayEquals(bytes, TxOut.write(TxOut.readFully(bytes)))
        assertTrue(runCatching { TxOut.readFully(bytes + 0) }.exceptionOrNull() is IllegalArgumentException)
    }
}
