package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.crypto.Pack
import com.gorunjinian.vaultovich.utils.Either
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Base64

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
            require(bytes.size() <= 0xffff) { "test fixtures stay below the three-byte varint limit" }
            if (bytes.size() < 0xfd) out.write(bytes.size()) else out.write(byteArrayOf(0xfd.toByte(), bytes.size().toByte(), (bytes.size() shr 8).toByte()))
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

    // ------------------------------------------------------------------ fields that stay in `unknown`

    /** Asserts that each of [good] is kept as it is by read and write, and that the PSBT is refused with any of [bad]. */
    private fun checkField(name: String, versions: List<List<List<DataEntry>>>, map: Int, good: List<DataEntry>, bad: List<DataEntry>) {
        for (maps in versions) {
            fun with(entry: DataEntry) = edit(maps, map) { it.filterNot { e -> e.key == entry.key } + entry }
            for (entry in good) {
                val psbt = read(with(entry))
                val reread = (Psbt.read(Psbt.write(psbt)) as Either.Right).value
                for (p in listOf(psbt, reread)) assertTrue("$name: ${entry.key}", listOf(p.global.unknown, p.inputs[0].unknown, p.outputs[0].unknown)[map].contains(entry))
            }
            for (entry in bad) assertInvalid("$name: ${entry.key.size() - 1} bytes of key data, value of ${entry.value.size()} bytes", with(entry))
        }
    }

    private val point = key.publicKey().value.toByteArray()
    /** Compressed in form, but no point has this x coordinate: it is above the field size. */
    private val notAPoint = byteArrayOf(2) + ByteArray(32) { -1 }
    private val xOnly = key.xOnlyPublicKey().value.toByteArray()
    private val both = listOf(v0, v2)

    @Test
    fun taprootScriptFields() {
        val leaf = xOnly + ByteArray(32) { 3 }
        checkField("PSBT_IN_TAP_SCRIPT_SIG", both, 1,
            listOf(entry(0x14, leaf, ByteArray(64)), entry(0x14, leaf, ByteArray(65) { 1 })),
            listOf(63, 66, 0).map { entry(0x14, leaf, ByteArray(it)) } + listOf(0, 32, 63, 65).map { entry(0x14, ByteArray(it), ByteArray(64)) })
        val script = byteArrayOf(0x51, 0xc0.toByte())
        checkField("PSBT_IN_TAP_LEAF_SCRIPT", both, 1,
            // The last one is an empty script: the value is the leaf version only.
            listOf(33, 65, 33 + 32 * 128).map { entry(0x15, ByteArray(it) { 0xc0.toByte() }, script) } + entry(0x15, ByteArray(33), byteArrayOf(0xc0.toByte())),
            listOf(0, 1, 32, 34, 64, 66, 33 + 32 * 129).map { entry(0x15, ByteArray(it), script) } + entry(0x15, ByteArray(33), byteArrayOf()))
        checkField("PSBT_IN_TAP_MERKLE_ROOT", both, 1, listOf(entry(0x18, ByteArray(32) { 9 })), listOf(0, 31, 33).map { entry(0x18, ByteArray(it)) })
    }

    @Test
    fun musig2Fields() {
        for ((name, map, type) in listOf(Triple("PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS", 1, 0x1a), Triple("PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS", 2, 0x08))) {
            checkField(name, both, map,
                listOf(entry(type, point, point), entry(type, point, point + point + point), entry(type, point, byteArrayOf())),
                listOf(byteArrayOf(), xOnly, point + 0, notAPoint).map { entry(type, it, point) } + listOf(xOnly, point + xOnly, point + 0, point + notAPoint).map { entry(type, point, it) })
        }
        for ((name, type, size) in listOf(Triple("PSBT_IN_MUSIG2_PUB_NONCE", 0x1b, 66), Triple("PSBT_IN_MUSIG2_PARTIAL_SIG", 0x1c, 32))) {
            val value = ByteArray(size) { 2 }
            checkField(name, both, 1,
                listOf(entry(type, point + point, value), entry(type, point + point + ByteArray(32), value)),
                listOf(byteArrayOf(), point, xOnly + point, point + xOnly, point + point + ByteArray(31), point + point + ByteArray(33), notAPoint + point, point + notAPoint).map { entry(type, it, value) } +
                    listOf(0, size - 1, size + 1).map { entry(type, point + point, ByteArray(it)) })
        }
    }

    @Test
    fun silentPaymentFields() {
        val proof = ByteArray(64) { 4 }
        val badKeys = listOf(byteArrayOf(), xOnly, point + 0, notAPoint)
        for ((map, share, dleq) in listOf(Triple(0, 0x07, 0x08), Triple(1, 0x1d, 0x1e))) {
            checkField("ECDH share", listOf(v2), map, listOf(entry(share, point, point)), badKeys.map { entry(share, it, point) } + badKeys.map { entry(share, point, it) })
            checkField("DLEQ proof", listOf(v2), map, listOf(entry(dleq, point, proof)), badKeys.map { entry(dleq, it, proof) } + listOf(0, 63, 65).map { entry(dleq, point, ByteArray(it)) })
            // BIP-375 excludes them from v0. A key of another length used to hide them from that check.
            for (type in listOf(share, dleq)) for (k in badKeys + point) assertInvalid("v0 type $type", edit(v0, map) { it + entry(type, k, if (type == share) point else proof) })
        }
        checkField("PSBT_IN_SP_SPEND_BIP32_DERIVATION", listOf(v2), 1,
            listOf(4, 8, 20).map { entry(0x1f, point, ByteArray(it)) },
            badKeys.map { entry(0x1f, it, ByteArray(4)) } + listOf(0, 3, 5).map { entry(0x1f, point, ByteArray(it)) })
        checkField("PSBT_IN_SP_TWEAK", listOf(v2), 1, listOf(entry(0x20, ByteArray(32) { 6 })), listOf(0, 31, 33).map { entry(0x20, ByteArray(it)) })
        checkField("PSBT_OUT_SP_V0_INFO", listOf(v2), 2,
            listOf(entry(0x09, point + point)),
            listOf(byteArrayOf(), point, point + xOnly, point + point + 0, notAPoint + point, point + notAPoint).map { entry(0x09, it) })
        checkField("PSBT_OUT_SP_V0_LABEL", listOf(v2), 2, listOf(entry(0x0a, int32(7))), listOf(0, 3, 5).map { entry(0x0a, ByteArray(it)) })
        assertInvalid("label without info", edit(v2, 2) { map -> map.filterNot { it.isType(0x09) } })
        read(edit(v2, 2) { map -> map.filterNot { it.isType(0x0a) } })
    }

    @Test
    fun bip371AndBip373Vectors() {
        val vectors = javaClass.getResourceAsStream("/bip371_bip373_test_vectors.tsv")!!.bufferedReader().readLines().filterNot { it.startsWith("#") }.map { it.split("\t") }
        assertEquals(mapOf("371 valid" to 6, "371 invalid" to 11, "373 valid" to 14, "373 invalid" to 10), vectors.groupingBy { "${it[0]} ${it[1]}" }.eachCount())
        for ((bip, kind, description, base64) in vectors) {
            val result = Psbt.read(Base64.getDecoder().decode(base64))
            if (kind == "valid") {
                assertTrue("BIP-$bip $description: $result", result is Either.Right)
                val psbt = (result as Either.Right).value
                assertEquals(description, psbt, (Psbt.read(Psbt.write(psbt)) as Either.Right).value)
            } else {
                assertTrue("BIP-$bip $description: accepted", result is Either.Left)
            }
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
