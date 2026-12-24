package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.crypto.Pack
import com.gorunjinian.vaultovich.utils.Either
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** The hashes that a transaction keeps for its signature hashes must never change what is signed. */
class SighashMidstateTest {

    // bips/bip-0341/wallet-test-vectors.json, "keyPathSpending"
    private val unsignedTx = "02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000000000fffffffff8e1f583384333689228c5d28eac13366be082dc57441760d957275419a418420000000000fffffffff0689180aa63b30cb162a73c6d2a38b7eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe3941215893a2a3446d32acd050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f848531bbb1d5d5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af10100000000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb0000000020ac9a87f5594be208f8532db38cff670c450ed2fea8fcdefcc9a663f78bab962b0065cd1d"
    private val spent = listOf(
        TxOut(Satoshi(420000000), ByteVector("512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343")),
        TxOut(Satoshi(462000000), ByteVector("5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3")),
        TxOut(Satoshi(294000000), ByteVector("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac")),
        TxOut(Satoshi(504000000), ByteVector("5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e")),
        TxOut(Satoshi(630000000), ByteVector("512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605")),
        TxOut(Satoshi(378000000), ByteVector("00147dd65592d0ab2fe0d0257d571abf032cd9db93dc")),
        TxOut(Satoshi(672000000), ByteVector("512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831")),
        TxOut(Satoshi(546000000), ByteVector("5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5")),
        TxOut(Satoshi(588000000), ByteVector("512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220")),
    )
    private val sighashes = listOf(
        Triple(0, 3, "2514a6272f85cfa0f45eb907fcb0d121b808ed37c6ea160a5a9046ed5526d555"),
        Triple(1, 131, "325a644af47e8a5a2591cda0ab0723978537318f10e6a63d4eed783b96a71a4d"),
        Triple(3, 1, "bf013ea93474aa67815b1b6cc441d23b64fa310911d991e713cd34c7f5d46669"),
        Triple(4, 0, "4f900a0bae3f1446fd48490c2958b5a023228f01661cda3496a11da502a7f7ef"),
        Triple(6, 2, "15f25c298eb5cdc7eb1d638dd2d45c97c4c59dcaec6679cfc16ad84f30876b85"),
        Triple(7, 130, "cd292de50313804dabe4685e83f923d2969577191a3e1d2882220dca88cbeb10"),
        Triple(8, 129, "cccb739eca6c13a8a89e6e5cd317ffe55669bbda23f2fd37b0f18755e008edd2"),
    )
    private fun tx() = Transaction.read(unsignedTx)

    private val taprootTypes = listOf(0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)
    private val leaf = ByteVector32(ByteArray(32) { 7 })
    private val key = PrivateKey(ByteVector32("0101010101010101010101010101010101010101010101010101010101010101"))

    /** Every key path and script path sighash of [tx], computed on the transaction [instance] returns for each of them. */
    private fun taprootHashes(tx: Transaction, outputs: List<TxOut>, instance: () -> Transaction): List<ByteVector32> =
        tx.txIn.indices.flatMap { i ->
            taprootTypes.filter { !SigHash.isHashSingle(it) || i < tx.txOut.size }.flatMap { type ->
                listOf(instance().hashForSigningTaprootKeyPath(i, outputs, type), instance().hashForSigningTaprootScriptPath(i, outputs, type, leaf))
            }
        }

    @Test
    fun bip341Vectors() {
        val shared = tx()
        // In both orders: a type that needs none of the hashes must not matter to the next one.
        for ((index, type, expected) in sighashes + sighashes.reversed()) {
            assertEquals(expected, shared.hashForSigningTaprootKeyPath(index, spent, type).toHex())
            assertEquals(expected, tx().hashForSigningTaprootKeyPath(index, spent, type).toHex())
        }
        val midstate = shared.sighashMidstate
        assertEquals("e3b33bb4ef3a52ad1fffb555c0d82828eb22737036eaeb02a235d82b909c4c3f", ByteVector(midstate.prevouts).toHex())
        assertEquals("18959c7221ab5ce9e26c3cd67b22c24f8baa54bac281d8e6b05e400e6c3a957e", ByteVector(midstate.sequences).toHex())
        assertEquals("a2e6dab7c1f0dcd297c8d61647fd17d821541ea69c3cc37dcbad7f90d4eb4bc5", ByteVector(midstate.outputs).toHex())
        assertEquals("58a6964a4f5f8f0b642ded0a8a553be7622a719da71d1f5befcefcdee8e0fde6", ByteVector(midstate.spentOutputs(spent).amounts).toHex())
        assertEquals("23ad0f61ad2bca5ba6a7693f50fce988e17c3780bf2b1e720cfbb38fbdd52e21", ByteVector(midstate.spentOutputs(spent).scriptPubkeys).toHex())
    }

    @Test
    fun taprootHashesDoNotDependOnReuse() {
        val shared = tx()
        assertEquals(taprootHashes(shared, spent) { tx() }, taprootHashes(shared, spent) { shared })
    }

    @Test
    fun spentOutputsAreHashedOnceButNeverMistakenForOthers() {
        val shared = tx()
        val midstate = shared.sighashMidstate
        assertSame(midstate.spentOutputs(spent), midstate.spentOutputs(spent.map { TxOut(it.amount, ByteVector(it.publicKeyScript.toByteArray())) }))

        val others = listOf(
            spent.mapIndexed { i, o -> if (i == 8) o.copy(amount = o.amount + Satoshi(1)) else o },
            spent.mapIndexed { i, o -> if (i == 8) o.copy(publicKeyScript = spent[0].publicKeyScript) else o },
            spent.reversed(),
        )
        for (other in others) {
            val before = shared.hashForSigningTaprootKeyPath(0, spent, SigHash.SIGHASH_ALL)
            val hashes = taprootHashes(shared, other) { shared }
            assertEquals(taprootHashes(shared, other) { tx() }, hashes)
            assertNotEquals(before, shared.hashForSigningTaprootKeyPath(0, other, SigHash.SIGHASH_ALL))
            assertEquals(before, shared.hashForSigningTaprootKeyPath(0, spent, SigHash.SIGHASH_ALL))
        }

        // The caller's list may change after the call.
        val list = spent.toMutableList()
        shared.hashForSigningTaprootKeyPath(0, list, SigHash.SIGHASH_ALL)
        list[8] = others[0][8]
        assertEquals(tx().hashForSigningTaprootKeyPath(0, others[0], SigHash.SIGHASH_ALL), shared.hashForSigningTaprootKeyPath(0, list, SigHash.SIGHASH_ALL))
    }

    @Test
    fun aChangedTransactionHasItsOwnHashes() {
        val original = tx()
        taprootHashes(original, spent) { original }
        val changed = listOf(
            original.copy(txIn = original.txIn.reversed()),
            original.copy(txIn = original.txIn.map { it.copy(sequence = 5) }),
            original.copy(txOut = original.txOut.reversed()),
        )
        for (tx in changed) {
            assertNotSame(original.sighashMidstate, tx.sighashMidstate)
            assertEquals(taprootHashes(tx, spent) { Transaction.read(Transaction.write(tx)) }, taprootHashes(tx, spent) { tx })
            assertNotEquals(original.hashForSigningTaprootKeyPath(0, spent, 0), tx.hashForSigningTaprootKeyPath(0, spent, 0))
        }
    }

    /** BIP-143's preimage, written out from the specification. */
    private fun bip143(tx: Transaction, index: Int, scriptCode: ByteArray, type: Int, amount: Satoshi): ByteVector {
        fun concat(parts: List<ByteArray>) = parts.fold(ByteArray(0), ByteArray::plus)
        val zero = ByteArray(32)
        val anyoneCanPay = type and 0x80 != 0
        val base = type and 0x1f
        val hashPrevouts = if (anyoneCanPay) zero else Crypto.hash256(concat(tx.txIn.map { OutPoint.write(it.outPoint) }))
        val hashSequence = if (anyoneCanPay || base == 2 || base == 3) zero else Crypto.hash256(concat(tx.txIn.map { Pack.writeInt32LE(it.sequence.toInt()) }))
        val hashOutputs = when {
            base != 2 && base != 3 -> Crypto.hash256(concat(tx.txOut.map { TxOut.write(it) }))
            base == 3 && index < tx.txOut.size -> Crypto.hash256(TxOut.write(tx.txOut[index]))
            else -> zero
        }
        val preimage = listOf(
            Pack.writeInt32LE(tx.version.toInt()), hashPrevouts, hashSequence, OutPoint.write(tx.txIn[index].outPoint),
            byteArrayOf(scriptCode.size.toByte()) + scriptCode, Pack.writeInt64LE(amount.sat), Pack.writeInt32LE(tx.txIn[index].sequence.toInt()),
            hashOutputs, Pack.writeInt32LE(tx.lockTime.toInt()), Pack.writeInt32LE(type),
        )
        return ByteVector(Crypto.hash256(concat(preimage)))
    }

    @Test
    fun segwitV0HashesMatchBip143() {
        val shared = tx()
        val scriptCode = Script.write(Script.pay2pkh(key.publicKey()))
        for (i in shared.txIn.indices) for (type in listOf(0x01, 0x02, 0x03, 0x81, 0x82, 0x83)) {
            val hash = shared.hashForSigning(i, scriptCode, type, spent[i].amount, SigVersion.SIGVERSION_WITNESS_V0)
            assertEquals("input $i, type $type", bip143(shared, i, scriptCode, type, spent[i].amount), ByteVector(hash))
        }
    }

    // ------------------------------------------------------------------ PSBT

    private val taproot = Script.pay2tr(key.xOnlyPublicKey().outputKey(Crypto.TaprootTweak.NoScriptTweak).first)
    private val p2wpkh = Script.pay2wpkh(key.publicKey())

    /** A PSBT with [n] inputs that spend [scripts] in turn, each with another amount. */
    private fun psbt(n: Int, vararg scripts: List<ScriptElt>): Psbt {
        val prevs = (0 until n).map { i ->
            val txIn = TxIn(OutPoint(TxHash(ByteVector32(ByteArray(32) { 1 })), i.toLong()), ByteVector.empty, 0)
            Transaction(2, listOf(txIn), listOf(TxOut(Satoshi(10_000L + i), scripts[i % scripts.size])), 0)
        }
        val tx = Transaction(2, prevs.map { TxIn(OutPoint(it, 0), ByteVector.empty, 0xfffffffdL) }, listOf(TxOut(Satoshi(1000), p2wpkh)), 0)
        val inputs = prevs.map {
            Input.WitnessInput.PartiallySignedWitnessInput(it.txOut[0], it, null, emptyMap(), emptyMap(), null, null,
                emptySet(), emptySet(), emptySet(), emptySet(), null, emptyMap(), null, emptyList())
        }
        return Psbt(Global(0, tx, emptyList(), emptyList()), inputs, listOf(Output.UnspecifiedOutput(emptyMap(), null, emptyMap(), emptyList())))
    }

    private fun <T> Either<*, T>.value(): T = (this as Either.Right).value

    /** Whether [signature] signs taproot input [index] of [psbt], by a hash from a transaction that has no hashes yet. */
    private fun isSignedBy(signature: ByteVector, psbt: Psbt, index: Int): Boolean {
        val tx = psbt.global.tx.copy()
        val hash = tx.hashForSigningTaprootKeyPath(index, psbt.inputs.map { it.witnessUtxo!! }, SigHash.SIGHASH_DEFAULT)
        return Crypto.verifySignatureSchnorr(hash, signature, Script.pay2trOutputKey(taproot)!!)
    }

    @Test
    fun signingAllInputsKeepsTheHashes() {
        val unsigned = psbt(6, taproot, p2wpkh)
        val spentOutputs = unsigned.inputs.map { it.witnessUtxo!! }
        val hashes = unsigned.global.tx.sighashMidstate.spentOutputs(spentOutputs)
        val signatures = ArrayList<ByteVector>()
        val signed = unsigned.inputs.indices.fold(unsigned) { psbt, i ->
            // A copy between two signatures, as an app makes when it adds a derivation path.
            val result = psbt.copy(inputs = psbt.inputs.toList()).sign(key, i).value()
            if (i % 2 == 0) assertTrue(isSignedBy(result.sig, unsigned, i))
            signatures += result.sig
            result.psbt
        }
        assertSame(hashes, signed.global.tx.sighashMidstate.spentOutputs(spentOutputs))
        signed.inputs.indices.fold(signed) { psbt, i ->
            psbt.finalizeWitnessInput(i, ScriptWitness(if (i % 2 == 0) listOf(signatures[i]) else listOf(signatures[i], key.publicKey().value))).value()
        }.extract().value()
    }

    @Test
    fun aChangedUtxoIsSignedAsItIs() {
        val psbt = psbt(3, taproot).sign(key, 0).value().psbt
        val input = psbt.inputs[2] as Input.WitnessInput.PartiallySignedWitnessInput
        val changed = psbt.copy(inputs = psbt.inputs.updated(2, input.copy(txOut = input.txOut.copy(amount = Satoshi(5)), nonWitnessUtxo = null)))
        val signature = changed.sign(key, 1).value().sig
        assertTrue(isSignedBy(signature, changed, 1))
        assertFalse(isSignedBy(signature, psbt, 1))
    }

    @Test(timeout = 20_000)
    fun manySegwitV0InputsAreHashedInReasonableTime() {
        // When every input hashed all of them again, signing 2,000 inputs took over 13 s. This takes a fraction of a second.
        val tx = psbt(3000, p2wpkh).global.tx
        for (i in tx.txIn.indices) tx.hashForSigning(i, Script.pay2pkh(key.publicKey()), SigHash.SIGHASH_ALL, Satoshi(10_000L + i), SigVersion.SIGVERSION_WITNESS_V0)
    }
}
