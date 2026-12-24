package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.crypto.Pack
import com.gorunjinian.vaultovich.io.ByteArrayInput
import com.gorunjinian.vaultovich.io.readNBytes
import com.gorunjinian.vaultovich.silentpayments.Bip374Fields
import com.gorunjinian.vaultovich.utils.Either
import com.gorunjinian.vaultovich.utils.getOrElse

/**
 * Parses PSBT bytes (BIP-174 v0 and BIP-370 v2) into a [Psbt]. Extracted from Psbt's companion;
 * [Psbt.read] delegates here. For v2 the transaction is synthesized from the per-input/output
 * fields (see readV2).
 */
internal object PsbtReader {
    fun read(input: com.gorunjinian.vaultovich.io.Input): Either<ParseFailure, Psbt> {
        /********** Magic header **********/
        if (input.read() != 0x70 || input.read() != 0x73 || input.read() != 0x62 || input.read() != 0x74) {
            return Either.Left(ParseFailure.InvalidMagicBytes)
        }
        if (input.read() != 0xff) {
            return Either.Left(ParseFailure.InvalidSeparator)
        }

        /********** Global types **********/
        val global = run {
            val globalMap = readDataMap(input).getOrElse {
                return when (it) {
                    is ReadEntryFailure.DuplicateKeys -> Either.Left(ParseFailure.DuplicateKeys)
                    else -> Either.Left(ParseFailure.InvalidContent)
                }
            }
            // PSBT v2 (BIP-370) has no global unsigned tx; it carries the transaction across
            // per-input/output fields. Detect the version up front and hand off to the v2
            // reader, leaving the v0 path below completely unchanged.
            val psbtVersion = globalMap.findSingle(0xfb)?.let { entry ->
                when {
                    entry.key.size() != 1 -> return Either.Left(ParseFailure.InvalidPsbtVersion("version key must contain exactly 1 byte"))
                    entry.value.size() != 4 -> return Either.Left(ParseFailure.InvalidPsbtVersion("version must contain exactly 4 bytes"))
                    else -> Pack.int32LE(entry.value.bytes).toUInt().toLong()
                }
            } ?: 0L
            when {
                psbtVersion == 1L -> return Either.Left(ParseFailure.UnsupportedPsbtVersion(1L))
                psbtVersion >= 2L -> return readV2(input, globalMap, psbtVersion)
            }
            val keyTypes = setOf(0x00.toByte(), 0x01.toByte(), 0xfb.toByte())
            val (known, unknown) = globalMap.partition { keyTypes.contains(it.key[0]) }
            if (unknown.any(Bip374Fields::isGlobalSilentPaymentEntry)) return Either.Left(ParseFailure.InvalidPsbtVersion("silent payment fields require PSBT v2"))
            PsbtV2OnlyFields.firstIn(unknown, PsbtV2OnlyFields.global)?.let { return Either.Left(ParseFailure.InvalidPsbtVersion("$it requires PSBT v2")) }
            if (unknown.haveKeyData(keylessGlobalTypes)) return Either.Left(ParseFailure.InvalidContent)
            if (PsbtFieldFormats.firstViolation(unknown, PsbtFieldFormats.global) != null) return Either.Left(ParseFailure.InvalidContent)
            val tx = known.findSingle(0x00)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidGlobalTx("global tx key must contain exactly 1 byte"))
                    else -> {
                        val tx = try {
                            Transaction.readFully(it.value.bytes, Protocol.PROTOCOL_VERSION or Transaction.SERIALIZE_TRANSACTION_NO_WITNESS)
                        } catch (e: Exception) {
                            return Either.Left(ParseFailure.InvalidGlobalTx(e.message ?: "failed to parse transaction"))
                        }
                        when {
                            tx.txIn.any { input -> input.hasWitness || !input.signatureScript.isEmpty() } -> return Either.Left(ParseFailure.InvalidGlobalTx("global tx inputs must have empty scriptSigs and witness"))
                            tx.txOut.any { txOut -> !txOut.hasValidAmount() } -> return Either.Left(ParseFailure.InvalidGlobalTx("global tx output amount out of range"))
                            else -> tx
                        }
                    }
                }
            } ?: return Either.Left(ParseFailure.GlobalTxMissing)
            val xpubs = known.filter { it.key[0] == 0x01.toByte() }.map {
                when {
                    it.key.size() != 79 -> return Either.Left(ParseFailure.InvalidExtendedPublicKey("<xpub> must contain 78 bytes"))
                    else -> {
                        val xpub = ByteArrayInput(it.key.drop(1).toByteArray())
                        val prefix = Pack.int32BE(xpub).toUInt().toLong()
                        val depth = xpub.read()
                        val parent = Pack.int32BE(xpub).toUInt().toLong()
                        val childNumber = Pack.int32BE(xpub).toUInt().toLong()
                        val chainCode = ByteVector32(xpub.readNBytes(32)!!)
                        val publicKey = ByteVector(xpub.readNBytes(33)!!)
                        when {
                            it.value.size() != 4 * (depth + 1) -> return Either.Left(ParseFailure.InvalidExtendedPublicKey("<xpub> must contain the master key fingerprint and derivation path"))
                            else -> {
                                val masterKeyFingerprint = Pack.int32BE(it.value.take(4).toByteArray()).toUInt().toLong()
                                val derivationPath = KeyPath((0 until depth).map { i -> Pack.int32LE(it.value.slice(4 * (i + 1), 4 * (i + 2)).toByteArray()).toUInt().toLong() })
                                when {
                                    derivationPath.lastChildNumber != childNumber -> return Either.Left(ParseFailure.InvalidExtendedPublicKey("<xpub> last child number mismatch"))
                                    else -> ExtendedPublicKeyWithMaster(prefix, masterKeyFingerprint, DeterministicWallet.ExtendedPublicKey(publicKey, chainCode, depth, derivationPath, parent))
                                }
                            }
                        }
                    }
                }
            }
            Global(psbtVersion, tx, xpubs, unknown, explicitVersion = known.any { it.key[0] == 0xfb.toByte() })
        }

        /********** Inputs **********/
        val inputs = global.tx.txIn.map { txIn ->
            val keyTypes = setOf<Byte>(0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x13, 0x16, 0x17, 0x0a, 0x0b, 0x0c, 0x0d)
            val entries = readDataMap(input).getOrElse {
                return when (it) {
                    is ReadEntryFailure.DuplicateKeys -> Either.Left(ParseFailure.DuplicateKeys)
                    else -> Either.Left(ParseFailure.InvalidContent)
                }
            }
            val (known, unknown) = entries.partition { keyTypes.contains(it.key[0]) && !UncompressedKeyFields.isInputEntry(it) }
            if (unknown.any(Bip374Fields::isInputSilentPaymentEntry)) return Either.Left(ParseFailure.InvalidPsbtVersion("silent payment fields require PSBT v2"))
            PsbtV2OnlyFields.firstIn(unknown, PsbtV2OnlyFields.input)?.let { return Either.Left(ParseFailure.InvalidPsbtVersion("$it requires PSBT v2")) }
            if (unknown.haveKeyData(keylessInputTypes)) return Either.Left(ParseFailure.InvalidTxInput(KEY_DATA_NOT_ALLOWED))
            PsbtFieldFormats.firstViolation(unknown, PsbtFieldFormats.input)?.let { return Either.Left(ParseFailure.InvalidTxInput(it)) }
            if (unknown.any { UncompressedKeyFields.isInputDerivation(it) && !PsbtFieldFormats.isDerivationPath(it.value) }) return Either.Left(ParseFailure.InvalidTxInput(INVALID_DERIVATION))
            val nonWitnessUtxo = known.findSingle(0x00)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("non-witness utxo key must contain exactly 1 byte"))
                    else -> {
                        val inputTx = try {
                            Transaction.readFully(it.value.bytes)
                        } catch (e: Exception) {
                            return Either.Left(ParseFailure.InvalidTxInput(e.message ?: "failed to parse transaction"))
                        }
                        when {
                            inputTx.txid != txIn.outPoint.txid || txIn.outPoint.index >= inputTx.txOut.size -> return Either.Left(ParseFailure.InvalidTxInput("non-witness utxo does not match psbt outpoint"))
                            inputTx.txOut.any { txOut -> !txOut.hasValidAmount() } -> return Either.Left(ParseFailure.InvalidTxInput("non-witness utxo amount out of range"))
                            else -> inputTx
                        }
                    }
                }
            }
            val witnessUtxo = known.findSingle(0x01)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("witness utxo key must contain exactly 1 byte"))
                    else -> {
                        val txOut = try {
                            TxOut.readFully(it.value.bytes)
                        } catch (e: Exception) {
                            return Either.Left(ParseFailure.InvalidTxInput(e.message ?: "failed to parse transaction output"))
                        }
                        if (!txOut.hasValidAmount()) return Either.Left(ParseFailure.InvalidTxInput("witness utxo amount out of range"))
                        nonWitnessUtxo?.let { tx -> if (tx.txOut[txIn.outPoint.index.toInt()] != txOut) return Either.Left(ParseFailure.InvalidTxInput("witness utxo does not match non-witness utxo output")) }
                        txOut
                    }
                }
            }
            val partialSigs = known.filter { it.key[0] == 0x02.toByte() }.map {
                when {
                    it.key.size() != 34 -> return Either.Left(ParseFailure.InvalidTxInput("public key must be compressed (33 bytes) or uncompressed (65 bytes)"))
                    else -> PublicKey(it.key.drop(1)) to it.value
                }
            }.toMap()
            val sighashType = known.findSingle(0x03)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("sighash type key must contain exactly 1 byte"))
                    it.value.size() != 4 -> return Either.Left(ParseFailure.InvalidTxInput("sighash type must contain exactly 4 bytes"))
                    else -> Pack.int32LE(it.value.bytes)
                }
            }
            val redeemScript = known.findSingle(0x04)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("redeem script key must contain exactly 1 byte"))
                    else -> runCatching { Script.parse(it.value) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse redeem script")) }
                }
            }
            val witnessScript = known.findSingle(0x05)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("witness script key must contain exactly 1 byte"))
                    else -> runCatching { Script.parse(it.value) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse witness script")) }
                }
            }
            val derivationPaths = known.filter { it.key[0] == 0x06.toByte() }.map {
                when {
                    it.key.size() != 34 -> return Either.Left(ParseFailure.InvalidTxInput("bip32 derivation public key must be compressed (33 bytes) or uncompressed (65 bytes)"))
                    !PsbtFieldFormats.isDerivationPath(it.value) -> return Either.Left(ParseFailure.InvalidTxInput(INVALID_DERIVATION))
                    else -> {
                        val publicKey = PublicKey(it.key.drop(1))
                        val masterKeyFingerprint = Pack.int32BE(it.value.take(4).toByteArray()).toUInt().toLong()
                        val childCount = (it.value.size() / 4) - 1
                        val derivationPath = KeyPath((0 until childCount).map { i -> Pack.int32LE(it.value.slice(4 * (i + 1), 4 * (i + 2)).toByteArray()).toUInt().toLong() })
                        publicKey to KeyPathWithMaster(masterKeyFingerprint, derivationPath)
                    }
                }
            }.toMap()
            val scriptSig = known.findSingle(0x07)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("script sig key must contain exactly 1 byte"))
                    else -> runCatching { Script.parse(it.value) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse script sig")) }
                }
            }
            val scriptWitness = known.findSingle(0x08)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("script witness key must contain exactly 1 byte"))
                    else -> try {
                        ScriptWitness.readFully(it.value.bytes)
                    } catch (e: Exception) {
                        return Either.Left(ParseFailure.InvalidTxInput(e.message ?: "failed to parse script witness"))
                    }
                }
            }
            val taprootKeySignature = known.findSingle(0x13)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("taproot keypath signature key must contain exactly 1 byte"))
                    it.value.size() != 64 && it.value.size() != 65 -> return Either.Left(ParseFailure.InvalidTxInput("taproot keypath signature must contain 64 or 65 bytes"))
                    else -> it.value
                }
            }
            val taprootDerivationPaths = known.filter { it.key[0] == 0x16.toByte() }.map {
                when {
                    it.key.size() != 33 -> return Either.Left(ParseFailure.InvalidTxInput("taproot derivation path key must contain exactly 32 bytes"))
                    else -> {
                        val xonlyPublicKey = XonlyPublicKey(it.key.drop(1).toByteArray().byteVector32())
                        val path = runCatching { TaprootBip32DerivationPath.read(it.value.toByteArray()) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse taproot bip32 derivation path")) }
                        xonlyPublicKey to path
                    }
                }
            }.toMap()
            val taprootInternalKey = known.findSingle(0x17)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("taproot internal key entry must have an empty key"))
                    it.value.size() != 32 -> return Either.Left(ParseFailure.InvalidTxInput("taproot internal key entry must have a 32 bytes value"))
                    else -> XonlyPublicKey(it.value.toByteArray().byteVector32())
                }
            }
            val ripemd160Preimages = known.filter { it.key[0] == 0x0a.toByte() }.map {
                when {
                    it.key.size() != 21 -> return Either.Left(ParseFailure.InvalidTxInput("ripemd160 hash must contain exactly 20 bytes"))
                    !it.key.drop(1).contentEquals(Crypto.ripemd160(it.value)) -> return Either.Left(ParseFailure.InvalidTxInput("invalid ripemd160 preimage"))
                    else -> it.value
                }
            }.toSet()
            val sha256Preimages = known.filter { it.key[0] == 0x0b.toByte() }.map {
                when {
                    it.key.size() != 33 -> return Either.Left(ParseFailure.InvalidTxInput("sha256 hash must contain exactly 32 bytes"))
                    !it.key.drop(1).contentEquals(Crypto.sha256(it.value)) -> return Either.Left(ParseFailure.InvalidTxInput("invalid sha256 preimage"))
                    else -> it.value
                }
            }.toSet()
            val hash160Preimages = known.filter { it.key[0] == 0x0c.toByte() }.map {
                when {
                    it.key.size() != 21 -> return Either.Left(ParseFailure.InvalidTxInput("hash160 hash must contain exactly 20 bytes"))
                    !it.key.drop(1).contentEquals(Crypto.hash160(it.value)) -> return Either.Left(ParseFailure.InvalidTxInput("invalid hash160 preimage"))
                    else -> it.value
                }
            }.toSet()
            val hash256Preimages = known.filter { it.key[0] == 0x0d.toByte() }.map {
                when {
                    it.key.size() != 33 -> return Either.Left(ParseFailure.InvalidTxInput("hash256 hash must contain exactly 32 bytes"))
                    !it.key.drop(1).contentEquals(Crypto.hash256(it.value)) -> return Either.Left(ParseFailure.InvalidTxInput("invalid hash256 preimage"))
                    else -> it.value
                }
            }.toSet()
            createInput(
                txIn,
                nonWitnessUtxo,
                witnessUtxo,
                sighashType,
                partialSigs,
                derivationPaths,
                redeemScript,
                witnessScript,
                scriptSig,
                scriptWitness,
                ripemd160Preimages,
                sha256Preimages,
                hash160Preimages,
                hash256Preimages,
                taprootKeySignature,
                taprootDerivationPaths,
                taprootInternalKey,
                unknown
            )
        }

        /********** Outputs **********/
        val outputs = global.tx.txOut.map { _ ->
            val keyTypes = setOf<Byte>(0x00, 0x01, 0x02, 0x05, 0x07)
            val entries = readDataMap(input).getOrElse {
                return when (it) {
                    is ReadEntryFailure.DuplicateKeys -> Either.Left(ParseFailure.DuplicateKeys)
                    else -> Either.Left(ParseFailure.InvalidContent)
                }
            }
            val (known, unknown) = entries.partition { keyTypes.contains(it.key[0]) && !UncompressedKeyFields.isOutputDerivation(it) }
            if (unknown.any(Bip374Fields::isOutputSilentPaymentEntry)) return Either.Left(ParseFailure.InvalidPsbtVersion("silent payment fields require PSBT v2"))
            PsbtV2OnlyFields.firstIn(unknown, PsbtV2OnlyFields.output)?.let { return Either.Left(ParseFailure.InvalidPsbtVersion("$it requires PSBT v2")) }
            if (unknown.haveKeyData(keylessOutputTypes)) return Either.Left(ParseFailure.InvalidTxOutput(KEY_DATA_NOT_ALLOWED))
            PsbtFieldFormats.firstViolation(unknown, PsbtFieldFormats.output)?.let { return Either.Left(ParseFailure.InvalidTxOutput(it)) }
            if (unknown.any { UncompressedKeyFields.isOutputDerivation(it) && !PsbtFieldFormats.isDerivationPath(it.value) }) return Either.Left(ParseFailure.InvalidTxOutput(INVALID_DERIVATION))
            val redeemScript = known.findSingle(0x00)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxOutput("redeem script key must contain exactly 1 byte"))
                    else -> runCatching { Script.parse(it.value) }.getOrElse { return Either.Left(ParseFailure.InvalidTxOutput("failed to parse redeem script")) }
                }
            }
            val witnessScript = known.findSingle(0x01)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxOutput("witness script key must contain exactly 1 byte"))
                    else -> runCatching { Script.parse(it.value) }.getOrElse { return Either.Left(ParseFailure.InvalidTxOutput("failed to parse witness script")) }
                }
            }
            val derivationPaths = known.filter { it.key[0] == 0x02.toByte() }.map {
                when {
                    it.key.size() != 34 -> return Either.Left(ParseFailure.InvalidTxOutput("bip32 derivation public key must be compressed (33 bytes) or uncompressed (65 bytes)"))
                    !PsbtFieldFormats.isDerivationPath(it.value) -> return Either.Left(ParseFailure.InvalidTxOutput(INVALID_DERIVATION))
                    else -> {
                        val publicKey = PublicKey(it.key.drop(1))
                        val masterKeyFingerprint = Pack.int32BE(it.value.take(4).toByteArray()).toUInt().toLong()
                        val childCount = (it.value.size() / 4) - 1
                        val derivationPath = KeyPath((0 until childCount).map { i -> Pack.int32LE(it.value.slice(4 * (i + 1), 4 * (i + 2)).toByteArray()).toUInt().toLong() })
                        publicKey to KeyPathWithMaster(masterKeyFingerprint, derivationPath)
                    }
                }
            }.toMap()
            val taprootInternalKey = known.findSingle(0x05)?.let {
                when {
                    it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxOutput("taproot internal key entry must have an empty key"))
                    it.value.size() != 32 -> return Either.Left(ParseFailure.InvalidTxOutput("taproot internal key entry must have a 32 bytes value"))
                    else -> XonlyPublicKey(it.value.toByteArray().byteVector32())
                }
            }
            val taprootDerivationPaths = known.filter { it.key[0] == 0x07.toByte() }.map {
                when {
                    it.key.size() != 33 -> return Either.Left(ParseFailure.InvalidTxOutput("taproot derivation path key must contain exactly 32 bytes"))
                    else -> {
                        val xonlyPublicKey = XonlyPublicKey(it.key.drop(1).toByteArray().byteVector32())
                        val path = runCatching { TaprootBip32DerivationPath.read(it.value.toByteArray()) }.getOrElse { return Either.Left(ParseFailure.InvalidTxOutput("failed to parse taproot bip32 derivation path")) }
                        xonlyPublicKey to path
                    }
                }
            }.toMap()
            createOutput(redeemScript, witnessScript, derivationPaths, taprootInternalKey, taprootDerivationPaths, unknown)
        }

        return if (input.availableBytes != 0) {
            Either.Left(ParseFailure.InvalidContent)
        } else {
            Either.Right(Psbt(global, inputs, outputs))
        }
    }

    /**
     * Reads a PSBT v2 (BIP-370). Unlike v0 there is no global unsigned transaction; the tx is
     * carried across the global tx-version / fallback-locktime / counts and the per-input
     * (`0x0e/0x0f/0x10`) and per-output (`0x03/0x04`) fields. We synthesize a v0-shaped
     * [Transaction] from those fields so the signer, analyzer and finalizer operate unchanged on
     * [Global.tx]. A silent-payment output legitimately omits `PSBT_OUT_SCRIPT`; its synthesized
     * script is empty until the consuming silent-payment sender fills it. Writing back is
     * handled by [write] when [Global.version] >= 2.
     */
    private fun readV2(
        input: com.gorunjinian.vaultovich.io.Input,
        globalMap: List<DataEntry>,
        psbtVersion: Long
    ): Either<ParseFailure, Psbt> {
        if (psbtVersion > 2L) return Either.Left(ParseFailure.UnsupportedPsbtVersion(psbtVersion))
        if (globalMap.any { it.key[0] == 0x00.toByte() }) {
            return Either.Left(ParseFailure.InvalidGlobalTx("PSBT_GLOBAL_UNSIGNED_TX is not allowed in PSBTv2"))
        }

val globalKeyTypes = setOf(0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0xfb.toByte())
        val (knownGlobal, unknownGlobal) = globalMap.partition { globalKeyTypes.contains(it.key[0]) }
        if (unknownGlobal.haveKeyData(keylessGlobalTypes)) return Either.Left(ParseFailure.InvalidContent)
        if (PsbtFieldFormats.firstViolation(unknownGlobal, PsbtFieldFormats.global) != null) return Either.Left(ParseFailure.InvalidContent)

        val txVersion = knownGlobal.findSingle(0x02)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidGlobalTx("tx version key must contain exactly 1 byte"))
                it.value.size() != 4 -> return Either.Left(ParseFailure.InvalidGlobalTx("tx version must contain exactly 4 bytes"))
                else -> Pack.int32LE(it.value.bytes).toUInt().toLong()
            }
        } ?: return Either.Left(ParseFailure.InvalidGlobalTx("PSBT_GLOBAL_TX_VERSION is required in PSBTv2"))

        val fallbackLocktime = knownGlobal.findSingle(0x03)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidGlobalTx("fallback locktime key must contain exactly 1 byte"))
                it.value.size() != 4 -> return Either.Left(ParseFailure.InvalidGlobalTx("fallback locktime must contain exactly 4 bytes"))
                else -> Pack.int32LE(it.value.bytes).toUInt().toLong()
            }
        }

        // Every input and output map takes at least its 0x00 separator byte, so a count above the remaining bytes is
        // bogus. Checking before narrowing to Int stops a count of 2^32 or more from wrapping to a small one, and a
        // count near 2^31 from pre-sizing a list whose OutOfMemoryError would escape the Either API.
        fun readCount(entry: DataEntry): Int? {
            if (entry.key.size() != 1) return null
            val value = ByteArrayInput(entry.value.toByteArray())
            val count = runCatching { BtcSerializer.varint(value) }.getOrNull() ?: return null
            return if (value.availableBytes == 0 && count <= input.availableBytes.toULong()) count.toInt() else null
        }

        val inputCount = knownGlobal.findSingle(0x04)?.let {
            readCount(it) ?: return Either.Left(ParseFailure.InvalidGlobalTx("invalid input count"))
        } ?: return Either.Left(ParseFailure.InvalidGlobalTx("PSBT_GLOBAL_INPUT_COUNT is required in PSBTv2"))

        val outputCount = knownGlobal.findSingle(0x05)?.let {
            readCount(it) ?: return Either.Left(ParseFailure.InvalidGlobalTx("invalid output count"))
        } ?: return Either.Left(ParseFailure.InvalidGlobalTx("PSBT_GLOBAL_OUTPUT_COUNT is required in PSBTv2"))

        val txModifiable = knownGlobal.findSingle(0x06)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidGlobalTx("tx modifiable key must contain exactly 1 byte"))
                it.value.size() != 1 -> return Either.Left(ParseFailure.InvalidGlobalTx("tx modifiable must be a single byte"))
                else -> it.value[0]
            }
        }

        val xpubs = knownGlobal.filter { it.key[0] == 0x01.toByte() }.map {
            when {
                it.key.size() != 79 -> return Either.Left(ParseFailure.InvalidExtendedPublicKey("<xpub> must contain 78 bytes"))
                else -> {
                    val xpub = ByteArrayInput(it.key.drop(1).toByteArray())
                    val prefix = Pack.int32BE(xpub).toUInt().toLong()
                    val depth = xpub.read()
                    val parent = Pack.int32BE(xpub).toUInt().toLong()
                    val childNumber = Pack.int32BE(xpub).toUInt().toLong()
                    val chainCode = ByteVector32(xpub.readNBytes(32)!!)
                    val publicKey = ByteVector(xpub.readNBytes(33)!!)
                    when {
                        it.value.size() != 4 * (depth + 1) -> return Either.Left(ParseFailure.InvalidExtendedPublicKey("<xpub> must contain the master key fingerprint and derivation path"))
                        else -> {
                            val masterKeyFingerprint = Pack.int32BE(it.value.take(4).toByteArray()).toUInt().toLong()
                            val derivationPath = KeyPath((0 until depth).map { i -> Pack.int32LE(it.value.slice(4 * (i + 1), 4 * (i + 2)).toByteArray()).toUInt().toLong() })
                            when {
                                derivationPath.lastChildNumber != childNumber -> return Either.Left(ParseFailure.InvalidExtendedPublicKey("<xpub> last child number mismatch"))
                                else -> ExtendedPublicKeyWithMaster(prefix, masterKeyFingerprint, DeterministicWallet.ExtendedPublicKey(publicKey, chainCode, depth, derivationPath, parent))
                            }
                        }
                    }
                }
            }
        }

        /********** Inputs (v2) **********/
        val parsedInputs = ArrayList<ParsedV2Input>(inputCount)
        repeat(inputCount) { _ ->
            val entries = readDataMap(input).getOrElse {
                return when (it) {
                    is ReadEntryFailure.DuplicateKeys -> Either.Left(ParseFailure.DuplicateKeys)
                    else -> Either.Left(ParseFailure.InvalidContent)
                }
            }
            parsedInputs.add(parseV2Input(entries).getOrElse { return Either.Left(it) })
        }

        /********** Outputs (v2) **********/
        val parsedOutputs = ArrayList<ParsedV2Output>(outputCount)
        repeat(outputCount) { _ ->
            val entries = readDataMap(input).getOrElse {
                return when (it) {
                    is ReadEntryFailure.DuplicateKeys -> Either.Left(ParseFailure.DuplicateKeys)
                    else -> Either.Left(ParseFailure.InvalidContent)
                }
            }
            parsedOutputs.add(parseV2Output(entries).getOrElse { return Either.Left(it) })
        }

        if (input.availableBytes != 0) return Either.Left(ParseFailure.InvalidContent)

        // Synthesize the transaction inputs from the per-input outpoint/sequence fields.
        val txIns = ArrayList<TxIn>(parsedInputs.size)
        for (f in parsedInputs) {
            val prevTxid = f.prevTxid ?: return Either.Left(ParseFailure.InvalidTxInput("PSBT_IN_PREVIOUS_TXID is required in PSBTv2"))
            val prevIndex = f.prevIndex ?: return Either.Left(ParseFailure.InvalidTxInput("PSBT_IN_OUTPUT_INDEX is required in PSBTv2"))
            // PSBT_IN_PREVIOUS_TXID is the txid in internal (little-endian) byte order — exactly
            // what TxHash stores — so it maps to TxHash directly, no reversal.
            val outPoint = OutPoint(TxHash(prevTxid), prevIndex)
            f.nonWitnessUtxo?.let { tx ->
                if (tx.txid != outPoint.txid || prevIndex >= tx.txOut.size) {
                    return Either.Left(ParseFailure.InvalidTxInput("non-witness utxo does not match psbt outpoint"))
                }
            }
            if (f.nonWitnessUtxo != null && f.witnessUtxo != null &&
                f.nonWitnessUtxo.txOut[prevIndex.toInt()] != f.witnessUtxo) {
                return Either.Left(ParseFailure.InvalidTxInput("witness utxo does not match non-witness utxo output"))
            }
            txIns.add(TxIn(outPoint, ByteVector.empty, f.sequence ?: TxIn.SEQUENCE_FINAL))
        }

        // Synthesize the transaction outputs from the per-output amount/script fields.
        val txOuts = ArrayList<TxOut>(parsedOutputs.size)
        for (f in parsedOutputs) {
            val amount = f.amount ?: return Either.Left(ParseFailure.InvalidTxOutput("PSBT_OUT_AMOUNT is required in PSBTv2"))
            if (amount !in 0..Satoshi.MAX_MONEY.sat) return Either.Left(ParseFailure.InvalidTxOutput("PSBT_OUT_AMOUNT out of range"))
            val hasSpInfo = f.unknown.any { it.key.size() == 1 && it.key[0] == 0x09.toByte() }
            if (f.script == null && !hasSpInfo) {
                return Either.Left(ParseFailure.InvalidTxOutput("either PSBT_OUT_SCRIPT or PSBT_OUT_SP_V0_INFO is required in PSBTv2"))
            }
            txOuts.add(TxOut(Satoshi(amount), f.script ?: ByteVector.empty))
        }

        val locktime = computeV2Locktime(parsedInputs, fallbackLocktime).getOrElse { return Either.Left(it) }
        val tx = Transaction(txVersion, txIns, txOuts, locktime)
        val inputsOmittingSequence = txIns.indices.filter { parsedInputs[it].sequence == null }.map { txIns[it].outPoint }.toSet()
        val global = Global(psbtVersion, tx, xpubs, unknownGlobal, fallbackLocktime, txModifiable, inputsOmittingSequence = inputsOmittingSequence)

        val inputs = txIns.indices.map { idx ->
            val f = parsedInputs[idx]
            createInput(
                txIns[idx], f.nonWitnessUtxo, f.witnessUtxo, f.sighashType, f.partialSigs, f.derivationPaths,
                f.redeemScript, f.witnessScript, f.scriptSig, f.scriptWitness,
                f.ripemd160, f.sha256, f.hash160, f.hash256,
                f.taprootKeySignature, f.taprootDerivationPaths, f.taprootInternalKey, f.unknown
            )
        }
        val outputs = parsedOutputs.map { f ->
            createOutput(f.redeemScript, f.witnessScript, f.derivationPaths, f.taprootInternalKey, f.taprootDerivationPaths, f.unknown)
        }

        return Either.Right(Psbt(global, inputs, outputs))
    }

    /** Parsed fields of a PSBT v2 input map (v0 fields + the v2 outpoint/sequence fields). */
    private class ParsedV2Input(
        val nonWitnessUtxo: Transaction?,
        val witnessUtxo: TxOut?,
        val sighashType: Int?,
        val partialSigs: Map<PublicKey, ByteVector>,
        val derivationPaths: Map<PublicKey, KeyPathWithMaster>,
        val redeemScript: List<ScriptElt>?,
        val witnessScript: List<ScriptElt>?,
        val scriptSig: List<ScriptElt>?,
        val scriptWitness: ScriptWitness?,
        val ripemd160: Set<ByteVector>,
        val sha256: Set<ByteVector>,
        val hash160: Set<ByteVector>,
        val hash256: Set<ByteVector>,
        val taprootKeySignature: ByteVector?,
        val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath>,
        val taprootInternalKey: XonlyPublicKey?,
        val unknown: List<DataEntry>,
        val prevTxid: ByteVector32?,
        val prevIndex: Long?,
        val sequence: Long?
    )

    /** Parsed fields of a PSBT v2 output map (v0 fields + the v2 amount/script fields). */
    private class ParsedV2Output(
        val redeemScript: List<ScriptElt>?,
        val witnessScript: List<ScriptElt>?,
        val derivationPaths: Map<PublicKey, KeyPathWithMaster>,
        val taprootInternalKey: XonlyPublicKey?,
        val taprootDerivationPaths: Map<XonlyPublicKey, TaprootBip32DerivationPath>,
        val unknown: List<DataEntry>,
        val amount: Long?,
        val script: ByteVector?
    )

    private fun parseV2Input(entries: List<DataEntry>): Either<ParseFailure, ParsedV2Input> {
        val keyTypes = setOf<Byte>(0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x13, 0x16, 0x17, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10)
        val (known, unknown) = entries.partition { keyTypes.contains(it.key[0]) && !UncompressedKeyFields.isInputEntry(it) }
        if (unknown.haveKeyData(keylessInputTypes)) return Either.Left(ParseFailure.InvalidTxInput(KEY_DATA_NOT_ALLOWED))
        PsbtFieldFormats.firstViolation(unknown, PsbtFieldFormats.input)?.let { return Either.Left(ParseFailure.InvalidTxInput(it)) }
        if (unknown.any { UncompressedKeyFields.isInputDerivation(it) && !PsbtFieldFormats.isDerivationPath(it.value) }) return Either.Left(ParseFailure.InvalidTxInput(INVALID_DERIVATION))
        val nonWitnessUtxo = known.findSingle(0x00)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("non-witness utxo key must contain exactly 1 byte"))
                else -> runCatching { Transaction.readFully(it.value.bytes) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse transaction")) }
                    .also { tx -> if (tx.txOut.any { o -> !o.hasValidAmount() }) return Either.Left(ParseFailure.InvalidTxInput("non-witness utxo amount out of range")) }
            }
        }
        val witnessUtxo = known.findSingle(0x01)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("witness utxo key must contain exactly 1 byte"))
                else -> runCatching { TxOut.readFully(it.value.bytes) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse transaction output")) }
                    .also { o -> if (!o.hasValidAmount()) return Either.Left(ParseFailure.InvalidTxInput("witness utxo amount out of range")) }
            }
        }
        val partialSigs = known.filter { it.key[0] == 0x02.toByte() }.map {
            when {
                it.key.size() != 34 -> return Either.Left(ParseFailure.InvalidTxInput("public key must be compressed (33 bytes) or uncompressed (65 bytes)"))
                else -> PublicKey(it.key.drop(1)) to it.value
            }
        }.toMap()
        val sighashType = known.findSingle(0x03)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("sighash type key must contain exactly 1 byte"))
                it.value.size() != 4 -> return Either.Left(ParseFailure.InvalidTxInput("sighash type must contain exactly 4 bytes"))
                else -> Pack.int32LE(it.value.bytes)
            }
        }
        val redeemScript = known.findSingle(0x04)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("redeem script key must contain exactly 1 byte"))
                else -> runCatching { Script.parse(it.value) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse redeem script")) }
            }
        }
        val witnessScript = known.findSingle(0x05)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("witness script key must contain exactly 1 byte"))
                else -> runCatching { Script.parse(it.value) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse witness script")) }
            }
        }
        val derivationPaths = known.filter { it.key[0] == 0x06.toByte() }.map {
            when {
                it.key.size() != 34 -> return Either.Left(ParseFailure.InvalidTxInput("bip32 derivation public key must be compressed (33 bytes) or uncompressed (65 bytes)"))
                !PsbtFieldFormats.isDerivationPath(it.value) -> return Either.Left(ParseFailure.InvalidTxInput(INVALID_DERIVATION))
                else -> {
                    val publicKey = PublicKey(it.key.drop(1))
                    val masterKeyFingerprint = Pack.int32BE(it.value.take(4).toByteArray()).toUInt().toLong()
                    val childCount = (it.value.size() / 4) - 1
                    val derivationPath = KeyPath((0 until childCount).map { i -> Pack.int32LE(it.value.slice(4 * (i + 1), 4 * (i + 2)).toByteArray()).toUInt().toLong() })
                    publicKey to KeyPathWithMaster(masterKeyFingerprint, derivationPath)
                }
            }
        }.toMap()
        val scriptSig = known.findSingle(0x07)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("script sig key must contain exactly 1 byte"))
                else -> runCatching { Script.parse(it.value) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse script sig")) }
            }
        }
        val scriptWitness = known.findSingle(0x08)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("script witness key must contain exactly 1 byte"))
                else -> runCatching { ScriptWitness.readFully(it.value.bytes) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse script witness")) }
            }
        }
        val taprootKeySignature = known.findSingle(0x13)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("taproot keypath signature key must contain exactly 1 byte"))
                it.value.size() != 64 && it.value.size() != 65 -> return Either.Left(ParseFailure.InvalidTxInput("taproot keypath signature must contain 64 or 65 bytes"))
                else -> it.value
            }
        }
        val taprootDerivationPaths = known.filter { it.key[0] == 0x16.toByte() }.map {
            when {
                it.key.size() != 33 -> return Either.Left(ParseFailure.InvalidTxInput("taproot derivation path key must contain exactly 32 bytes"))
                else -> {
                    val xonlyPublicKey = XonlyPublicKey(it.key.drop(1).toByteArray().byteVector32())
                    val path = runCatching { TaprootBip32DerivationPath.read(it.value.toByteArray()) }.getOrElse { return Either.Left(ParseFailure.InvalidTxInput("failed to parse taproot bip32 derivation path")) }
                    xonlyPublicKey to path
                }
            }
        }.toMap()
        val taprootInternalKey = known.findSingle(0x17)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("taproot internal key entry must have an empty key"))
                it.value.size() != 32 -> return Either.Left(ParseFailure.InvalidTxInput("taproot internal key entry must have a 32 bytes value"))
                else -> XonlyPublicKey(it.value.toByteArray().byteVector32())
            }
        }
        val ripemd160Preimages = known.filter { it.key[0] == 0x0a.toByte() }.map {
            when {
                it.key.size() != 21 -> return Either.Left(ParseFailure.InvalidTxInput("ripemd160 hash must contain exactly 20 bytes"))
                !it.key.drop(1).contentEquals(Crypto.ripemd160(it.value)) -> return Either.Left(ParseFailure.InvalidTxInput("invalid ripemd160 preimage"))
                else -> it.value
            }
        }.toSet()
        val sha256Preimages = known.filter { it.key[0] == 0x0b.toByte() }.map {
            when {
                it.key.size() != 33 -> return Either.Left(ParseFailure.InvalidTxInput("sha256 hash must contain exactly 32 bytes"))
                !it.key.drop(1).contentEquals(Crypto.sha256(it.value)) -> return Either.Left(ParseFailure.InvalidTxInput("invalid sha256 preimage"))
                else -> it.value
            }
        }.toSet()
        val hash160Preimages = known.filter { it.key[0] == 0x0c.toByte() }.map {
            when {
                it.key.size() != 21 -> return Either.Left(ParseFailure.InvalidTxInput("hash160 hash must contain exactly 20 bytes"))
                !it.key.drop(1).contentEquals(Crypto.hash160(it.value)) -> return Either.Left(ParseFailure.InvalidTxInput("invalid hash160 preimage"))
                else -> it.value
            }
        }.toSet()
        val hash256Preimages = known.filter { it.key[0] == 0x0d.toByte() }.map {
            when {
                it.key.size() != 33 -> return Either.Left(ParseFailure.InvalidTxInput("hash256 hash must contain exactly 32 bytes"))
                !it.key.drop(1).contentEquals(Crypto.hash256(it.value)) -> return Either.Left(ParseFailure.InvalidTxInput("invalid hash256 preimage"))
                else -> it.value
            }
        }.toSet()
        val prevTxid = known.findSingle(0x0e)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("previous txid key must contain exactly 1 byte"))
                it.value.size() != 32 -> return Either.Left(ParseFailure.InvalidTxInput("previous txid must contain exactly 32 bytes"))
                else -> it.value.toByteArray().byteVector32()
            }
        }
        val prevIndex = known.findSingle(0x0f)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("output index key must contain exactly 1 byte"))
                it.value.size() != 4 -> return Either.Left(ParseFailure.InvalidTxInput("output index must contain exactly 4 bytes"))
                else -> Pack.int32LE(it.value.bytes).toUInt().toLong()
            }
        }
        val sequence = known.findSingle(0x10)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxInput("sequence key must contain exactly 1 byte"))
                it.value.size() != 4 -> return Either.Left(ParseFailure.InvalidTxInput("sequence must contain exactly 4 bytes"))
                else -> Pack.int32LE(it.value.bytes).toUInt().toLong()
            }
        }
        return Either.Right(
            ParsedV2Input(
                nonWitnessUtxo, witnessUtxo, sighashType, partialSigs, derivationPaths, redeemScript, witnessScript,
                scriptSig, scriptWitness, ripemd160Preimages, sha256Preimages, hash160Preimages, hash256Preimages,
                taprootKeySignature, taprootDerivationPaths, taprootInternalKey, unknown, prevTxid, prevIndex, sequence
            )
        )
    }

    private fun parseV2Output(entries: List<DataEntry>): Either<ParseFailure, ParsedV2Output> {
        val keyTypes = setOf<Byte>(0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07)
        val (known, unknown) = entries.partition { keyTypes.contains(it.key[0]) && !UncompressedKeyFields.isOutputDerivation(it) }
        if (unknown.haveKeyData(keylessOutputTypes)) return Either.Left(ParseFailure.InvalidTxOutput(KEY_DATA_NOT_ALLOWED))
        PsbtFieldFormats.firstViolation(unknown, PsbtFieldFormats.output)?.let { return Either.Left(ParseFailure.InvalidTxOutput(it)) }
        val hasLabel = unknown.any { it.key[0] == Bip374Fields.PSBT_OUT_SP_V0_LABEL }
        if (hasLabel && unknown.none { it.key[0] == Bip374Fields.PSBT_OUT_SP_V0_INFO }) return Either.Left(ParseFailure.InvalidTxOutput("PSBT_OUT_SP_V0_LABEL requires PSBT_OUT_SP_V0_INFO"))
        if (unknown.any { UncompressedKeyFields.isOutputDerivation(it) && !PsbtFieldFormats.isDerivationPath(it.value) }) return Either.Left(ParseFailure.InvalidTxOutput(INVALID_DERIVATION))
        val redeemScript = known.findSingle(0x00)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxOutput("redeem script key must contain exactly 1 byte"))
                else -> runCatching { Script.parse(it.value) }.getOrElse { return Either.Left(ParseFailure.InvalidTxOutput("failed to parse redeem script")) }
            }
        }
        val witnessScript = known.findSingle(0x01)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxOutput("witness script key must contain exactly 1 byte"))
                else -> runCatching { Script.parse(it.value) }.getOrElse { return Either.Left(ParseFailure.InvalidTxOutput("failed to parse witness script")) }
            }
        }
        val derivationPaths = known.filter { it.key[0] == 0x02.toByte() }.map {
            when {
                it.key.size() != 34 -> return Either.Left(ParseFailure.InvalidTxOutput("bip32 derivation public key must be compressed (33 bytes) or uncompressed (65 bytes)"))
                !PsbtFieldFormats.isDerivationPath(it.value) -> return Either.Left(ParseFailure.InvalidTxOutput(INVALID_DERIVATION))
                else -> {
                    val publicKey = PublicKey(it.key.drop(1))
                    val masterKeyFingerprint = Pack.int32BE(it.value.take(4).toByteArray()).toUInt().toLong()
                    val childCount = (it.value.size() / 4) - 1
                    val derivationPath = KeyPath((0 until childCount).map { i -> Pack.int32LE(it.value.slice(4 * (i + 1), 4 * (i + 2)).toByteArray()).toUInt().toLong() })
                    publicKey to KeyPathWithMaster(masterKeyFingerprint, derivationPath)
                }
            }
        }.toMap()
        val amount = known.findSingle(0x03)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxOutput("amount key must contain exactly 1 byte"))
                it.value.size() != 8 -> return Either.Left(ParseFailure.InvalidTxOutput("amount must contain exactly 8 bytes"))
                else -> Pack.int64LE(it.value.bytes)
            }
        }
        val script = known.findSingle(0x04)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxOutput("script key must contain exactly 1 byte"))
                else -> it.value
            }
        }
        val taprootInternalKey = known.findSingle(0x05)?.let {
            when {
                it.key.size() != 1 -> return Either.Left(ParseFailure.InvalidTxOutput("taproot internal key entry must have an empty key"))
                it.value.size() != 32 -> return Either.Left(ParseFailure.InvalidTxOutput("taproot internal key entry must have a 32 bytes value"))
                else -> XonlyPublicKey(it.value.toByteArray().byteVector32())
            }
        }
        val taprootDerivationPaths = known.filter { it.key[0] == 0x07.toByte() }.map {
            when {
                it.key.size() != 33 -> return Either.Left(ParseFailure.InvalidTxOutput("taproot derivation path key must contain exactly 32 bytes"))
                else -> {
                    val xonlyPublicKey = XonlyPublicKey(it.key.drop(1).toByteArray().byteVector32())
                    val path = runCatching { TaprootBip32DerivationPath.read(it.value.toByteArray()) }.getOrElse { return Either.Left(ParseFailure.InvalidTxOutput("failed to parse taproot bip32 derivation path")) }
                    xonlyPublicKey to path
                }
            }
        }.toMap()
        return Either.Right(ParsedV2Output(redeemScript, witnessScript, derivationPaths, taprootInternalKey, taprootDerivationPaths, unknown, amount, script))
    }

    /**
     * BIP-370 "Determining Lock Time".
     *
     * "If none of the inputs have a PSBT_IN_REQUIRED_TIME_LOCKTIME and PSBT_IN_REQUIRED_HEIGHT_LOCKTIME,
     * then PSBT_GLOBAL_FALLBACK_LOCKTIME must be used. If PSBT_GLOBAL_FALLBACK_LOCKTIME is not
     * provided, then it is assumed to be 0. If one or more inputs have [either field], then the
     * field chosen is the one which is supported by all of the inputs. This can be determined by
     * looking at all of the inputs which specify a locktime in either of those fields, and choosing
     * the field which is present in all of those inputs. Inputs not specifying a lock time field can
     * take both types of lock times, as can those that specify both. The lock time chosen is then
     * the maximum value of the chosen type of lock time." When both types are possible, height wins.
     * Inputs that constrain each other to incompatible types can never be satisfied, so that is a
     * parse failure rather than a silent choice. Field ranges: time >= 500000000, 0 < height < 500000000.
     * The fields stay in each input's `unknown` (preserved on write); they are read here only.
     */
    private fun computeV2Locktime(inputs: List<ParsedV2Input>, fallbackLocktime: Long?): Either<ParseFailure, Long> {
        fun required(unknown: List<DataEntry>, keyType: Byte): Either<ParseFailure, Long?> {
            val entry = unknown.firstOrNull { it.key.size() == 1 && it.key[0] == keyType } ?: return Either.Right(null)
            if (entry.value.size() != 4) return Either.Left(ParseFailure.InvalidTxInput("required locktime must be 4 bytes"))
            return Either.Right(Pack.int32LE(entry.value.bytes).toUInt().toLong())
        }
        val constrained = ArrayList<Pair<Long?, Long?>>()
        for (input in inputs) {
            val height = required(input.unknown, 0x12).getOrElse { return Either.Left(it) }
            val time = required(input.unknown, 0x11).getOrElse { return Either.Left(it) }
            if (height != null && height !in 1..499_999_999L) return Either.Left(ParseFailure.InvalidTxInput("PSBT_IN_REQUIRED_HEIGHT_LOCKTIME must be between 1 and 499999999"))
            if (time != null && time < 500_000_000L) return Either.Left(ParseFailure.InvalidTxInput("PSBT_IN_REQUIRED_TIME_LOCKTIME must be at least 500000000"))
            if (height != null || time != null) constrained.add(height to time)
        }
        return when {
            constrained.isEmpty() -> Either.Right(fallbackLocktime ?: 0L)
            constrained.all { it.first != null } -> Either.Right(constrained.maxOf { it.first!! })
            constrained.all { it.second != null } -> Either.Right(constrained.maxOf { it.second!! })
            else -> Either.Left(ParseFailure.InvalidTxInput("inputs require incompatible locktime types"))
        }
    }


    /**
     * The entry of a type that has no key data, so that a map can hold only one. BIP-174: "any key that has no data
     * except for the type specifier must only have the type specifier in the key". An entry that breaks this is not a
     * duplicate of the valid one, its key being different, so it is returned first for the caller's key check to refuse.
     */
    private fun List<DataEntry>.findSingle(keyType: Int): DataEntry? {
        val entries = filter { it.key[0] == keyType.toByte() }
        return entries.firstOrNull { it.key.size() != 1 } ?: entries.firstOrNull()
    }

    /*
     * Types without key data that stay in `unknown` and are read from there: PSBT_GLOBAL_GENERIC_SIGNED_MESSAGE;
     * PSBT_IN_REQUIRED_TIME_LOCKTIME, PSBT_IN_REQUIRED_HEIGHT_LOCKTIME, PSBT_IN_TAP_MERKLE_ROOT and PSBT_IN_SP_TWEAK;
     * PSBT_OUT_SP_V0_INFO and PSBT_OUT_SP_V0_LABEL. Those accessors look for a one-byte key, so an entry with a longer
     * one would be silently ignored. Types the library doesn't read are passed through as they are.
     */
    private val keylessGlobalTypes = setOf<Byte>(0x09)
    private val keylessInputTypes = setOf<Byte>(0x11, 0x12, 0x18, 0x20)
    private val keylessOutputTypes = setOf<Byte>(0x09, 0x0a)
    private const val KEY_DATA_NOT_ALLOWED = "a key without data must contain exactly 1 byte"
    private const val INVALID_DERIVATION = "bip32 derivation must contain master key fingerprint and child indexes"

    private fun List<DataEntry>.haveKeyData(keylessTypes: Set<Byte>): Boolean = any { it.key.size() != 1 && it.key[0] in keylessTypes }

    private sealed class ReadEntryFailure {
        object DuplicateKeys : ReadEntryFailure()
        object InvalidData : ReadEntryFailure()
        object EndOfDataMap : ReadEntryFailure()
    }

    /**
     * Read one BIP-174 key-value map up to its `0x00` separator. Iterative: the input is
     * attacker-controlled (QR codes), and a recursive reader overflows the stack on a few tens of
     * thousands of entries. BIP-174: "PSBTs containing duplicate keys are invalid."
     */
    private fun readDataMap(input: com.gorunjinian.vaultovich.io.Input): Either<ReadEntryFailure, List<DataEntry>> {
        val entries = ArrayList<DataEntry>()
        val keys = HashSet<ByteVector>()
        while (true) {
            when (val result = readDataEntry(input)) {
                is Either.Right -> {
                    if (!keys.add(result.value.key)) return Either.Left(ReadEntryFailure.DuplicateKeys)
                    entries.add(result.value)
                }
                is Either.Left -> return when (result.value) {
                    is ReadEntryFailure.EndOfDataMap -> Either.Right(entries)
                    else -> Either.Left(result.value)
                }
            }
        }
    }

    /** A compact-size length is only usable if the bytes it announces are actually present. */
    private fun readLength(input: com.gorunjinian.vaultovich.io.Input): Int? {
        if (input.availableBytes == 0) return null
        val length = runCatching { BtcSerializer.varint(input) }.getOrElse { return null }
        return if (length > input.availableBytes.toULong()) null else length.toInt()
    }

    private fun readDataEntry(input: com.gorunjinian.vaultovich.io.Input): Either<ReadEntryFailure, DataEntry> {
        val keyLength = readLength(input) ?: return Either.Left(ReadEntryFailure.InvalidData)
        if (keyLength == 0) return Either.Left(ReadEntryFailure.EndOfDataMap)
        val key = input.readNBytes(keyLength) ?: return Either.Left(ReadEntryFailure.InvalidData)
        // BIP-174: the key type is a compact size that "must be minimally encoded". Fields are matched on the key's
        // first byte, so a type written on more bytes than it needs (0x0e as fd0e00) would pass as an unknown entry
        // that a lenient parser reads as the field. varint refuses it, as Bitcoin Core's ReadCompactSize does, and a
        // type cut short by the end of the key.
        if (runCatching { BtcSerializer.varint(ByteArrayInput(key)) }.isFailure) return Either.Left(ReadEntryFailure.InvalidData)

        val valueLength = readLength(input) ?: return Either.Left(ReadEntryFailure.InvalidData)
        val value = input.readNBytes(valueLength) ?: return Either.Left(ReadEntryFailure.InvalidData)

        return Either.Right(DataEntry(ByteVector(key), ByteVector(value)))
    }

    /** Consensus range for an amount we are asked to treat as a real UTXO or output. */
    private fun TxOut.hasValidAmount(): Boolean = amount.sat in 0..Satoshi.MAX_MONEY.sat
}
