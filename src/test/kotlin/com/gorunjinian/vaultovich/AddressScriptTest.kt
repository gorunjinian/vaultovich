package com.gorunjinian.vaultovich

import com.gorunjinian.vaultovich.utils.Either
import fr.acinq.secp256k1.Hex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** `addressToPublicKeyScript` and `addressFromPublicKeyScript` are inverses, over every valid segwit address. */
class AddressScriptTest {

    private val livenet = Block.LivenetGenesisBlock.hash
    private val testnet = Block.Testnet3GenesisBlock.hash
    private val chains = listOf(livenet, testnet, Block.Testnet4GenesisBlock.hash, Block.SignetGenesisBlock.hash, Block.RegtestGenesisBlock.hash)

    private fun toScript(chain: BlockHash, address: String): String? =
        (Bitcoin.addressToPublicKeyScript(chain, address) as? Either.Right)?.value?.let { Hex.encode(Script.write(it)) }

    private fun toAddress(chain: BlockHash, script: String): String? =
        (Bitcoin.addressFromPublicKeyScript(chain, Hex.decode(script)) as? Either.Right)?.value

    @Test
    fun bip350ValidAddresses() {
        val vectors = listOf(
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4" to "0014751e76e8199196d454941c45d1b3a323f1433bd6",
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7" to "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y" to "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
            "BC1SW50QGDZ25J" to "6002751e",
            "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs" to "5210751e76e8199196d454941c45d1b3a323",
            "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy" to "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c" to "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0" to "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            // Not in BIP-350: pay-to-anchor, which Bitcoin Core relays.
            "bc1pfeessrawgf" to "51024e73",
        )
        for ((address, script) in vectors) {
            val (chain, otherChain) = if (address.lowercase().startsWith("bc1")) livenet to testnet else testnet to livenet
            assertEquals(address, script, toScript(chain, address))
            assertEquals(address.lowercase(), toAddress(chain, script))
            assertEquals(address, Either.Left(BitcoinError.ChainHashMismatch), Bitcoin.addressToPublicKeyScript(otherChain, address))
        }
    }

    @Test
    fun bip350InvalidAddresses() {
        val addresses = listOf(
            "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut", // invalid human-readable part
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd", // Bech32 instead of Bech32m
            "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf", // Bech32 instead of Bech32m
            "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", // Bech32 instead of Bech32m
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", // Bech32m instead of Bech32
            "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47", // Bech32m instead of Bech32
            "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4", // invalid character in checksum
            "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R", // invalid witness version
            "bc1pw5dgrnzv", // 1-byte program
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav", // 41-byte program
            "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P", // invalid program length for version 0
            "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq", // mixed case
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf", // zero padding of more than 4 bits
            "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j", // non-zero padding
            "bc1gmk9yu", // empty data section
        )
        for (address in addresses) for (chain in chains) {
            assertTrue(address, Bitcoin.addressToPublicKeyScript(chain, address) is Either.Left)
        }
    }

    @Test
    fun everyNamedScriptRoundTrips() {
        fun data(size: Int) = ByteArray(size) { (it + 1).toByte() }
        val programs = (0..16).flatMap { version ->
            (1..42).map { size -> listOf(Script.fromSimpleValue(version.toByte()), OP_PUSHDATA(data(size))) }
        }
        val scripts = programs + listOf(Script.pay2pkh(data(20)), Script.pay2sh(data(5)))
        for (chain in chains) {
            val named = scripts.map { Hex.encode(Script.write(it)) }.filter { script ->
                val address = toAddress(chain, script)
                if (address != null) assertEquals(address, script, toScript(chain, address))
                address != null
            }
            // Version 0 with 20 or 32 bytes, versions 1 to 16 with 2 to 40 bytes, P2PKH and P2SH.
            assertEquals(2 + 16 * 39 + 2, named.size)
        }
    }
}
