package com.voidsecurity.core.hardware

import com.yubico.yubikit.core.YubiKeyDevice
import com.yubico.yubikit.core.application.InvalidPinException
import com.yubico.yubikit.core.fido.FidoConnection
import com.yubico.yubikit.core.smartcard.ApduException
import com.yubico.yubikit.core.smartcard.SmartCardConnection
import com.yubico.yubikit.fido.ctap.ClientPin
import com.yubico.yubikit.fido.ctap.Ctap2Session
import com.yubico.yubikit.piv.PivSession
import com.yubico.yubikit.piv.Slot
import java.io.IOException
import java.security.MessageDigest
import uniffi.void_core.CardApplet
import uniffi.void_core.HardwareException
import uniffi.void_core.HardwareTransport

/**
 * Kotlin implementation of the UniFFI [HardwareTransport] callback interface bridging
 * `void-core` (Rust) directly onto a live [YubiKeyDevice] over NFC (`IsoDep`) or USB-C (`CCID`).
 *
 * Reuses a SINGLE [SmartCardConnection] across PIN retry probes, `VERIFY`, and `DECIPHER` /
 * `calculateSecret` because Android's NFC `IsoDep` cannot open a second connection on the same tag.
 */
class AndroidHardwareTransport(
    private val device: YubiKeyDevice,
    private val transportManager: YubiKeyTransportManager,
    private val onFido2TouchPrompt: (() -> Unit)? = null,
) : HardwareTransport {

    private var smartCardConn: SmartCardConnection? = null
    private var pivSession: PivSession? = null

    private fun getOrOpenSmartCard(): SmartCardConnection {
        return smartCardConn ?: device.openConnection(SmartCardConnection::class.java).also {
            smartCardConn = it
        }
    }

    private fun getOrOpenPiv(): PivSession {
        return pivSession ?: PivSession(getOrOpenSmartCard()).also {
            pivSession = it
        }
    }

    override fun getPinAttempts(applet: CardApplet): UByte {
        return try {
            when (applet) {
                CardApplet.PIV -> {
                    getOrOpenPiv().pinAttempts.coerceIn(0, 255).toUByte()
                }
                CardApplet.OPEN_PGP -> {
                    val conn = getOrOpenSmartCard()
                    var resp = transportManager.openPgpTransceive(conn, GET_DATA_PW_STATUS)
                    if (!isSuccessStatus(resp)) {
                        transportManager.openPgpTransceive(conn, SELECT_OPENPGP)
                        resp = transportManager.openPgpTransceive(conn, GET_DATA_PW_STATUS)
                    }
                    parseOpenPgpPw1Retries(resp)
                }
                CardApplet.FIDO2 -> withCtap2Session { ctap ->
                    ClientPin(ctap, null).pinRetries.count.coerceIn(0, 255).toUByte()
                }
            }
        } catch (e: IOException) {
            closeOpenPgpSession()
            throw HardwareException.TagLost()
        } catch (e: HardwareException) {
            throw e
        } catch (e: Exception) {
            throw HardwareException.Transport(e.message ?: "Failed to read PIN retries for $applet")
        }
    }

    override fun pivCalculateSecret(
        slot: UByte,
        pin: ByteArray,
        peerPublicKeySec1: ByteArray,
    ): ByteArray {
        val pinChars = String(pin, Charsets.UTF_8).toCharArray()
        return try {
            transportManager.pivCalculateSecret(
                piv = getOrOpenPiv(),
                slotByte = slot.toInt(),
                pin = pinChars,
                peerPublicKeySec1 = peerPublicKeySec1,
                allowLastAttempt = false,
            )
        } catch (e: InvalidPinException) {
            throw HardwareException.WrongPin(
                CardApplet.PIV,
                e.attemptsRemaining.coerceIn(0, 255).toUByte(),
            )
        } catch (e: SecurityException) {
            throw HardwareException.PinLockoutImminent(CardApplet.PIV, 1u)
        } catch (e: IOException) {
            closeOpenPgpSession()
            throw HardwareException.TagLost()
        } catch (e: ApduException) {
            val sw = e.sw.toInt() and 0xFFFF
            if (sw in 0x63C0..0x63CF) {
                throw HardwareException.WrongPin(CardApplet.PIV, (sw and 0x0F).toUByte())
            }
            throw HardwareException.Transport("PIV APDU error: ${sw.toString(16)}")
        } catch (e: Exception) {
            throw HardwareException.Transport(e.message ?: "PIV ECDH failed")
        } finally {
            pinChars.fill('\u0000')
            pin.fill(0)
        }
    }

    override fun pivGetObject(objectId: UInt): ByteArray? {
        return try {
            getOrOpenPiv().getObject(objectId.toInt())
        } catch (e: ApduException) {
            val sw = e.sw.toInt() and 0xFFFF
            if (sw == 0x6A82) {
                null
            } else {
                throw HardwareException.Transport("PIV GET DATA 0x${objectId.toString(16)} error: ${sw.toString(16)}")
            }
        } catch (e: IOException) {
            closeOpenPgpSession()
            throw HardwareException.TagLost()
        } catch (e: Exception) {
            throw HardwareException.Transport(e.message ?: "PIV GET DATA failed")
        }
    }

    fun readPivSlotCertMlKemPubKey(slotByte: Int): ByteArray? {
        return runCatching {
            val cert = getOrOpenPiv().getCertificate(Slot.fromValue(slotByte))
            YubiKeyTransportManager.extractMlKem768PubKeyFromCert(cert)
        }.getOrNull()
    }

    fun discoverPivSlotsOnOpenSession(): List<DiscoveredPivSlot> {
        return runCatching {
            transportManager.discoverPivSlots(getOrOpenPiv())
        }.getOrDefault(emptyList())
    }

    override fun fido2HmacSecret(
        rpId: String,
        credentialId: ByteArray,
        salt: ByteArray,
        pin: ByteArray?,
    ): ByteArray {
        return try {
            onFido2TouchPrompt?.invoke()
            withCtap2Session { ctap ->
                val info = ctap.cachedInfo
                if (!info.extensions.contains("hmac-secret")) {
                    throw HardwareException.Unsupported("YubiKey does not advertise CTAP2 hmac-secret")
                }
                val clientDataHash = MessageDigest.getInstance("SHA-256")
                    .digest("""{"type":"webauthn.get","rpId":"$rpId"}""".toByteArray(Charsets.UTF_8))

                // Build allowList + hmac-secret extension payload using YubiKit CTAP2 protocol.
                val allowList = listOf(
                    mapOf<String, Any>(
                        "type" to "public-key",
                        "id" to credentialId,
                    ),
                )
                val extensions = mapOf<String, Any>("hmac-secret" to mapOf("salt1" to salt))
                val pinProtocol = if (pin != null) ClientPin(ctap, null).pinUvAuth else null
                val pinChars = pin?.let { String(it, Charsets.UTF_8).toCharArray() }
                val pinUvParam = try {
                    if (pinProtocol != null && pinChars != null) {
                        val token = ClientPin(ctap, pinProtocol).getPinToken(
                            pinChars,
                            ClientPin.PIN_PERMISSION_GA,
                            rpId,
                        )
                        pinProtocol.authenticate(token, clientDataHash)
                    } else {
                        null
                    }
                } finally {
                    pinChars?.fill('\u0000')
                    pin?.fill(0)
                }

                val assertions = ctap.getAssertions(
                    rpId,
                    clientDataHash,
                    allowList,
                    extensions,
                    mapOf("up" to true),
                    pinUvParam,
                    pinProtocol?.version,
                    null,
                )
                val first = assertions.firstOrNull()
                    ?: throw HardwareException.Transport("No FIDO2 assertion returned")
                val authData = first.authenticatorData
                // CTAP2 authenticatorData encodes extension output at the tail when ED flag (0x80) is set.
                val hasExtensions = authData.size >= 37 && (authData[32].toInt() and 0x80) != 0
                if (hasExtensions && authData.size >= 32) {
                    authData.copyOfRange(authData.size - 32, authData.size)
                } else {
                    throw HardwareException.Transport("Missing hmac-secret output in CTAP2 assertion")
                }
            }
        } catch (e: HardwareException) {
            throw e
        } catch (e: IOException) {
            closeOpenPgpSession()
            throw HardwareException.TagLost()
        } catch (e: Exception) {
            throw HardwareException.Transport(e.message ?: "FIDO2 hmac-secret failed")
        }
    }

    override fun openpgpTransceive(apdu: ByteArray): ByteArray {
        return try {
            transportManager.openPgpTransceive(getOrOpenSmartCard(), apdu)
        } catch (e: IOException) {
            closeOpenPgpSession()
            throw HardwareException.TagLost()
        } catch (e: Exception) {
            throw HardwareException.Transport(e.message ?: "OpenPGP APDU error")
        }
    }

    fun closeOpenPgpSession() {
        pivSession = null
        runCatching { smartCardConn?.close() }
        smartCardConn = null
    }

    private fun <T> withCtap2Session(block: (Ctap2Session) -> T): T {
        return if (device.supportsConnection(FidoConnection::class.java)) {
            device.openConnection(FidoConnection::class.java).use { conn ->
                block(Ctap2Session(conn))
            }
        } else {
            block(Ctap2Session(getOrOpenSmartCard()))
        }
    }

    companion object {
        private val SELECT_OPENPGP = byteArrayOf(
            0x00, 0xA4.toByte(), 0x04, 0x00, 0x06,
            0xD2.toByte(), 0x76, 0x00, 0x01, 0x24, 0x01,
        )
        private val GET_DATA_PW_STATUS = byteArrayOf(
            0x00, 0xCA.toByte(), 0x00, 0xC4.toByte(), 0x00,
        )

        private fun isSuccessStatus(resp: ByteArray): Boolean =
            resp.size >= 2 && resp[resp.size - 2] == 0x90.toByte() && resp[resp.size - 1] == 0x00.toByte()

        /**
         * Parse OpenPGP PW1 user retry count (byte index 4) from a `GET DATA 0x00C4` response.
         */
        fun parseOpenPgpPw1Retries(resp: ByteArray): UByte {
            if (!isSuccessStatus(resp)) {
                val sw = if (resp.size >= 2) {
                    "%02X%02X".format(resp[resp.size - 2], resp[resp.size - 1])
                } else {
                    "truncated"
                }
                throw IllegalStateException("OpenPGP DO 0xC4 failed (SW=$sw)")
            }
            if (resp.size < 7) {
                throw IllegalStateException("OpenPGP DO 0xC4 response too short (${resp.size} bytes)")
            }
            return (resp[4].toInt() and 0xFF).toUByte()
        }
    }
}
