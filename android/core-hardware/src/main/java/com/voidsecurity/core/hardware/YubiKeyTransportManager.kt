package com.voidsecurity.core.hardware

import android.app.Activity
import android.content.Context
import android.nfc.NfcAdapter
import android.os.Build
import com.yubico.yubikit.android.YubiKitManager
import com.yubico.yubikit.android.transport.nfc.NfcConfiguration
import com.yubico.yubikit.android.transport.nfc.NfcNotAvailable
import com.yubico.yubikit.android.transport.usb.UsbConfiguration
import com.yubico.yubikit.core.YubiKeyDevice
import com.yubico.yubikit.core.smartcard.SmartCardConnection
import com.yubico.yubikit.fido.ctap.ClientPin
import com.yubico.yubikit.fido.ctap.Ctap2Session
import com.yubico.yubikit.openpgp.KeyRef
import com.yubico.yubikit.openpgp.OpenPgpSession
import com.yubico.yubikit.piv.PivSession
import com.yubico.yubikit.piv.Slot
import java.io.IOException
import java.security.interfaces.ECPublicKey
import java.security.spec.ECPoint
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Manages simultaneous YubiKey NFC (`IsoDep`) and USB-C (`CCID`) discovery and operations
 * across all three applets: PIV (`age-plugin-yubikey`), FIDO2 (`age-plugin-fido2-hmac`),
 * and OpenPGP (legacy `gopass` `.gpg`).
 */
class YubiKeyTransportManager(context: Context) {

    private val yubiKit = YubiKitManager(context.applicationContext)
    private val nfcAdapter: NfcAdapter? = NfcAdapter.getDefaultAdapter(context.applicationContext)

    private val _statusMessage = MutableStateFlow("Tap your YubiKey or connect via USB-C")
    val statusMessage: StateFlow<String> = _statusMessage.asStateFlow()

    val isNfcAvailable: Boolean get() = nfcAdapter != null
    val isNfcEnabled: Boolean get() = nfcAdapter?.isEnabled == true

    /**
     * Begin listening simultaneously over NFC and USB-C. Calls [onDevice] on a background thread.
     */
    fun startListening(activity: Activity, onDevice: (YubiKeyDevice, String) -> Unit) {
        _statusMessage.value = "Waiting for YubiKey (NFC / USB-C)…"
        try {
            val nfcConfig = NfcConfiguration()
                .timeout(10_000)
                .skipNdefCheck(true)
            yubiKit.startNfcDiscovery(nfcConfig, activity) { device ->
                _statusMessage.value = "YubiKey connected via NFC — hold steady…"
                onDevice(device, "NFC")
            }
        } catch (_: NfcNotAvailable) {
            _statusMessage.value = "NFC unavailable — connect YubiKey via USB-C"
        }

        yubiKit.startUsbDiscovery(UsbConfiguration()) { device ->
            _statusMessage.value = "YubiKey connected via USB-C"
            onDevice(device, "USB-C")
        }
    }

    fun stopListening(activity: Activity) {
        runCatching { yubiKit.stopNfcDiscovery(activity) }
        runCatching { yubiKit.stopUsbDiscovery() }
    }

    /**
     * Single-tap triple-applet discovery covering PIV retired slots `82..95`,
     * OpenPGP `0x6E`/`0xC4`/`0x5F50`, and FIDO2 `hmac-secret` capability.
     */
    fun discoverAllApplets(device: YubiKeyDevice, transportLabel: String): YubiKeyDiscoveryResult {
        val pivSlots = mutableListOf<DiscoveredPivSlot>()
        var pivPinRetries: Int? = null
        var serial: Long? = null
        var fido2Supported = false
        var fido2HmacSecret = false
        var fido2PinRetries: Int? = null
        var openPgpInfo: DiscoveredOpenPgpInfo? = null

        // 1. Inspect PIV applet (age-plugin-yubikey retired slots 0x82..0x95)
        try {
            device.openConnection(SmartCardConnection::class.java).use { conn ->
                val piv = PivSession(conn)
                serial = runCatching { piv.serialNumber.toLong() }.getOrNull()
                pivPinRetries = runCatching { piv.pinAttempts }.getOrNull()

                val retiredSlots = listOf(
                    Slot.RETIRED1, Slot.RETIRED2, Slot.RETIRED3, Slot.RETIRED4, Slot.RETIRED5,
                    Slot.RETIRED6, Slot.RETIRED7, Slot.RETIRED8, Slot.RETIRED9, Slot.RETIRED10,
                    Slot.RETIRED11, Slot.RETIRED12, Slot.RETIRED13, Slot.RETIRED14, Slot.RETIRED15,
                    Slot.RETIRED16, Slot.RETIRED17, Slot.RETIRED18, Slot.RETIRED19, Slot.RETIRED20,
                )
                for (slot in retiredSlots) {
                    val cert = runCatching { piv.getCertificate(slot) }.getOrNull() ?: continue
                    val ecPub = cert.publicKey as? ECPublicKey ?: continue
                    val compressed = encodeCompressedP256(ecPub)
                    val uncompressed = encodeUncompressedP256(ecPub)
                    val tagBytes = MessageDigest.getInstance("SHA-256").digest(compressed).copyOf(4)
                    val tagB64 = Base64.getEncoder().withoutPadding().encodeToString(tagBytes)
                    pivSlots += DiscoveredPivSlot(
                        serial = serial ?: 0L,
                        slotByte = slot.value,
                        slotName = slot.name,
                        recipientTagB64 = tagB64,
                        publicKeySec1Hex = uncompressed.joinToString("") { "%02x".format(it) },
                    )
                }
            }
        } catch (_: Exception) {
            // PIV may be disabled or empty on this key
        }

        // 2. Inspect OpenPGP applet (legacy gopass)
        try {
            device.openConnection(SmartCardConnection::class.java).use { conn ->
                val pgp = OpenPgpSession(conn)
                val discretionary = pgp.applicationRelatedData.discretionary
                val pw1 = discretionary.pwStatus.attemptsUser
                val decFp = discretionary.getFingerprint(KeyRef.DEC)
                    ?.takeIf { it.isNotEmpty() }
                    ?.joinToString("") { "%02X".format(it) }
                val pkUrl = runCatching {
                    String(pgp.getData(0x5F50), Charsets.UTF_8).trim().ifEmpty { null }
                }.getOrNull()
                openPgpInfo = DiscoveredOpenPgpInfo(
                    decFingerprintHex = decFp,
                    pw1Retries = pw1,
                    publicKeyUrl = pkUrl,
                )
            }
        } catch (_: Exception) {
            // OpenPGP may be disabled or unconfigured
        }

        // 3. Inspect FIDO2 CTAP2 applet (age-plugin-fido2-hmac)
        try {
            device.openConnection(com.yubico.yubikit.core.fido.FidoConnection::class.java).use { conn ->
                val ctap = Ctap2Session(conn)
                fido2Supported = true
                val info = ctap.cachedInfo
                fido2HmacSecret = info.extensions.contains("hmac-secret")
                fido2PinRetries = runCatching { ClientPin(ctap, null).pinRetries.count }.getOrNull()
            }
        } catch (_: Exception) {
            // FIDO2 may be unavailable over current transport
        }

        return YubiKeyDiscoveryResult(
            transportLabel = transportLabel,
            serial = serial,
            pivSlots = pivSlots,
            pivPinRetries = pivPinRetries,
            fido2Supported = fido2Supported,
            fido2HmacSecretSupported = fido2HmacSecret,
            fido2PinRetries = fido2PinRetries,
            openPgp = openPgpInfo,
        )
    }

    /**
     * Execute a lockout-guarded PIV P-256 ECDH (`age-plugin-yubikey`).
     */
    fun pivCalculateSecret(
        device: YubiKeyDevice,
        slotByte: Int,
        pin: CharArray,
        peerPublicKeySec1: ByteArray,
        allowLastAttempt: Boolean = false,
    ): ByteArray {
        device.openConnection(SmartCardConnection::class.java).use { conn ->
            val piv = PivSession(conn)
            val remaining = piv.pinAttempts
            when (val check = PinLockoutPolicy.evaluate(AppletKind.PIV, remaining, allowLastAttempt)) {
                is LockoutCheckResult.Blocked -> throw SecurityException(
                    "PIN lockout guard blocked PIV verify: only ${check.remainingAttempts} attempt left",
                )
                is LockoutCheckResult.Allowed -> Unit
            }
            piv.verifyPin(pin)
            val slot = Slot.fromValue(slotByte)
            val peerPub = decodeUncompressedP256(peerPublicKeySec1)
            return piv.calculateSecret(slot, peerPub)
        }
    }

    /**
     * Transceive a raw ISO 7816-4 APDU against the OpenPGP applet (`gopass` `.gpg`).
     */
    fun openPgpTransceive(conn: SmartCardConnection, apdu: ByteArray): ByteArray {
        return try {
            conn.sendAndReceive(apdu)
        } catch (e: IOException) {
            throw IOException("NFC tag lost during OpenPGP command", e)
        }
    }

    private fun encodeCompressedP256(pub: ECPublicKey): ByteArray {
        val w = pub.w
        val xBytes = toFixed32(w.affineX)
        val prefix = if (w.affineY.testBit(0)) 0x03.toByte() else 0x02.toByte()
        return byteArrayOf(prefix) + xBytes
    }

    private fun encodeUncompressedP256(pub: ECPublicKey): ByteArray {
        val w = pub.w
        return byteArrayOf(0x04.toByte()) + toFixed32(w.affineX) + toFixed32(w.affineY)
    }

    private fun decodeUncompressedP256(sec1: ByteArray): ECPublicKey {
        require(sec1.size == 65 && sec1[0] == 0x04.toByte()) {
            "Expected 65-byte uncompressed P-256 SEC1 public key"
        }
        val x = BigInteger(1, sec1.copyOfRange(1, 33))
        val y = BigInteger(1, sec1.copyOfRange(33, 65))
        val params = AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec("secp256r1"))
        }.getParameterSpec(ECParameterSpec::class.java)
        val kf = KeyFactory.getInstance("EC")
        return kf.generatePublic(ECPublicKeySpec(ECPoint(x, y), params)) as ECPublicKey
    }

    private fun toFixed32(v: BigInteger): ByteArray {
        val raw = v.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
            else -> ByteArray(32 - raw.size) + raw
        }
    }
}
