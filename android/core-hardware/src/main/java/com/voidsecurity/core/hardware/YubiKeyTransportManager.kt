package com.voidsecurity.core.hardware

import android.app.Activity
import android.content.Context
import android.nfc.NfcAdapter
import android.os.Build
import android.os.SystemClock
import com.yubico.yubikit.android.YubiKitManager
import com.yubico.yubikit.android.transport.nfc.NfcConfiguration
import com.yubico.yubikit.android.transport.nfc.NfcNotAvailable
import com.yubico.yubikit.android.transport.usb.UsbConfiguration
import com.yubico.yubikit.core.YubiKeyDevice
import com.yubico.yubikit.core.application.ApplicationNotAvailableException
import com.yubico.yubikit.core.fido.FidoConnection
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
import java.security.cert.X509Certificate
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

    @Volatile
    private var nfcGuardActive: Boolean = false
    @Volatile
    private var usbDiscoveryActive: Boolean = false
    @Volatile
    private var activeHandler: ((YubiKeyDevice, String) -> Unit)? = null
    @Volatile
    private var idleTapHandler: ((YubiKeyDevice) -> Unit)? = null
    @Volatile
    private var suppressIdleUntilMs: Long = 0L

    val isNfcAvailable: Boolean get() = nfcAdapter != null
    val isNfcEnabled: Boolean get() = nfcAdapter?.isEnabled == true

    /**
     * Keep NFC Reader Mode (`FLAG_READER_SKIP_NDEF_CHECK`) active for the entire time an Activity
     * is in the foreground so Android's NFC Service never hijacks YubiKey taps with its NDEF URL
     * prompt. Does NOT restart NFC discovery if it is already active (avoids killing IsoDep).
     */
    fun startForegroundNfcGuard(activity: Activity, onIdleTap: ((YubiKeyDevice) -> Unit)? = null) {
        idleTapHandler = onIdleTap
        if (!nfcGuardActive) {
            try {
                val nfcConfig = NfcConfiguration()
                    .timeout(15_000)
                    .skipNdefCheck(true)
                    .disableNfcDiscoverySound(true)
                yubiKit.startNfcDiscovery(nfcConfig, activity) { device ->
                    handleNfcDevice(device)
                }
                nfcGuardActive = true
            } catch (_: NfcNotAvailable) {
                nfcGuardActive = false
            }
        }
        if (activeHandler != null && !usbDiscoveryActive) {
            startUsbDiscoveryLocked()
        }
    }

    /**
     * Release foreground NFC Reader Mode and USB-C discovery (call from `onPause()` / `onDestroy()`).
     */
    fun stopForegroundNfcGuard(activity: Activity, clearHandlers: Boolean = false) {
        if (nfcGuardActive) {
            runCatching { yubiKit.stopNfcDiscovery(activity) }
            nfcGuardActive = false
        }
        if (usbDiscoveryActive) {
            runCatching { yubiKit.stopUsbDiscovery() }
            usbDiscoveryActive = false
        }
        if (clearHandlers) {
            activeHandler = null
            idleTapHandler = null
            suppressIdleUntilMs = 0L
        }
    }

    /**
     * Begin listening simultaneously over NFC (reusing the foreground guard) and USB-C.
     * Calls [onDevice] on a background thread.
     */
    fun startListening(activity: Activity, onDevice: (YubiKeyDevice, String) -> Unit) {
        _statusMessage.value = "Waiting for YubiKey (NFC / USB-C)…"
        activeHandler = onDevice
        if (!nfcGuardActive) {
            startForegroundNfcGuard(activity, idleTapHandler)
        }
        if (!nfcGuardActive) {
            _statusMessage.value = "NFC unavailable — connect YubiKey via USB-C"
        }
        startUsbDiscoveryLocked()
    }

    /**
     * Disarm the active YubiKey operation and stop USB-C discovery while intentionally keeping
     * foreground NFC Reader Mode active so lifting the key away never triggers Android's NDEF prompt.
     */
    fun stopListening(activity: Activity, applyCooldown: Boolean = true) {
        activeHandler = null
        if (applyCooldown) {
            suppressIdleUntilMs = SystemClock.elapsedRealtime() + NfcGuardPolicy.DEFAULT_POST_COMPLETION_COOLDOWN_MS
        }
        if (usbDiscoveryActive) {
            runCatching { yubiKit.stopUsbDiscovery() }
            usbDiscoveryActive = false
        }
    }

    private fun startUsbDiscoveryLocked() {
        yubiKit.startUsbDiscovery(UsbConfiguration()) { device ->
            _statusMessage.value = "YubiKey connected via USB-C"
            activeHandler?.invoke(device, "USB-C")
        }
        usbDiscoveryActive = true
    }

    private fun handleNfcDevice(device: YubiKeyDevice) {
        val handler = activeHandler
        when (NfcGuardPolicy.evaluateTap(handler != null, SystemClock.elapsedRealtime(), suppressIdleUntilMs)) {
            NfcTapDisposition.DISPATCH_ARMED -> {
                _statusMessage.value = "YubiKey connected via NFC — hold steady…"
                handler?.invoke(device, "NFC")
            }
            NfcTapDisposition.SUPPRESS_COOLDOWN -> return
            NfcTapDisposition.NOTIFY_IDLE_TAP -> {
                idleTapHandler?.invoke(device)
            }
        }
    }

    /**
     * Single-tap triple-applet discovery reusing ONE [SmartCardConnection] in fast-first order:
     * OpenPGP (`0x6E`/`0xC4`/`0x5F50`) -> FIDO2 (`Ctap2Session(conn)` on NFC) -> PIV (`82..95`).
     * Falls back to [FidoConnection] for USB-C HID devices.
     */
    fun discoverAllApplets(device: YubiKeyDevice, transportLabel: String): YubiKeyDiscoveryResult {
        val pivSlots = mutableListOf<DiscoveredPivSlot>()
        val diagnostics = mutableListOf<String>()
        var pivPinRetries: Int? = null
        var serial: Long? = null
        var fido2Supported = false
        var fido2HmacSecret = false
        var fido2PinRetries: Int? = null
        var openPgpInfo: DiscoveredOpenPgpInfo? = null

        // Open a SINGLE SmartCardConnection so NFC IsoDep stays alive across all 3 applets.
        if (device.supportsConnection(SmartCardConnection::class.java)) {
            try {
                device.openConnection(SmartCardConnection::class.java).use { conn ->
                    // 1. Inspect OpenPGP applet FIRST (fast single SELECT + GET DATA)
                    try {
                        val pgp = OpenPgpSession(conn)
                        val appData = pgp.applicationRelatedData
                        val discretionary = appData.discretionary
                        val pw1 = discretionary.pwStatus.attemptsUser
                        val decFp = formatFingerprintOrNull(discretionary.getFingerprint(KeyRef.DEC))
                        val sigFp = formatFingerprintOrNull(discretionary.getFingerprint(KeyRef.SIG))
                        val pkUrl = runCatching {
                            String(pgp.getData(0x5F50), Charsets.UTF_8).trim().ifEmpty { null }
                        }.getOrNull()
                        if (serial == null) {
                            serial = runCatching { appData.aid.serial.toLong() and 0xFFFFFFFFL }.getOrNull()
                        }
                        openPgpInfo = DiscoveredOpenPgpInfo(
                            decFingerprintHex = decFp,
                            pw1Retries = pw1,
                            publicKeyUrl = pkUrl,
                            sigFingerprintHex = sigFp,
                        )
                    } catch (_: ApplicationNotAvailableException) {
                        diagnostics += "OpenPGP applet unavailable on this key"
                    } catch (e: Exception) {
                        diagnostics += "OpenPGP: ${e.message ?: e.javaClass.simpleName}"
                    }

                    // 2. Inspect FIDO2 CTAP2 over the same SmartCardConnection (required for NFC!)
                    try {
                        val ctap = Ctap2Session(conn)
                        fido2Supported = true
                        val info = ctap.cachedInfo
                        fido2HmacSecret = info.extensions.contains("hmac-secret")
                        fido2PinRetries = runCatching { ClientPin(ctap, null).pinRetries.count }.getOrNull()
                    } catch (_: ApplicationNotAvailableException) {
                        // Will try FidoConnection below on USB-C if supported
                    } catch (e: Exception) {
                        diagnostics += "FIDO2 (NFC): ${e.message ?: e.javaClass.simpleName}"
                    }

                    // 3. Inspect PIV applet LAST (up to 20 slot probes)
                    try {
                        val piv = PivSession(conn)
                        serial = runCatching { piv.serialNumber.toLong() }.getOrNull() ?: serial
                        pivPinRetries = runCatching { piv.pinAttempts }.getOrNull()
                        pivSlots.addAll(discoverPivSlots(piv, serial))
                    } catch (_: ApplicationNotAvailableException) {
                        diagnostics += "PIV applet unavailable on this key"
                    } catch (e: Exception) {
                        diagnostics += "PIV: ${e.message ?: e.javaClass.simpleName}"
                    }
                }
            } catch (e: Exception) {
                diagnostics += "SmartCard ($transportLabel): ${e.message ?: e.javaClass.simpleName}"
            }
        }

        // USB-C HID fallback for FIDO2 when SmartCard CTAP2 didn't succeed
        if (!fido2Supported && device.supportsConnection(FidoConnection::class.java)) {
            try {
                device.openConnection(FidoConnection::class.java).use { fidoConn ->
                    val ctap = Ctap2Session(fidoConn)
                    fido2Supported = true
                    val info = ctap.cachedInfo
                    fido2HmacSecret = info.extensions.contains("hmac-secret")
                    fido2PinRetries = runCatching { ClientPin(ctap, null).pinRetries.count }.getOrNull()
                }
            } catch (e: Exception) {
                diagnostics += "FIDO2 (USB): ${e.message ?: e.javaClass.simpleName}"
            }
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
            diagnostics = diagnostics,
        )
    }

    private fun formatFingerprintOrNull(bytes: ByteArray?): String? {
        if (bytes == null || bytes.isEmpty() || bytes.all { it == 0.toByte() }) return null
        return bytes.joinToString("") { "%02X".format(it) }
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
            return pivCalculateSecret(conn, slotByte, pin, peerPublicKeySec1, allowLastAttempt)
        }
    }

    /**
     * Scans retired PIV slots (`0x82..=0x95`) on an already-open [PivSession], including
     * optional C2SP `piv-hybrid` ML-KEM-768 public key extension extraction.
     */
    fun discoverPivSlots(piv: PivSession, knownSerial: Long? = null): List<DiscoveredPivSlot> {
        val serial = knownSerial ?: runCatching { piv.serialNumber.toLong() }.getOrNull() ?: 0L
        val retiredSlots = listOf(
            Slot.RETIRED1, Slot.RETIRED2, Slot.RETIRED3, Slot.RETIRED4, Slot.RETIRED5,
            Slot.RETIRED6, Slot.RETIRED7, Slot.RETIRED8, Slot.RETIRED9, Slot.RETIRED10,
            Slot.RETIRED11, Slot.RETIRED12, Slot.RETIRED13, Slot.RETIRED14, Slot.RETIRED15,
            Slot.RETIRED16, Slot.RETIRED17, Slot.RETIRED18, Slot.RETIRED19, Slot.RETIRED20,
        )
        val out = mutableListOf<DiscoveredPivSlot>()
        for (slot in retiredSlots) {
            val cert = runCatching { piv.getCertificate(slot) }.getOrNull() ?: continue
            val ecPub = cert.publicKey as? ECPublicKey ?: continue
            val compressed = encodeCompressedP256(ecPub)
            val uncompressed = encodeUncompressedP256(ecPub)
            val tagBytes = MessageDigest.getInstance("SHA-256").digest(compressed).copyOf(4)
            val tagB64 = Base64.getEncoder().withoutPadding().encodeToString(tagBytes)
            val mlkemHex = extractMlKem768PubKeyFromCert(cert)?.joinToString("") { "%02x".format(it) }
            out += DiscoveredPivSlot(
                serial = serial,
                slotByte = slot.value,
                slotName = slot.name,
                recipientTagB64 = tagB64,
                publicKeySec1Hex = uncompressed.joinToString("") { "%02x".format(it) },
                mlkem768PubKeyHex = mlkemHex,
            )
        }
        return out
    }

    /**
     * Execute a lockout-guarded PIV P-256 ECDH over an already-open [SmartCardConnection].
     */
    fun pivCalculateSecret(
        conn: SmartCardConnection,
        slotByte: Int,
        pin: CharArray,
        peerPublicKeySec1: ByteArray,
        allowLastAttempt: Boolean = false,
    ): ByteArray = pivCalculateSecret(PivSession(conn), slotByte, pin, peerPublicKeySec1, allowLastAttempt)

    /**
     * Execute a lockout-guarded PIV P-256 ECDH on an already-open [PivSession] so PIN
     * verification state is preserved for subsequent operations (e.g., reading Iris `0x5fc121`).
     */
    fun pivCalculateSecret(
        piv: PivSession,
        slotByte: Int,
        pin: CharArray,
        peerPublicKeySec1: ByteArray,
        allowLastAttempt: Boolean = false,
    ): ByteArray {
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

    /**
     * Transceive a raw ISO 7816-4 APDU against the OpenPGP applet (`gopass` `.gpg`).
     * Automatically chains extended-length APDUs (such as RSA-4096 `PSO: DECIPHER`) into
     * ISO 7816-4 short-APDU chunks if the phone's NFC controller lacks extended-length support.
     */
    fun openPgpTransceive(conn: SmartCardConnection, apdu: ByteArray): ByteArray {
        return try {
            if (isExtendedLengthApdu(apdu) && !conn.isExtendedLengthApduSupported) {
                val chunks = splitExtendedApduToChained(apdu)
                var lastResp = byteArrayOf()
                for ((idx, chunk) in chunks.withIndex()) {
                    lastResp = conn.sendAndReceive(chunk)
                    val isFinal = idx == chunks.lastIndex
                    if (!isFinal && (lastResp.size < 2 || lastResp[lastResp.size - 2] != 0x90.toByte() || lastResp[lastResp.size - 1] != 0x00.toByte())) {
                        return lastResp
                    }
                }
                lastResp
            } else {
                conn.sendAndReceive(apdu)
            }
        } catch (e: IOException) {
            throw IOException("NFC tag lost during OpenPGP command", e)
        }
    }

    companion object {
        private const val MAX_CHAINED_CHUNK_BYTES = 254
        const val PIV_HYBRID_PUBKEY_EXTENSION_OID = "1.3.6.1.4.1.64829.3.1"
        private const val MLKEM768_EK_LEN = 1184
        private val MLKEM768_SPKI_PREFIX = byteArrayOf(
            0x30, 0x82.toByte(), 0x04, 0xB2.toByte(),
            0x30, 0x0B, 0x06, 0x09,
            0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
            0x03, 0x82.toByte(), 0x04, 0xA1.toByte(), 0x00,
        )

        /**
         * Extracts the raw 1184-byte ML-KEM-768 encapsulation key from the DER-wrapped value
         * returned by [X509Certificate.getExtensionValue] for OID `1.3.6.1.4.1.64829.3.1`.
         */
        fun extractMlKem768PubKeyFromExtensionValue(extValueDer: ByteArray): ByteArray? {
            if (extValueDer.size < 2 || extValueDer[0] != 0x04.toByte()) return null
            val firstLen = extValueDer[1].toInt() and 0xFF
            val (contentOffset, contentLen) = when {
                firstLen < 0x80 -> 2 to firstLen
                firstLen == 0x81 -> {
                    if (extValueDer.size < 3) return null
                    3 to (extValueDer[2].toInt() and 0xFF)
                }
                firstLen == 0x82 -> {
                    if (extValueDer.size < 4) return null
                    val len = ((extValueDer[2].toInt() and 0xFF) shl 8) or (extValueDer[3].toInt() and 0xFF)
                    4 to len
                }
                else -> return null
            }
            if (contentOffset + contentLen != extValueDer.size) return null
            val spki = extValueDer.copyOfRange(contentOffset, extValueDer.size)
            if (spki.size != MLKEM768_SPKI_PREFIX.size + MLKEM768_EK_LEN) return null
            for (i in MLKEM768_SPKI_PREFIX.indices) {
                if (spki[i] != MLKEM768_SPKI_PREFIX[i]) return null
            }
            return spki.copyOfRange(MLKEM768_SPKI_PREFIX.size, spki.size)
        }

        fun extractMlKem768PubKeyFromCert(cert: X509Certificate): ByteArray? {
            val extValue = cert.getExtensionValue(PIV_HYBRID_PUBKEY_EXTENSION_OID) ?: return null
            return extractMlKem768PubKeyFromExtensionValue(extValue)
        }

        fun isExtendedLengthApdu(apdu: ByteArray): Boolean =
            apdu.size > 261 && apdu.size >= 7 && apdu[4] == 0.toByte()

        /**
         * Splits an extended-length ISO 7816-4 Case 3/4 APDU (`CLA INS P1 P2 00 LcHi LcLo <data> [LeHi LeLo]`)
         * into chained short APDUs (`CLA | 0x10` for intermediate chunks, original `CLA` + `Le=0x00` for final).
         */
        fun splitExtendedApduToChained(apdu: ByteArray): List<ByteArray> {
            require(apdu.size >= 7 && apdu[4] == 0.toByte()) { "Not an extended-length APDU" }
            val cla = apdu[0].toInt() and 0xFF
            val ins = apdu[1]
            val p1 = apdu[2]
            val p2 = apdu[3]
            val lc = ((apdu[5].toInt() and 0xFF) shl 8) or (apdu[6].toInt() and 0xFF)
            require(apdu.size >= 7 + lc) { "Extended APDU shorter than Lc ($lc bytes)" }
            val hasLe = apdu.size > 7 + lc
            val data = apdu.copyOfRange(7, 7 + lc)

            if (data.isEmpty()) return listOf(apdu)

            val chunks = mutableListOf<ByteArray>()
            var offset = 0
            while (offset < data.size) {
                val remaining = data.size - offset
                val chunkLen = minOf(MAX_CHAINED_CHUNK_BYTES, remaining)
                val isLast = offset + chunkLen >= data.size
                val outCla = (if (isLast) cla else (cla or 0x10)).toByte()
                val extraLe = if (isLast && hasLe) 1 else 0
                val frame = ByteArray(5 + chunkLen + extraLe)
                frame[0] = outCla
                frame[1] = ins
                frame[2] = p1
                frame[3] = p2
                frame[4] = chunkLen.toByte()
                System.arraycopy(data, offset, frame, 5, chunkLen)
                if (extraLe == 1) {
                    frame[frame.lastIndex] = 0x00
                }
                chunks += frame
                offset += chunkLen
            }
            return chunks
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
