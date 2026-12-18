package com.stellar.membrane

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.telephony.CellInfo
import android.telephony.CellInfoCdma
import android.telephony.CellInfoGsm
import android.telephony.CellInfoLte
import android.telephony.CellInfoNr
import android.telephony.CellInfoWcdma
import android.telephony.CellIdentityNr
import android.telephony.CellSignalStrengthNr
import android.telephony.TelephonyManager
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject

/**
 * Passive wardriving: listens to Wi-Fi beacons, Bluetooth adverts and cell broadcasts and logs them with
 * GPS position to a WiGLE CSV. Never connects to anything. GPS only (no Google location services).
 */
@SuppressLint("MissingPermission") // permissions are requested by the screen before the service starts
class WardriveService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var csv: WigleCsv? = null
    private var wake: PowerManager.WakeLock? = null
    private lateinit var wifi: WifiManager
    private var bleCb: ScanCallback? = null
    private var lastLoc: Location? = null
    private val lastLogged = HashMap<String, Location>()   // id -> where we last wrote it
    private val seen = HashMap<String, Seen>()
    private var exclude = setOf<String>()
    private var zones = listOf<Zone>()
    private var myNets = listOf<MyNet>()
    private val warnedTwins = HashSet<String>()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopSelf(); return START_NOT_STICKY }
        if (WardriveState.running.value) return START_STICKY
        startForegroundNow()
        begin()
        return START_STICKY
    }

    private fun startForegroundNow() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Wardriving", NotificationManager.IMPORTANCE_LOW))
        val n = notification("Starting…")
        if (Build.VERSION.SDK_INT >= 29) startForeground(NOTE_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION)
        else startForeground(NOTE_ID, n)
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(this, 1, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 2, Intent(this, WardriveService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_menu_mylocation)
            .setContentTitle("Stellar Membrane · wardriving")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(open)
            .addAction(0, "Stop", stop)
            .build()
    }

    private fun begin() {
        val ctx = this
        exclude = WardrivePrefs.exclude(ctx).map { it.lowercase() }.toSet()
        zones = WardrivePrefs.zones(ctx)
        myNets = WardrivePrefs.myNets(ctx)
        Trackers.reset()
        WardriveState.recent.clear(); WardriveState.warnings.clear()
        WardriveState.stats.value = Stats(); WardriveState.distanceM.value = 0.0
        val file = WigleCsv.newFile(ctx)
        csv = WigleCsv(file, BuildConfigVersion.name(ctx))
        WardriveState.sessionFile.value = file
        WardriveState.rows.value = 0
        WardriveState.running.value = true
        WardriveState.status.value = "Waiting for GPS fix…"

        wake = (getSystemService(POWER_SERVICE) as PowerManager)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "membrane:wardrive").apply { acquire(12 * 60 * 60 * 1000L) }

        // GPS
        val lm = getSystemService(LOCATION_SERVICE) as LocationManager
        runCatching { lm.requestLocationUpdates(LocationManager.GPS_PROVIDER, 1000L, 0f, gpsListener, Looper.getMainLooper()) }
            .onFailure { WardriveState.status.value = "GPS unavailable: ${it.message}" }

        // Wi-Fi
        wifi = applicationContext.getSystemService(WIFI_SERVICE) as WifiManager
        registerReceiver(wifiRx, IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION))
        scope.launch {
            while (isActive) {
                @Suppress("DEPRECATION") runCatching { wifi.startScan() }
                delay(WardrivePrefs.wifiIntervalS(ctx) * 1000L)
            }
        }

        // Bluetooth
        val bt = (getSystemService(BLUETOOTH_SERVICE) as BluetoothManager).adapter
        if (bt != null && bt.isEnabled) {
            if (WardrivePrefs.scanBle(ctx)) startBle(bt)
            if (WardrivePrefs.scanClassic(ctx)) {
                registerReceiver(btRx, IntentFilter(BluetoothDevice.ACTION_FOUND))
                scope.launch { while (isActive) { runCatching { if (!bt.isDiscovering) bt.startDiscovery() }; delay(30_000) } }
            }
        }

        // Cells
        if (WardrivePrefs.scanCells(ctx)) {
            val tm = getSystemService(TELEPHONY_SERVICE) as TelephonyManager
            scope.launch { while (isActive) { runCatching { cells(tm) }; delay(10_000) } }
        }

        // Notification refresh
        scope.launch {
            while (isActive) {
                delay(5000)
                val st = WardriveState.stats.value
                getSystemService(NotificationManager::class.java).notify(NOTE_ID,
                    notification("${st.wifi} Wi-Fi · ${st.ble + st.bt} BT · ${st.cells} cells · ${WardriveState.rows.value} rows"))
            }
        }
    }

    /* ---------- location ---------- */

    private val gpsListener = object : LocationListener {
        override fun onLocationChanged(loc: Location) {
            lastLoc?.let { WardriveState.distanceM.value += it.distanceTo(loc) }
            lastLoc = loc
            WardriveState.gps.value = loc
            val res = FloatArray(1)
            val zone = zones.firstOrNull { z ->
                Location.distanceBetween(z.lat, z.lon, loc.latitude, loc.longitude, res); res[0] <= z.radiusM
            }
            WardriveState.inZone.value = zone?.name
            WardriveState.status.value = if (zone != null) "Paused inside privacy zone “${zone.name}”"
                else "Logging · GPS ±${loc.accuracy.toInt()} m"
        }
        @Deprecated("Deprecated in Java")
        override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) {}
        override fun onProviderEnabled(provider: String) {}
        override fun onProviderDisabled(provider: String) { WardriveState.status.value = "GPS is turned off" }
    }

    /* ---------- recording ---------- */

    @Synchronized
    private fun record(s: Sighting) {
        if (s.id.lowercase() in exclude || s.name.lowercase() in exclude) return
        if (s.kind == Kind.WIFI && optedOut(s.name)) return
        val loc = lastLoc
        synchronized(seen) {
            val key = s.kind.name + s.id
            val cur = seen[key]
            val isNew = cur == null
            val ll = loc?.latitude ?: 0.0
            val lo = loc?.longitude ?: 0.0
            if (cur == null) {
                seen[key] = Seen(s, s.rssi, s.rssi, ll, lo, 1, System.currentTimeMillis())
            } else {
                cur.lastRssi = s.rssi; cur.count++; cur.lastTs = System.currentTimeMillis()
                if (s.rssi > cur.bestRssi && loc != null) { cur.bestRssi = s.rssi; cur.lat = ll; cur.lon = lo }
            }
            if (isNew) bumpStats(s)
            WardriveState.recent.removeAll { it.s.kind == s.kind && it.s.id == s.id }
            WardriveState.recent.add(0, seen[key]!!)
            while (WardriveState.recent.size > 300) WardriveState.recent.removeAt(WardriveState.recent.size - 1)
        }
        checkSecurity(s, loc)
        if (loc == null || WardriveState.inZone.value != null) return
        if ((s.kind == Kind.BLE || s.kind == Kind.BT) && !WardrivePrefs.logBt(this)) return
        // Log again only after moving 25 m, so WiGLE gets a trail without flooding the file
        val prev = lastLogged[s.kind.name + s.id]
        if (prev == null || prev.distanceTo(loc) >= 25f) {
            csv?.write(s, loc)
            lastLogged[s.kind.name + s.id] = loc
            WardriveState.rows.value = csv?.rows ?: 0
        }
    }

    private fun bumpStats(s: Sighting) {
        val st = WardriveState.stats.value
        WardriveState.stats.value = when (s.kind) {
            Kind.WIFI -> when (WifiMath.rank(s.auth)) {
                0 -> st.copy(wifi = st.wifi + 1, open = st.open + 1)
                1 -> st.copy(wifi = st.wifi + 1, wep = st.wep + 1)
                2 -> st.copy(wifi = st.wifi + 1, wpa = st.wpa + 1)
                3 -> st.copy(wifi = st.wifi + 1, wpa2 = st.wpa2 + 1)
                else -> st.copy(wifi = st.wifi + 1, wpa3 = st.wpa3 + 1)
            }
            Kind.BLE -> st.copy(ble = st.ble + 1, trackers = st.trackers + if (s.tracker != null) 1 else 0)
            Kind.BT -> st.copy(bt = st.bt + 1)
            else -> st.copy(cells = st.cells + 1)
        }
    }

    private fun checkSecurity(s: Sighting, loc: Location?) {
        // Evil twin: someone else's access point using the name of one of your networks
        if (s.kind == Kind.WIFI) {
            val mine = myNets.firstOrNull { it.ssid == s.name } ?: return
            val bssid = s.id.lowercase()
            if (bssid in mine.bssids.map { it.lowercase() } || bssid in warnedTwins) return
            warnedTwins.add(bssid)
            val weaker = WifiMath.rank(s.auth) < mine.securityRank
            val title = if (weaker) "Possible evil twin of “${s.name}” with weaker security"
                        else "Unknown access point using your network name “${s.name}”"
            val detail = "BSSID ${s.id} · ${WifiMath.rankName(WifiMath.rank(s.auth))} · ${WifiMath.band(s.frequency)} ch ${s.channel} · ${s.rssi} dBm. " +
                "If it's a new router or mesh node of yours, tap it in the list and mark it as yours."
            warn(if (weaker) "high" else "medium", title, detail)
        }
        // Item trackers moving with you
        if (s.tracker != null && loc != null && Trackers.observe(s.id, s.tracker, loc)) {
            warn("high", "A ${s.tracker} seems to be travelling with you",
                "Seen at several places over 10+ minutes and 500+ m (address ${s.id}). " +
                    "If it isn't yours or a companion's, check your bag, coat and car.")
        }
    }

    private fun warn(level: String, title: String, detail: String) {
        WardriveState.warnings.add(0, "[$level] $title")
        AlertWorker.notify(this, (title.hashCode() and 0x7fff), level, title, detail)
        scope.launch {
            runCatching {
                HubClient(this@WardriveService).send("/api/wardrive/event",
                    JSONObject().put("level", level).put("title", title).put("detail", detail))
            }
        }
    }

    /* ---------- Wi-Fi ---------- */

    private val wifiRx = object : BroadcastReceiver() {
        override fun onReceive(c: Context?, i: Intent?) {
            val results = runCatching { wifi.scanResults }.getOrNull() ?: return
            val ch = HashMap<Int, Int>()
            for (r in results) {
                @Suppress("DEPRECATION") val ssid = r.SSID ?: ""
                val channel = WifiMath.channel(r.frequency)
                val band = if (r.frequency < 3000) 2 else if (r.frequency < 5925) 5 else 6
                ch[band * 1000 + channel] = (ch[band * 1000 + channel] ?: 0) + 1
                record(Sighting(Kind.WIFI, r.BSSID ?: continue, ssid, r.capabilities ?: "", channel, r.frequency, r.level))
            }
            WardriveState.channels.value = ch
        }
    }

    /* ---------- Bluetooth ---------- */

    private fun startBle(bt: BluetoothAdapter) {
        val scanner = bt.bluetoothLeScanner ?: return
        val cb = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, r: ScanResult) = ble(r)
            override fun onBatchScanResults(results: MutableList<ScanResult>) = results.forEach { ble(it) }
        }
        bleCb = cb
        runCatching {
            scanner.startScan(null, ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), cb)
        }
    }

    private fun ble(r: ScanResult) {
        val rec = r.scanRecord
        val mfg = HashMap<Int, ByteArray>()
        rec?.manufacturerSpecificData?.let { sa -> for (i in 0 until sa.size()) mfg[sa.keyAt(i)] = sa.valueAt(i) }
        val services = rec?.serviceUuids?.map { it.uuid.toString().lowercase() } ?: emptyList()
        val tracker = Trackers.identify(mfg, services)
        val name = rec?.deviceName ?: runCatching { r.device.name }.getOrNull() ?: ""
        record(Sighting(Kind.BLE, r.device.address, tracker?.let { "[$it] $name".trim() } ?: name,
            "Misc [LE]", 0, 0, r.rssi, mfgrId = mfg.keys.firstOrNull() ?: -1, tracker = tracker))
    }

    private val btRx = object : BroadcastReceiver() {
        override fun onReceive(c: Context?, i: Intent?) {
            if (i?.action != BluetoothDevice.ACTION_FOUND) return
            @Suppress("DEPRECATION") val d: BluetoothDevice = i.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE) ?: return
            val rssi = i.getShortExtra(BluetoothDevice.EXTRA_RSSI, Short.MIN_VALUE).toInt()
            val name = runCatching { d.name }.getOrNull() ?: ""
            val cls = runCatching { d.bluetoothClass?.majorDeviceClass?.toString() }.getOrNull() ?: ""
            record(Sighting(Kind.BT, d.address, name, "Misc [BT $cls]".trim(), 0, 0, rssi))
        }
    }

    /* ---------- cells ---------- */

    private fun cells(tm: TelephonyManager) {
        if (Build.VERSION.SDK_INT < 28) return   // mcc/mnc strings and operator names need Android 9+
        val iso = runCatching { tm.networkCountryIso }.getOrNull() ?: ""
        val list: List<CellInfo> = tm.allCellInfo ?: return
        for (ci in list) {
            val s: Sighting? = when (ci) {
                is CellInfoLte -> ci.cellIdentity.let { id ->
                    if (id.ci == Int.MAX_VALUE) null else Sighting(Kind.LTE, "${id.mccString}${id.mncString}_${id.tac}_${id.ci}",
                        id.operatorAlphaLong?.toString() ?: "", "LTE;$iso", id.earfcn, 0, ci.cellSignalStrength.dbm) }
                is CellInfoGsm -> ci.cellIdentity.let { id ->
                    if (id.cid == Int.MAX_VALUE) null else Sighting(Kind.GSM, "${id.mccString}${id.mncString}_${id.lac}_${id.cid}",
                        id.operatorAlphaLong?.toString() ?: "", "GSM;$iso", id.arfcn, 0, ci.cellSignalStrength.dbm) }
                is CellInfoWcdma -> ci.cellIdentity.let { id ->
                    if (id.cid == Int.MAX_VALUE) null else Sighting(Kind.WCDMA, "${id.mccString}${id.mncString}_${id.lac}_${id.cid}",
                        id.operatorAlphaLong?.toString() ?: "", "WCDMA;$iso", id.uarfcn, 0, ci.cellSignalStrength.dbm) }
                is CellInfoCdma -> ci.cellIdentity.let { id ->
                    Sighting(Kind.CDMA, "${id.systemId}_${id.networkId}_${id.basestationId}", id.operatorAlphaLong?.toString() ?: "",
                        "CDMA;$iso", 0, 0, ci.cellSignalStrength.dbm) }
                else -> if (Build.VERSION.SDK_INT >= 29 && ci is CellInfoNr) {
                    val id = ci.cellIdentity as CellIdentityNr
                    if (id.nci == Long.MAX_VALUE) null else Sighting(Kind.NR, "${id.mccString}${id.mncString}_${id.tac}_${id.nci}",
                        id.operatorAlphaLong?.toString() ?: "", "NR;$iso", id.nrarfcn, 0, (ci.cellSignalStrength as CellSignalStrengthNr).dbm)
                } else null
            }
            if (s != null) record(s)
        }
    }

    /* ---------- stop ---------- */

    override fun onDestroy() {
        scope.cancel()
        runCatching { (getSystemService(LOCATION_SERVICE) as LocationManager).removeUpdates(gpsListener) }
        runCatching { unregisterReceiver(wifiRx) }
        runCatching { unregisterReceiver(btRx) }
        runCatching {
            val bt = (getSystemService(BLUETOOTH_SERVICE) as BluetoothManager).adapter
            bleCb?.let { bt?.bluetoothLeScanner?.stopScan(it) }
            if (bt?.isDiscovering == true) bt.cancelDiscovery()
        }
        csv?.close()
        runCatching { wake?.release() }
        WardriveState.running.value = false
        WardriveState.status.value = "Stopped · saved ${WardriveState.rows.value} rows"
        super.onDestroy()
    }

    companion object {
        const val CHANNEL = "membrane_wardrive"
        const val NOTE_ID = 4242
        const val ACTION_STOP = "com.stellar.membrane.WARDRIVE_STOP"

        fun start(ctx: Context) {
            val i = Intent(ctx, WardriveService::class.java)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        }
        fun stop(ctx: Context) = ctx.startService(Intent(ctx, WardriveService::class.java).setAction(ACTION_STOP))
    }
}
