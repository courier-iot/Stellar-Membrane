package com.stellar.membrane

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

data class AppInfo(
    val pkg: String,
    val label: String,
    val system: Boolean,
    val installer: String?,
    val sensitive: List<String>,
    val apkPath: String,
)

data class CheckItem(val severity: String, val title: String, val detail: String)

/** Read-only checks of this phone. Nothing here changes a setting. */
object PhoneCheck {

    val SENSITIVE = mapOf(
        "android.permission.READ_SMS" to "read texts",
        "android.permission.RECEIVE_SMS" to "intercept texts",
        "android.permission.SEND_SMS" to "send texts",
        "android.permission.READ_CALL_LOG" to "read call log",
        "android.permission.RECORD_AUDIO" to "microphone",
        "android.permission.CAMERA" to "camera",
        "android.permission.ACCESS_FINE_LOCATION" to "precise location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "background location",
        "android.permission.READ_CONTACTS" to "contacts",
    )

    private val STORES = setOf("com.android.vending", "org.fdroid.fdroid", "com.aurora.store",
        "com.sec.android.app.samsungapps", "com.amazon.venezia", "com.huawei.appmarket")

    private fun secure(ctx: Context, key: String): String =
        runCatching { Settings.Secure.getString(ctx.contentResolver, key) }.getOrNull() ?: ""

    private fun global(ctx: Context, key: String): Int =
        runCatching { Settings.Global.getInt(ctx.contentResolver, key, 0) }.getOrDefault(0)

    fun rooted(): Boolean = listOf("/system/xbin/su", "/system/bin/su", "/sbin/su", "/su/bin/su",
        "/data/adb/magisk", "/system/app/Superuser.apk").any { runCatching { File(it).exists() }.getOrDefault(false) }

    @Suppress("DEPRECATION")
    fun apps(ctx: Context): List<AppInfo> {
        val pm = ctx.packageManager
        val list: List<PackageInfo> = if (Build.VERSION.SDK_INT >= 33)
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        else pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        return list.mapNotNull { p ->
            val ai = p.applicationInfo ?: return@mapNotNull null
            val system = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            val granted = mutableListOf<String>()
            val req = p.requestedPermissions
            val flags = p.requestedPermissionsFlags
            if (req != null && flags != null) {
                for (i in req.indices) {
                    if ((flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0 && SENSITIVE.containsKey(req[i])) {
                        granted.add(req[i])
                    }
                }
            }
            val installer = runCatching {
                if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(p.packageName).installingPackageName
                else pm.getInstallerPackageName(p.packageName)
            }.getOrNull()
            AppInfo(p.packageName, ai.loadLabel(pm).toString(), system, installer, granted, ai.sourceDir ?: "")
        }.sortedWith(compareBy({ it.system }, { -it.sensitive.size }, { it.label.lowercase() }))
    }

    fun isStore(installer: String?) = installer != null && installer in STORES

    /** The report the hub turns into findings. */
    fun report(ctx: Context): JSONObject {
        val km = ctx.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val a11y = secure(ctx, "enabled_accessibility_services").split(':').filter { it.isNotBlank() }
        val notif = secure(ctx, "enabled_notification_listeners").split(':').filter { it.isNotBlank() }
            .filterNot { it.startsWith(ctx.packageName) }
        val admins = runCatching { dpm.activeAdmins?.map { it.flattenToShortString() } }.getOrNull() ?: emptyList()
        val apps = JSONArray()
        for (a in apps(ctx)) {
            apps.put(JSONObject().put("pkg", a.pkg).put("label", a.label).put("system", a.system)
                .put("installer", a.installer ?: "").put("perms", JSONArray(a.sensitive)))
        }
        return JSONObject()
            .put("agent_id", Prefs.agentId(ctx))
            .put("kind", "android")
            .put("hostname", "${Build.MANUFACTURER} ${Build.MODEL}")
            .put("platform", "Android")
            .put("android_version", Build.VERSION.RELEASE)
            .put("sdk", Build.VERSION.SDK_INT)
            .put("patch_level", Build.VERSION.SECURITY_PATCH)
            .put("device_secure", km.isDeviceSecure)
            .put("dev_options", global(ctx, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) == 1)
            .put("adb_enabled", global(ctx, Settings.Global.ADB_ENABLED) == 1)
            .put("rooted", rooted())
            .put("accessibility", JSONArray(a11y))
            .put("notification_listeners", JSONArray(notif))
            .put("device_admins", JSONArray(admins))
            .put("apps", apps)
    }

    /** The same checks, explained for the phone screen (works without a hub). */
    fun explain(r: JSONObject): List<CheckItem> {
        val out = mutableListOf<CheckItem>()
        if (!r.optBoolean("device_secure", true))
            out += CheckItem("high", "No screen lock", "Anyone holding the phone can open it. Set a PIN or password.")
        if (r.optBoolean("adb_enabled"))
            out += CheckItem("medium", "USB/wireless debugging is on", "Turn it off in Developer options when not in use.")
        if (r.optBoolean("rooted"))
            out += CheckItem("medium", "Phone appears rooted", "Root bypasses Android's sandbox. Keep it only if you set it up.")
        val patch = r.optString("patch_level")
        runCatching {
            val days = (System.currentTimeMillis() - java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US)
                .parse(patch)!!.time) / 86_400_000L
            if (days > 180) out += CheckItem(if (days > 365) "high" else "medium",
                "Security patch is $days days old", "Patch level $patch. Install system updates.")
        }
        val a11y = r.optJSONArray("accessibility") ?: JSONArray()
        for (i in 0 until a11y.length()) out += CheckItem("medium",
            "Accessibility access: ${a11y.getString(i).substringBefore('/')}",
            "Can read the screen and tap for you. Remove it unless you set it up on purpose.")
        val notif = r.optJSONArray("notification_listeners") ?: JSONArray()
        for (i in 0 until notif.length()) out += CheckItem("low",
            "Reads all notifications: ${notif.getString(i).substringBefore('/')}", "It can see message previews and codes.")
        val admins = r.optJSONArray("device_admins") ?: JSONArray()
        for (i in 0 until admins.length()) out += CheckItem("low",
            "Device admin: ${admins.getString(i).substringBefore('/')}", "Can lock/wipe the phone and resist uninstalling.")
        if (out.isEmpty()) out += CheckItem("info", "No problems found", "Screen lock, debugging, root and special access all look fine.")
        return out
    }
}
