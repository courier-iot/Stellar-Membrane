package com.stellar.membrane

import android.Manifest
import android.annotation.SuppressLint
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/** Every 15 minutes: send this phone's check to the hub and show new medium+ alerts as notifications. */
class AlertWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val ctx = applicationContext
        val hub = HubClient(ctx)
        if (!hub.configured) return@withContext Result.success()
        runCatching {
            val res = hub.report(PhoneCheck.report(ctx))
            drainProbeTasks(ctx, hub, res.optJSONArray("tasks"))
        }
        val since = Prefs.lastAlertTs(ctx)
        val alerts = runCatching { hub.alerts(since).objects() }.getOrElse { return@withContext Result.retry() }
        var newest = since
        for (a in alerts.sortedBy { it.optDouble("ts") }) {
            newest = maxOf(newest, a.optDouble("ts"))
            if (since > 0 && a.optInt("acked") == 0 && a.optString("level") in setOf("medium", "high", "critical")) {
                notify(ctx, a.optInt("id"), a.optString("level"), a.optString("title"), a.optString("detail"))
            }
        }
        if (newest > since) Prefs.setLastAlertTs(ctx, newest)
        Result.success()
    }

    companion object {
        const val CHANNEL = "membrane_alerts"

        /** Run any probe tasks the hub queued for this phone (AI-driven or scheduled) and report back. */
        fun drainProbeTasks(ctx: Context, hub: HubClient, tasks: org.json.JSONArray?) {
            if (tasks == null) return
            for (i in 0 until tasks.length()) {
                val t = tasks.optJSONObject(i) ?: continue
                if (t.optString("type") != "probe") continue
                val (ok, summary, detail) = runCatching {
                    ProbeRunner.run(ctx, t.optString("probe"), t.optString("address"), t.optInt("owned") == 1,
                        t.optJSONObject("params") ?: org.json.JSONObject())
                }.getOrElse { Triple(false, "probe failed: ${it.message}", org.json.JSONObject()) }
                runCatching {
                    hub.reportProbe(org.json.JSONObject().put("run_id", t.optInt("run_id"))
                        .put("ok", ok).put("summary", summary).put("detail", detail))
                }
            }
        }

        fun schedule(ctx: Context) {
            val wm = WorkManager.getInstance(ctx)
            if (!Prefs.background(ctx) || !HubClient(ctx).configured) {
                wm.cancelUniqueWork("membrane")
                return
            }
            val req = PeriodicWorkRequestBuilder<AlertWorker>(15, TimeUnit.MINUTES)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            wm.enqueueUniquePeriodicWork("membrane", ExistingPeriodicWorkPolicy.UPDATE, req)
        }

        fun ensureChannel(ctx: Context) {
            if (Build.VERSION.SDK_INT >= 26) {
                val nm = ctx.getSystemService(NotificationManager::class.java)
                nm.createNotificationChannel(
                    NotificationChannel(CHANNEL, "Security alerts", NotificationManager.IMPORTANCE_HIGH)
                        .apply { description = "New devices, risky traffic and weaknesses found by your hub" })
            }
        }

        @SuppressLint("MissingPermission")
        fun notify(ctx: Context, id: Int, level: String, title: String, text: String) {
            ensureChannel(ctx)
            if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) return
            val open = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val n = NotificationCompat.Builder(ctx, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle("[${level.uppercase()}] $title")
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setContentIntent(open)
                .setAutoCancel(true)
                .setPriority(if (level == "medium") NotificationCompat.PRIORITY_DEFAULT else NotificationCompat.PRIORITY_HIGH)
                .build()
            NotificationManagerCompat.from(ctx).notify(10_000 + id, n)
        }
    }
}
