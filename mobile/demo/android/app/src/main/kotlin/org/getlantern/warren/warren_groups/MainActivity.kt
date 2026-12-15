package org.getlantern.warren.warren_groups

import android.os.Handler
import android.os.Looper
import groups.Client
import groups.Groups
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

// MainActivity bridges the Go binding (mobile/groups) to Dart: a method
// channel for calls, an event channel for its Listener. Calls block, so
// they run on a thread of their own, results posted back to the main one.
class MainActivity : FlutterActivity() {
    // The Client and its Listener's sink live as long as the process, not
    // the Activity: a recreated Activity (back at the root, the OS
    // reclaiming it) finds the Client still open, which still holds Dir.
    companion object {
        private val main = Handler(Looper.getMainLooper())
        private val calls = Executors.newCachedThreadPool()
        @Volatile private var client: Client? = null
        @Volatile private var sink: EventChannel.EventSink? = null
        // open and close, one at a time: two Activities (one recreated
        // while the other's open is under way) mustn't both open Dir.
        private val lifecycle = Any()
    }

    private var mySink: EventChannel.EventSink? = null // this Activity's engine's

    override fun onDestroy() {
        // Not the next Activity's: only this engine's sink, which dies with it.
        if (sink === mySink) sink = null
        mySink = null
        super.onDestroy()
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        MethodChannel(messenger, "warren/groups").setMethodCallHandler { call, result ->
            calls.execute {
                try {
                    val value = handle(call)
                    main.post { result.success(value) }
                } catch (e: Exception) {
                    val msg = e.message ?: e.toString()
                    main.post { result.error(Groups.errCode(msg), msg, null) }
                }
            }
        }
        EventChannel(messenger, "warren/groups/events").setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink) { sink = events; mySink = events }
            override fun onCancel(arguments: Any?) { if (sink === mySink) sink = null; mySink = null }
        })
    }

    private fun handle(call: MethodCall): Any? {
        fun s(key: String): String = call.argument<String>(key) ?: ""
        fun n(key: String): Long = (call.argument<Number>(key) ?: 0).toLong()
        if (call.method == "open") synchronized(lifecycle) {
            client?.let { return null } // already open: this Activity is a recreated one
            val opts = Groups.newOptions(s("dir"))
            opts.seeds = s("seeds")
            opts.community = s("community")
            client = Groups.open(opts) { kind, group, author, seq ->
                val event = mapOf("kind" to kind, "group" to group, "author" to author, "seq" to seq)
                main.post { sink?.success(event) }
            }
            return null
        }
        val c = client ?: throw Exception("closed: not open")
        return when (call.method) {
            "close" -> synchronized(lifecycle) { if (client === c) { client = null; c.close() }; null }
            "groups" -> c.groups()
            "loadErrors" -> c.loadErrors()
            "role" -> c.role()
            "portMapping" -> c.portMapping()
            "create" -> c.create(s("name"))
            "join" -> c.join(s("link"), s("name"))
            "invite" -> c.invite(s("group"), n("uses"), n("ttlSeconds"))
            "post" -> c.post(s("group"), s("text"))
            "share" -> c.share(s("group"), s("path"), s("meta")).let { mapOf("id" to it.getID(), "queued" to it.getQueued()) }
            "members" -> c.members(s("group"))
            "messages" -> c.messages(s("group"))
            "fetch" -> c.fetch(s("group"), s("author"), s("file"))
            "forget" -> { c.forget(s("group"), s("author"), s("file")); null }
            "sync" -> { c.sync(s("group")); null }
            "endRestore" -> { c.endRestore(s("group")); null }
            else -> throw Exception("invalid: no method ${call.method}")
        }
    }
}
