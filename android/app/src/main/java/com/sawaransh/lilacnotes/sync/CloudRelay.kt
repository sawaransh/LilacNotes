package com.sawaransh.lilacnotes.sync

import org.json.JSONArray
import org.json.JSONObject
import java.net.URL
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection

internal val relayAddress = Regex("""https://[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]{1,5})?/api""")

private const val MAX_SNAPSHOT_BYTES = 12 * 1024 * 1024
private const val MAX_ITEM_BYTES = 4 * 1024 * 1024
private const val ITEM_BATCH = 100
private val UUID_REGEX = Regex("[a-fA-F0-9-]{36}")

internal class LibraryTooLarge : Exception("Library exceeds the 12 MiB limit. Your changes are still saved locally.")

internal data class ManifestEntry(val rev: Int, val deleted: Boolean)

internal fun deriveItemKey(keyHex: String, id: String): String =
    digest("$keyHex:$id".toByteArray(Charsets.UTF_8))

internal fun sealAesGcm(key: SecretKeySpec, data: ByteArray, maxBytes: Int): String {
    if (data.size > maxBytes) throw LibraryTooLarge()
    val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
    return Base64.getEncoder().encodeToString(nonce + cipher.doFinal(data))
}

internal fun openAesGcm(key: SecretKeySpec, box: String, maxBytes: Int): ByteArray {
    val bytes = Base64.getDecoder().decode(box)
    require(bytes.size in 28..(maxBytes + 28))
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 0, 12))
    return cipher.doFinal(bytes, 12, bytes.size - 12)
}

internal fun idsNeedingUpload(
    current: Map<String, ManifestEntry>,
    previous: Map<String, ManifestEntry>?
): Set<String> = current.filter { (id, entry) ->
    !entry.deleted && (previous == null || previous[id] != entry)
}.keys

internal class CloudRelay(private val config: JSONObject) {
    private val endpoint = config.getString("cloud")
    val server = URL(endpoint).authority
    private val keyHex: String
    private val key: SecretKeySpec

    init {
        require(endpoint.matches(relayAddress) && (URL(endpoint).port.let { it == -1 || it in 1..65535 }))
        val raw = config.getString("key")
        require(raw.matches(Regex("[a-f0-9]{64}")))
        keyHex = raw
        key = SecretKeySpec(raw.chunked(2).map { it.toInt(16).toByte() }.toByteArray(), "AES")
    }

    private fun sealJson(payload: JSONObject, maxBytes: Int): String =
        sealAesGcm(key, payload.toString().toByteArray(Charsets.UTF_8), maxBytes)

    private fun openJson(box: String, maxBytes: Int): JSONObject =
        JSONObject(String(openAesGcm(key, box, maxBytes), Charsets.UTF_8))

    private fun seal(notes: JSONArray): String =
        sealJson(JSONObject().put("schema", 1).put("notes", notes), MAX_SNAPSHOT_BYTES)

    private fun sealManifest(notes: JSONArray): String {
        val items = JSONObject()
        for (i in 0 until notes.length()) {
            val note = notes.getJSONObject(i)
            val id = note.getString("id")
            val rev = note.getInt("rev")
            require(id.matches(UUID_REGEX) && rev > 0)
            items.put(id, JSONObject().put("rev", rev).put("deleted", note.getBoolean("deleted")))
        }
        return sealJson(JSONObject().put("schema", 2).put("items", items), MAX_SNAPSHOT_BYTES)
    }

    private fun sealItem(note: JSONObject): String =
        sealJson(JSONObject().put("schema", 2).put("note", note), MAX_ITEM_BYTES)

    private fun openItem(box: String, expectedId: String, expectedRev: Int): JSONObject {
        val payload = openJson(box, MAX_ITEM_BYTES)
        require(payload.getInt("schema") == 2) { "Unsupported item format" }
        val note = payload.getJSONObject("note")
        require(
            note.getString("id") == expectedId &&
                note.getInt("rev") == expectedRev &&
                !note.getBoolean("deleted")
        ) { "Item does not match manifest" }
        return note
    }

    private sealed class RemoteState {
        data class V1(val notes: JSONArray) : RemoteState()
        data class V2(val items: Map<String, ManifestEntry>) : RemoteState()
    }

    private fun openState(box: String): RemoteState {
        val data = openJson(box, MAX_SNAPSHOT_BYTES)
        return when (data.getInt("schema")) {
            1 -> RemoteState.V1(data.getJSONArray("notes"))
            2 -> {
                val obj = data.getJSONObject("items")
                val out = LinkedHashMap<String, ManifestEntry>(obj.length())
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val id = keys.next()
                    require(id.matches(UUID_REGEX)) { "Invalid note ID in manifest" }
                    val meta = obj.getJSONObject(id)
                    val rev = meta.getInt("rev")
                    require(rev > 0) { "Invalid manifest revision" }
                    out[id] = ManifestEntry(rev, meta.getBoolean("deleted"))
                }
                RemoteState.V2(out)
            }
            else -> throw IllegalArgumentException("Unsupported cloud format")
        }
    }

    private sealed class RelayReply {
        data class Ok(val body: JSONObject) : RelayReply()
        data object Conflict : RelayReply()
        data object Unsupported : RelayReply()
    }

    private fun callRaw(payload: JSONObject): RelayReply {
        var lastError: Exception? = null
        val data = JSONObject(payload.toString())
            .put("token", config.getString("token"))
            .toString()
            .toByteArray(Charsets.UTF_8)
        repeat(3) { attempt ->
            val url = URL(endpoint).openConnection() as HttpsURLConnection
            try {
                url.instanceFollowRedirects = false
                url.connectTimeout = 10000
                url.readTimeout = 20000
                url.requestMethod = "POST"
                url.doOutput = true
                url.setRequestProperty("Content-Type", "application/json")
                url.setFixedLengthStreamingMode(data.size)
                url.outputStream.use { it.write(data) }
                val code = url.responseCode
                if (code == 409) return RelayReply.Conflict
                if (code == 400) return RelayReply.Unsupported
                if (code in listOf(429, 502, 503, 504) && attempt < 2) {
                    Thread.sleep(160L * (attempt + 1))
                    return@repeat
                }
                check(code == 200) { "Cloud sync failed ($code)" }
                return RelayReply.Ok(url.inputStream.readResponse())
            } catch (e: java.io.IOException) {
                lastError = e
                if (attempt < 2) Thread.sleep(160L * (attempt + 1))
            } finally {
                url.disconnect()
            }
        }
        throw lastError ?: java.io.IOException("Cloud sync failed")
    }

    private fun call(action: String, version: String?, box: String? = null): JSONObject? {
        val body = JSONObject().put("action", action)
        if (version != null) body.put("version", version)
        if (box != null) body.put("box", box)
        return when (val reply = callRaw(body)) {
            is RelayReply.Ok -> reply.body
            RelayReply.Conflict -> null
            RelayReply.Unsupported -> error("Cloud sync failed (400)")
        }
    }

    private fun getItemsBatched(keys: List<String>): Map<String, String> {
        if (keys.isEmpty()) return emptyMap()
        val out = HashMap<String, String>(keys.size)
        for (chunk in keys.chunked(ITEM_BATCH)) {
            val ids = JSONArray()
            chunk.forEach { ids.put(it) }
            val reply = when (val r = callRaw(JSONObject().put("action", "get_items").put("ids", ids))) {
                is RelayReply.Ok -> r.body
                RelayReply.Conflict -> error("Unexpected conflict on get_items")
                RelayReply.Unsupported -> error("Cloud sync failed (400)")
            }
            val items = reply.getJSONObject("items")
            val iter = items.keys()
            while (iter.hasNext()) {
                val k = iter.next()
                val v = items.optString(k, "")
                if (v.isNotEmpty()) out[k] = v
            }
        }
        return out
    }

    private fun putItemsBatched(notes: List<JSONObject>): Boolean {
        if (notes.isEmpty()) return true
        for (chunk in notes.chunked(ITEM_BATCH)) {
            val items = JSONObject()
            for (note in chunk) {
                val id = note.getString("id")
                items.put(deriveItemKey(keyHex, id), sealItem(note))
            }
            when (callRaw(JSONObject().put("action", "put_items").put("items", items))) {
                is RelayReply.Ok -> Unit
                RelayReply.Unsupported -> return false
                RelayReply.Conflict -> error("Unexpected conflict on put_items")
            }
        }
        return true
    }

    fun exchange(
        payload: JSONObject,
        previous: String?,
        validate: (JSONArray) -> Unit,
        cachedNote: (String, Int) -> JSONObject? = { _, _ -> null }
    ): JSONObject {
        val changes = payload.getJSONArray("changes")
        repeat(8) { attempt ->
            val remote = call("read", if (changes.length() == 0) previous else null) ?: run {
                Thread.sleep(80L * (attempt + 1))
                return@repeat
            }
            require(remote.getString("version").matches(Regex("[0-9a-f]{32}")))
            if (!remote.has("box")) {
                require(changes.length() == 0 && previous != null && remote.getString("version") == previous)
                return remote
            }
            val state = openState(remote.getString("box"))
            val (notes, prevManifest) = when (state) {
                is RemoteState.V1 -> state.notes to null
                is RemoteState.V2 -> {
                    val missing = mutableListOf<Triple<String, Int, String>>()
                    val resolved = LinkedHashMap<String, JSONObject>(state.items.size)
                    for ((id, entry) in state.items) {
                        if (entry.deleted) {
                            resolved[id] = JSONObject()
                                .put("id", id)
                                .put("rev", entry.rev)
                                .put("deleted", true)
                                .put("title", "")
                                .put("body", "")
                                .put("pinned", false)
                                .put("created", 0)
                                .put("modified", 0)
                                .put("rank", 0)
                                .put("reviews", JSONArray())
                        } else {
                            val cached = cachedNote(id, entry.rev)
                            if (cached != null) {
                                resolved[id] = JSONObject(cached.toString())
                            } else {
                                missing.add(Triple(id, entry.rev, deriveItemKey(keyHex, id)))
                            }
                        }
                    }
                    if (missing.isNotEmpty()) {
                        val boxes = getItemsBatched(missing.map { it.third })
                        for ((id, rev, itemKey) in missing) {
                            val box = boxes[itemKey] ?: error("Missing remote note item")
                            resolved[id] = openItem(box, id, rev)
                        }
                    }
                    val arr = JSONArray()
                    resolved.values.forEach { arr.put(it) }
                    arr to state.items
                }
            }
            validate(notes)
            val result = if (mergeChanges(notes, changes)) {
                val currentMeta = HashMap<String, ManifestEntry>(notes.length())
                val byId = HashMap<String, JSONObject>(notes.length())
                for (i in 0 until notes.length()) {
                    val n = notes.getJSONObject(i)
                    val id = n.getString("id")
                    currentMeta[id] = ManifestEntry(n.getInt("rev"), n.getBoolean("deleted"))
                    byId[id] = n
                }
                val toUpload = idsNeedingUpload(currentMeta, prevManifest).mapNotNull { byId[it] }
                val nextBox = if (putItemsBatched(toUpload)) sealManifest(notes) else seal(notes)
                call("write", remote.getString("version"), nextBox) ?: run {
                    val jitter = (java.util.concurrent.ThreadLocalRandom.current().nextLong(90)) + 60L * (attempt + 1)
                    Thread.sleep(jitter)
                    return@repeat
                }
            } else {
                remote
            }
            require(result.getString("version").matches(Regex("[0-9a-f]{32}")))
            return JSONObject().put("notes", notes).put("version", result.getString("version"))
        }
        error("Cloud library busy")
    }
}
