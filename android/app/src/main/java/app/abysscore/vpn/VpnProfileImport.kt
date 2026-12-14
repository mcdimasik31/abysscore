package app.abysscore.vpn

import org.amnezia.awg.config.BadConfigException
import org.amnezia.awg.config.Config
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.StringReader
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** Only fixed messages and enum metadata leave the importer; raw config errors can contain keys. */
class VpnProfileException(val code: String, message: String) : IllegalArgumentException(message)

object VpnProfileImport {
    const val MAX_BYTES = 65536
    fun failure(code: String): VpnProfileException = when (code) {
        "EMPTY" -> VpnProfileException(code, "Выбранный файл пуст.")
        "SIZE" -> VpnProfileException(code, "Профиль больше 64 КиБ. Выберите текстовый файл .conf.")
        "ENCODING" -> VpnProfileException(code, "Не удалось прочитать кодировку файла. Поддерживаются UTF-8 и UTF-16 с меткой BOM.")
        "FORMAT" -> VpnProfileException(code, "Нужен текстовый профиль AmneziaWG с секциями [Interface] и [Peer]. Ссылка vpn://, архив или экспорт .vpn сюда не подходят.")
        "PEER" -> VpnProfileException(code, "Нужен профиль ровно одного сервера с указанным Endpoint.")
        "ADDRESS_DNS" -> VpnProfileException(code, "В секции [Interface] должны быть Address и DNS.")
        "READ" -> VpnProfileException(code, "Не удалось прочитать файл. Сохраните его в «Загрузки» на телефоне и выберите снова.")
        "READ_PERMISSION" -> VpnProfileException(code, "Нет доступа к выбранному файлу. Скопируйте его в «Загрузки» на телефоне и выберите снова.")
        "STORAGE_KEY" -> VpnProfileException(code, "Android не смог зашифровать профиль в защищённом хранилище. Старый профиль сохранён.")
        "STORAGE_WRITE" -> VpnProfileException(code, "Не удалось записать профиль в хранилище приложения. Проверьте свободное место и повторите импорт.")
        else -> VpnProfileException("IMPORT", "Не удалось импортировать профиль. Повторите выбор файла.")
    }

    fun read(input: InputStream): String {
        try {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            while (out.size() <= MAX_BYTES) {
                val n = input.read(buffer, 0, minOf(buffer.size, MAX_BYTES + 1 - out.size()))
                if (n < 0) break
                if (n == 0) {
                    val one = input.read()
                    if (one < 0) break
                    out.write(one)
                } else out.write(buffer, 0, n)
            }
            return decode(out.toByteArray())
        } catch (_: IOException) { throw failure("READ") }
    }

    fun decode(bytes: ByteArray): String {
        if (bytes.size > MAX_BYTES) throw failure("SIZE")
        if (bytes.isEmpty()) throw failure("EMPTY")
        val prefix = bytes.take(3).map { it.toInt() and 255 }
        val (charset, skip) = when {
            prefix.take(3) == listOf(239, 187, 191) -> Charsets.UTF_8 to 3
            prefix.take(2) == listOf(255, 254) -> Charsets.UTF_16LE to 2
            prefix.take(2) == listOf(254, 255) -> Charsets.UTF_16BE to 2
            else -> Charsets.UTF_8 to 0
        }
        val text = try {
            charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes, skip, bytes.size - skip)).toString()
        } catch (_: CharacterCodingException) { throw failure("ENCODING") }
        if ('\u0000' in text) throw failure("ENCODING")
        return normalize(text)
    }

    fun normalize(text: String): String {
        val normalized = text.removePrefix("\uFEFF")
        if (normalized.isBlank()) throw failure("EMPTY")
        if (normalized.toByteArray(Charsets.UTF_8).size > MAX_BYTES) throw failure("SIZE")
        return normalized
    }

    fun parse(text: String): Config {
        val normalized = normalize(text)
        val start = normalized.trimStart()
        if (start.startsWith("vpn://", true) || start.startsWith("{") ||
            start.startsWith("PK\u0003\u0004") || start.startsWith("\u0060\u0060\u0060")) throw failure("FORMAT")
        val config = try {
            Config.parse(BufferedReader(StringReader(normalized)))
        } catch (error: BadConfigException) {
            val section = when (error.section) {
                BadConfigException.Section.INTERFACE -> "[Interface]"
                BadConfigException.Section.PEER -> "[Peer]"
                else -> "профиле"
            }
            val field = if (error.location == BadConfigException.Location.TOP_LEVEL) ""
                else " Параметр: " + error.location.getName() + "."
            val description = when (error.reason) {
                BadConfigException.Reason.INVALID_KEY -> "Некорректный ключ в $section."
                BadConfigException.Reason.UNKNOWN_ATTRIBUTE -> "Неподдерживаемый параметр в $section."
                BadConfigException.Reason.MISSING_ATTRIBUTE -> "Не заполнен обязательный параметр в $section."
                BadConfigException.Reason.MISSING_SECTION -> "В профиле отсутствует обязательная секция."
                BadConfigException.Reason.UNKNOWN_SECTION -> "Неизвестная секция или неверный формат профиля."
                else -> "Некорректный параметр в $section."
            }
            // Never expose error.text, error.message, its cause or the profile contents.
            throw VpnProfileException("CONFIG_" + error.section.toString() + "_" + error.location.toString() + "_" + error.reason.toString(), description + field)
        } catch (_: IllegalArgumentException) { throw failure("FORMAT") }
        if (config.peers.size != 1 || !config.peers[0].endpoint.isPresent) throw failure("PEER")
        if (config.getInterface().addresses.isEmpty() || config.getInterface().dnsServers.isEmpty()) throw failure("ADDRESS_DNS")
        return config
    }

    fun message(error: Throwable): String {
        val safe = error as? VpnProfileException ?: failure("IMPORT")
        return safe.message + "\nКод: " + safe.code
    }
}
