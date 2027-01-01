"""Translate desktop labels. Never change a rule, service response or persisted name."""

import json
import re


def selected(preference, system):
    """Keep the original language for C/POSIX and Russian desktops."""
    if preference in ("ru", "en"):
        return preference
    return "ru" if re.split(r"[_.@-]", system.lower())[0] in ("ru", "c", "posix", "") else "en"


class DesktopTranslator:
    """One read-only catalog per window. Translate only when a label is bound."""

    def __init__(self, catalog, preference, system):
        self.words = json.loads(catalog)
        self.system = system
        self.set_language(preference)

    def set_language(self, preference):
        self.english = selected(preference, self.system) == "en"

    def caption(self, source, *, depth=0):
        # Data in notifications can contain punctuation from a desktop name.
        # Even a malformed input must not grow the stack or stall the UI.
        if not self.english or not source or depth > 5 or len(source) > 8192:
            return source
        return self.words.get(source) or self._formatted(source, depth)

    def _formatted(self, source, depth):
        # Only called on presentation fields, after validating the original RPC
        # response. Never pass paths, app names, configuration or raw logs here.
        if not re.search("[а-яА-ЯёЁ]", source):
            return source
        words = self.words

        def segment(text):
            return self.caption(text, depth=depth + 1)

        # Paths, versions and torrent client names are literal values.
        for prefix in PREFIXES:
            if source.startswith(prefix):
                tail = source[len(prefix):]
                if prefix == "Установлена версия ":
                    version, sep, warning = tail.partition(". ")
                    return words[prefix] + version + sep + words.get(warning, warning)
                return words[prefix] + (words.get(tail, tail) if prefix in ERRORS else tail)
        if m := re.fullmatch(r"([\d ]+) пакет(?:а|ов)?  ·  ([\d ]+) Б", source):
            unit = "packet" if m[1] == "1" else "packets"
            return f"{m[1]} {unit}  ·  {m[2]} B".replace(" ", ",")
        if m := re.fullmatch(r"(\d\d)\.(\d\d)\.(\d{4}) в (\d\d:\d\d:\d\d)", source):
            return f"{m[3]}-{m[2]}-{m[1]} at {m[4]}"
        if m := re.fullmatch(r"(Нет ответов|[\d,]+ мс)  ·  потери ([\d,]+)%", source):
            return segment(m[1]) + f"  ·  {m[2].replace(',', '.')}% loss"
        if m := re.fullmatch(r"([\d,]+) (мс|(?:[КМГ]и)?Б/с)", source):
            return m[1].replace(",", ".") + " " + words.get(m[2], "ms")
        if m := re.fullmatch(r"(TLS [\d.]+ · \d+) мс( · резерв(?: с фильтром)?)?", source):
            return m[1] + " ms" + words.get(m[2], "")
        if m := re.fullmatch(r"Напрямую ↓(\S+ \S+) ↑(\S+ \S+)   ·   VPN ↓(\S+ \S+) ↑(\S+ \S+)", source):
            return words["Напрямую ↓{} ↑{}   ·   VPN ↓{} ↑{}"].format(*map(segment, m.groups()))
        if m := re.fullmatch(r"(\d+) из (\d+)", source):
            return f"{m[1]} of {m[2]}"
        if m := re.fullmatch(r"(Основной процесс|Сетевой процесс) \(PID (\d+)\) вне группы NoVPN\. (.+)", source):
            return words["{} (PID {}) вне группы NoVPN. "].format(words[m[1]], m[2]) + segment(m[3])
        if " · " in source:
            pos = max(source.rfind(mark) for mark in BROWSER_ALERTS)
            if pos > 0:
                identity = source[:pos]
                if identity.endswith(UNKNOWN_ENGINE):
                    identity = identity.removesuffix(UNKNOWN_ENGINE) + words[UNKNOWN_ENGINE]
                return identity + ". " + segment(source[pos + 2:])
        if source.endswith(LAUNCH_HINT):
            # A shipped alert is one or two sentences. Leave everything before
            # it untouched, including a game title with embedded full stops.
            parts = source.removesuffix(LAUNCH_HINT).rsplit(". ", 2)
            for i in range(1, len(parts)):
                issue = ". ".join(parts[i:])
                if issue in words:
                    return words[LAUNCH].format(". ".join(parts[:i]), words[issue])
        if " запущена " in source:
            game, _, mode = source.rpartition(" запущена ")
            for key in ("напрямую", "по настройкам системы"):
                if mode == key + ". Режим отличается от правила. Проверьте параметры запуска игры.":
                    return words[LEGACY_LAUNCH].format(game, words[key])
        if m := re.fullmatch(r"Привязка TCP и UDP подтверждена\. Адаптер (\S+)\. (.+)\. Пакеты не отправлялись\.", source):
            return words[BINDING].format(device=m[1], label=words.get(m[2], m[2]))
        if source.startswith("HEAD — "):
            first, _, hint = source.partition(". ")
            if ", GET — " in first:
                head, _, get = first[7:].partition(", GET — ")
                first = "HEAD — " + words.get(head, head) + ", GET — " + words.get(get, get)
            else:
                first = "HEAD — " + words.get(first[7:], first[7:])
            if hint.startswith("GET не отправлен. "):
                result = hint.removeprefix("GET не отправлен. ").removesuffix(".")
                return first + ". No GET sent. " + words.get(result, result) + "."
            if hint:
                return first + ". " + words.get(hint, hint)
        for suffix in SUFFIXES:
            if source.endswith(suffix):
                return segment(source[:-len(suffix)]) + words[suffix]
        # Interpolate only fixed, shipped formats. The matching code uses literal
        # separators, not regular expressions derived from files or user input.
        for template, chunks in FORMATS:
            if source.startswith(chunks[0]) and source.endswith(chunks[-1]):
                value = source[len(chunks[0]):len(source) - len(chunks[-1])]
                values = []
                for sep in chunks[1:-1]:
                    field, found, value = value.partition(sep)
                    if not found:
                        break
                    values.append(field)
                else:
                    values.append(value)
                    if template in EMBEDDED:
                        values = [words.get(s, s) for s in values]
                    return words[template].format(*values)
        # A compound diagnostic often joins a result and a separate hint.
        for split in (". ", "  ·  ", " · "):
            parts = source.split(split)
            if len(parts) > 1:
                def part(s, last):
                    end = "." if split == ". " and not last else ""
                    return words.get(s + end, words.get(s, s) + end)
                return (" " if split == ". " else split).join(
                    part(s, i == len(parts) - 1) for i, s in enumerate(parts)
                )
        return source


UNKNOWN_ENGINE = "Версия движка неизвестна"
BROWSER_ALERTS = (". Основной процесс (PID ", ". Сетевой процесс (PID ", ". Часть трафика группы прошла через туннель ")
LAUNCH_HINT = " Подробности в разделе «Активность» → «Запуски Steam»."
LAUNCH = "{}. {}" + LAUNCH_HINT
LEGACY_LAUNCH = "{} запущена {}. Режим отличается от правила. Проверьте параметры запуска игры."
BINDING = "Привязка TCP и UDP подтверждена. Адаптер {device}. {label}. Пакеты не отправлялись."
ERRORS = ("Не удалось применить настройки. ", "Системная операция не завершена. ", "Проверка привязки не пройдена. ")
PREFIXES = ERRORS + (
    "SO_MARK · ожидается ", "Копия сохранена в ",
    "Торренты · ", "Повреждённые профили сохранены в ",
    "Проверьте каталог. Ссылки не обрабатываются — ", "Проверьте права каталога ",
    "Необычный тип или размер файла — ", "Проверьте владельца и права — ",
    "Менеджер обновлён до ", "Установлена версия ", "Доступно обновление NoVPN ",
)
SUFFIXES = (
    " · порт 53", "  ·  DNS системы",
    " Полностью закройте приложение, включая трей, и запустите через NoVPN.",
    " Файлы сверены по локальному списку. Для восстановления откройте переносной менеджер из полного подписанного ZIP этой же версии.",
    " Счётчики не подтвердили интерфейс проверки.",
)
EMBEDDED = (
    "{}   ·   NoVPN — {}   ·   Система — {}",
    "{} · {}. Подробности приведены ниже.",
    "{}. Доступность самого сервера не подтверждена.",
    "HEAD — {}. GET не отправлен. {}.",
    "Нет подписи доверенного издателя для {}.", "Некорректный файл подписи {}.",
    "Подпись {} не подтверждена.",
)
FORMATS = tuple((s, s.split("{}")) for s in EMBEDDED + (
    "Политика IPv{}", "Таблица {}, приоритеты {}–{}",
    "Приложений: {}   ·   Игр: {}", "Правил: {}   ·   Профилей: {}",
    "Ещё предупреждений о запуске Steam — {}.",
    "Часть трафика группы прошла через туннель {}. Для прямого доступа выбран {}.",
    "Строгих правил по файлу — {}. Проверены привязка к адаптеру и фильтры DNS в ядре.",
    "Неправильные права в сборке — {}", "Необычный тип файла. Проверьте {}",
    "Файл изменился. Обновите список — {}", "Файлы {} восстановлены. Повторная проверка пройдена.",
    "В {} ещё нет списка файлов для проверки. Эта функция доступна с NoVPN 2.3.",
    "Нет исходного ярлыка {}. Файл оставлен без изменений.",
    "Ярлык {} изменён после настройки. Сверьте его с оригиналом.",
    "Сохранена старая копия {}. Проверьте её перед заменой.",
    "Ярлык {} исчез. Обновите список.", "Не найден файл {}.",
    "Неизвестный формат файла {}. Правила не изменены.",
    "Проверьте NOVPN_{}. Для шифрования DNS нужна маркировка BPF.",
))
