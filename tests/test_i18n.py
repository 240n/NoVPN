"""Language selection, catalog coverage, formatted status and data boundaries."""

import ast
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "gui"), str(ROOT / "lib")]
import i18n
import game_state
from library import Library


class DesktopLanguages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = (ROOT / "gui/en.json").read_bytes()
        cls.en = i18n.DesktopTranslator(cls.catalog, "en", "ru_RU")

    def test_system_and_explicit(self):
        for locale in ("ru_RU", "ru", "ru-RU", "ru_RU.UTF-8", "C.UTF-8", "POSIX"):
            self.assertEqual(i18n.selected("system", locale), "ru")
            self.assertEqual(i18n.selected("en", locale), "en")
        for locale in ("en_US", "de_DE", "nl_NL"):
            self.assertEqual(i18n.selected(None, locale), "en")
            self.assertEqual(i18n.selected("ru", locale), "ru")
        runtime = i18n.DesktopTranslator(self.catalog, "system", "ru_RU")
        self.assertEqual(runtime.caption("УДАЛИТЬ"), "УДАЛИТЬ")
        runtime.set_language("en")
        self.assertEqual(runtime.caption("УДАЛИТЬ"), "DELETE")
        runtime.set_language("system")
        self.assertEqual(runtime.caption("УДАЛИТЬ"), "УДАЛИТЬ")

    def test_preferences_preserved_and_checked(self):
        with tempfile.TemporaryDirectory() as root:
            db = Library(Path(root))
            db.preferences_set("language", "en")
            db.preferences_set("updates", True)
            self.assertEqual(db.preferences(), {"language": "en", "updates": True})
            for bad in (1, False, None, [], {}, "uk", "en_US", "../file"):
                with self.assertRaises(ValueError):
                    db.preferences_set("language", bad)
                self.assertEqual(db.preferences()["language"], "en")
                db.prefs.write_text(json.dumps({"language": bad, "updates": True}))
                self.assertEqual(db.preferences(), {"updates": True})
                db.preferences_set("language", "en")
            db.prefs.write_text("{")
            self.assertEqual(db.preferences(), {})

    def test_all_qml_labels_and_formats_have_translations(self):
        source = (ROOT / "gui/Main.qml").read_text()
        words = self.en.words
        literal = r'"(?:[^"\\\n]|\\.)*"'
        for number, line in enumerate(source.splitlines(), 1):
            for match in re.finditer(literal, line):
                text = ast.literal_eval(match[0])
                if re.search("[А-Яа-яЁё]", text):
                    self.assertTrue(line[:match.start()].endswith("win.caption("), number)
                    self.assertIn(text, words, number)
                    if text != "Русский":
                        self.assertNotRegex(words[text], "[А-Яа-яЁё]")
        for name in (*i18n.PREFIXES, *i18n.SUFFIXES, i18n.BINDING, i18n.LAUNCH,
                     i18n.LEGACY_LAUNCH, *(s for s, _ in i18n.FORMATS)):
            self.assertIn(name, words)
        for key, value in words.items():
            self.assertTrue(value.strip(), key)
            self.assertEqual(key.count("{}"), value.count("{}"), key)

    def test_dynamic_results(self):
        for source, expected in (
            ("Новый пользователь", "Новый пользователь"),
            ("Установлена версия v2.6.1. Сохраните правки и перезапустите NoVPN из меню.",
             "Installed version v2.6.1. Save your changes and restart NoVPN from the menu."),
            ("Копия сохранена в /home/user/Сеть.json", "Backup saved to /home/user/Сеть.json"),
            ("Торренты · Сеть", "Torrents · Сеть"),
            ("1 пакет  ·  1 024 Б", "1 packet  ·  1,024 B"),
            ("21 пакет  ·  32 Б", "21 packets  ·  32 B"),
            ("2 из 4", "2 of 4"),
            ("Политика IPv6", "IPv6 policy"),
            ("Таблица 101, приоритеты 1000–1002", "Table 101, priorities 1000–1002"),
            ("Приложений: 3   ·   Игр: 8", "Apps: 3   ·   Games: 8"),
            ("12,3 мс  ·  потери 0%", "12.3 ms  ·  0% loss"),
            ("TLS 1.3 · 12 мс · резерв с фильтром", "TLS 1.3 · 12 ms · filtered backup"),
            ("1.1.1.1   ·   NoVPN — нет пути   ·   Система — tun0",
             "1.1.1.1   ·   NoVPN — no route   ·   System — tun0"),
            ("Напрямую ↓1,5 МиБ/с ↑0 Б/с   ·   VPN ↓3 КиБ/с ↑0 Б/с",
             "Direct ↓1.5 MiB/s ↑0 B/s   ·   VPN ↓3 KiB/s ↑0 B/s"),
            ("HEAD — HTTP 418. GET не отправлен. Ошибка TLS.", "HEAD — HTTP 418. No GET sent. TLS error."),
            ("Привязка TCP и UDP подтверждена. Адаптер eth0. DNS over TLS, проверка сервера не выполнялась. Пакеты не отправлялись.",
             "TCP and UDP binding verified. Adapter eth0. DNS over TLS, server not tested. No packets sent."),
        ):
            with self.subTest(source=source):
                self.assertEqual(self.en.caption(source), expected)

    def test_notifications_keep_names(self):
        name = "Версия движка неизвестна. Название · Сеть. Глава 3"
        for message in (
            *(i18n.LAUNCH.format(name, game_state.STATUS[status]) for status in game_state.WARNINGS),
            i18n.LAUNCH.format(name, "Маршрут отличается от выбранного при запуске."),
            i18n.LEGACY_LAUNCH.format(name, "напрямую"),
            f"{name} · Версия движка неизвестна. Часть трафика группы прошла через туннель tun0. "
            "Для прямого доступа выбран eth0.",
            f"{name} · Chromium 131.0. Основной процесс (PID 42) вне группы NoVPN. "
            "Новые соединения могут идти через VPN. Полностью закройте приложение, включая трей, и запустите через NoVPN.",
        ):
            label = self.en.caption(message)
            self.assertTrue(label.startswith(name))
            self.assertNotRegex(label[len(name):], "[А-Яа-яЁё]")

    def test_malformed_labels_do_not_recurse_or_translate_paths(self):
        path = "/home/user/Сеть. Версия движка неизвестна"
        self.assertEqual(self.en.caption("Копия сохранена в " + path), "Backup saved to " + path)
        for text in ("Игры · " + ("Сеть. " * 1100) + "вне группы NoVPN",
                     "Сеть" + i18n.SUFFIXES[0] * 1050):
            self.assertTrue(self.en.caption(text))
        long_text = "Сеть " * 3000
        self.assertIs(self.en.caption(long_text), long_text)
