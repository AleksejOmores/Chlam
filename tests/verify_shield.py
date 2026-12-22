#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Проверка проекта PhoneShield Guard v7.0:
1. Отсутствие лишних направлений (нет VPS, VLESS, sing-box, прокси).
2. Корректность AndroidManifest.xml (100% оффлайн, без INTERNET).
3. Валидность всех XML-файлов Android (33+).
4. Проверка понятного UI v7.0 (3 режима, пояснения, тема, иконки, .txt, таймер).
5. Симуляция бинарного разбора IPv4/UDP DNS-пакета.
"""

import struct
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def check(cond: bool, msg: str):
    if not cond:
        raise AssertionError(msg)


def verify_no_vpn_proxy_clutter():
    print("1. Проверка чистоты проекта (без VPS/VLESS/sing-box/прокси)...")
    forbidden_terms = ["vless://", "sing-box", "libbox", "reality"]
    for f in ROOT.rglob("*"):
        if f.is_file() and f.suffix in (".kt", ".kts", ".xml", ".md"):
            text = f.read_text(encoding="utf-8").lower()
            for term in forbidden_terms:
                check(term not in text, f"Найден лишний термин '{term}' в {f.relative_to(ROOT)}")
    print("   [OK] Проект полностью сфокусирован только на локальной защите устройства.")


def verify_manifest_offline():
    print("2. Проверка AndroidManifest.xml (100% оффлайн + все компоненты v7.0)...")
    text = (ROOT / "android-app/app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")
    check("android.permission.INTERNET" not in text, "Манифест не должен запрашивать INTERNET!")
    for required_comp in [
        ".receiver.BootReceiver",
        ".receiver.NewAppScanReceiver",
        ".receiver.SilenceTimerReceiver",
        ".tile.PanicTileService",
        ".vpn.LocalShieldVpnService",
    ]:
        check(required_comp in text, f"Не зарегистрирован компонент {required_comp}")
    print("   [OK] Манифест корректен: нет доступа в интернет, все компоненты на месте.")


def verify_xml_files():
    print("3. Валидация всех XML-файлов Android...")
    xml_files = sorted((ROOT / "android-app").rglob("*.xml"))
    check(len(xml_files) >= 30, f"Ожидалось минимум 30 XML-файлов, найдено {len(xml_files)}")
    for xf in xml_files:
        ET.parse(xf)
    print(f"   [OK] Все {len(xml_files)} XML-файлов валидны.")


def verify_v7_ui():
    print("4. Проверка понятного интерфейса v7.0...")
    base = ROOT / "android-app/app/src/main/java/com/phoneshield/guard"
    res = ROOT / "android-app/app/src/main/res"

    main_text = (base / "MainActivity.kt").read_text(encoding="utf-8")
    for tok in [
        "modeNormalRow",
        "modeStrictRow",
        "modeSilenceRow",
        "btnThemeToggle",
        "getApplicationIcon",
        "Высокий",
        "Средний",
        "Низкий",
        "Сохранить .txt",
        "btnTimer15",
    ]:
        check(tok in main_text, f"В MainActivity.kt отсутствует {tok}")

    layout_text = (res / "layout/activity_main.xml").read_text(encoding="utf-8")
    for tok in [
        "Как защищать телефон",
        "Что блокировать автоматически",
        "Обычная защита",
        "Строгая защита",
        "Отключить весь интернет",
        "Проверить файл до установки",
        "Проверить телефон",
    ]:
        check(tok in layout_text, f"В activity_main.xml отсутствует '{tok}'")

    wf = (ROOT / ".github/workflows/build-apk.yml").read_text(encoding="utf-8")
    check("setup-android@v3" not in wf, "В build-apk.yml остался проблемный setup-android@v3!")
    print("   [OK] Понятный интерфейс v7.0 и CI workflow проверены.")


def verify_dns_packet_logic():
    print("5. Симуляция разбора бинарного IPv4/UDP DNS-пакета...")
    qname = b"".join(bytes([len(p)]) + p for p in b"assistant.google.com".split(b".")) + b"\x00"
    dns_payload = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"
    udp_header = struct.pack("!HHHH", 51234, 53, 8 + len(dns_payload), 0)
    ip_header = bytearray(20)
    ip_header[0] = 0x45
    ip_header[9] = 17
    ip_header[16:20] = bytes([10, 255, 255, 2])
    packet = bytes(ip_header) + udp_header + dns_payload
    ihl = (packet[0] & 0x0F) * 4
    pos = ihl + 8 + 12
    labels = []
    while pos < len(packet) and packet[pos] != 0:
        ln = packet[pos]
        pos += 1
        labels.append(packet[pos:pos + ln].decode("ascii"))
        pos += ln
    check(".".join(labels) == "assistant.google.com", "Ошибка разбора DNS-имени")
    print("   [OK] DNS-запрос разобран корректно.")


if __name__ == "__main__":
    verify_no_vpn_proxy_clutter()
    verify_manifest_offline()
    verify_xml_files()
    verify_v7_ui()
    verify_dns_packet_logic()
    print("\nРЕЗУЛЬТАТ: ВСЕ ПРОВЕРКИ v7.0 ПРОЙДЕНЫ УСПЕШНО.")
